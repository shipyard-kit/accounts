-- 2026122303_db_perf_hotfix.down.sql

DROP INDEX IF EXISTS public.idx_billing_ledger_created_brin;
DROP INDEX IF EXISTS public.idx_referral_rewards_invitee_uuid;
DROP INDEX IF EXISTS public.idx_referral_reward_campaign_snapshots_campaign_revision;
DROP INDEX IF EXISTS public.idx_referrals_referral_code;
DROP INDEX IF EXISTS public.idx_subscription_lifecycle_states_operation_id;
DROP INDEX IF EXISTS public.idx_subscription_extension_ledger_subscription_uuid;
DROP INDEX IF EXISTS public.idx_scheduler_decisions_account_uuid;
DROP INDEX IF EXISTS public.idx_task_sessions_account_uuid;
DROP INDEX IF EXISTS public.idx_task_runs_session_id;
DROP INDEX IF EXISTS public.idx_audit_logs_monthly_reset_target;

CREATE INDEX IF NOT EXISTS idx_overlay_devices_network
    ON public.overlay_devices USING btree (network_id);

-- Restore previous function body from 2026120901_proxy_pause_provenance.up.sql.
CREATE OR REPLACE FUNCTION public.expire_account_monthly_usage_reset(target uuid, dual_bucket boolean)
RETURNS void
LANGUAGE plpgsql
AS $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM public.account_quota_states WHERE account_uuid = target AND period_end <= now()) THEN
        RETURN;
    END IF;
    PERFORM pg_advisory_xact_lock(hashtextextended(target::text, 0));
    WITH bounds AS (
        SELECT
            date_trunc('month', now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC' AS start_at,
            (date_trunc('month', now() AT TIME ZONE 'UTC') + interval '1 month') AT TIME ZONE 'UTC' AS end_at
    ), usage AS (
        SELECT
            COALESCE(SUM(GREATEST(total_bytes, 0)) FILTER (
                WHERE NOT dual_bucket OR routing_pool != 'Pro-EC2-Pool'
            ), 0) AS included,
            COALESCE(SUM(GREATEST(total_bytes, 0)) FILTER (
                WHERE dual_bucket AND routing_pool = 'Pro-EC2-Pool'
            ), 0) AS high_speed
        FROM public.traffic_minute_buckets b, bounds
        WHERE b.account_uuid = target
          AND b.rating_status != 'exempt'
          AND b.bucket_start >= bounds.start_at
          AND b.bucket_start < bounds.end_at
    ), allowance AS (
        SELECT
            GREATEST(0, p.included_quota_bytes - usage.included) AS included,
            GREATEST(0, p.high_speed_quota_bytes - usage.high_speed) AS high_speed,
            p.package_name
        FROM public.account_billing_profiles p, usage
        WHERE p.account_uuid = target
    )
    UPDATE public.account_quota_states q
    SET
        remaining_included_quota = allowance.included,
        remaining_high_speed_quota = allowance.high_speed,
        proxy_access_state = CASE
            WHEN q.quota_exhausted_pause
                AND lower(trim(allowance.package_name)) != 'paused'
                AND (allowance.included > 0 OR (dual_bucket AND allowance.high_speed > 0))
                THEN 'active'
            ELSE q.proxy_access_state
        END,
        quota_exhausted_pause = q.quota_exhausted_pause AND (
            lower(trim(allowance.package_name)) = 'paused'
            OR (allowance.included <= 0 AND (NOT dual_bucket OR allowance.high_speed <= 0))
        ),
        period_start = bounds.start_at,
        period_end = bounds.end_at,
        effective_at = now(),
        updated_at = now()
    FROM allowance, bounds
    WHERE q.account_uuid = target
      AND q.period_end <= now()
      AND EXISTS (
          SELECT 1
          FROM public.audit_logs a
          WHERE a.action = 'admin.monthly_usage.reset'
            AND a.details->>'target_uuid' = target::text
            AND (
                CASE
                    WHEN a.action = 'admin.monthly_usage.reset'
                        THEN (a.details->'after'->>'period_start')::timestamptz
                END
            ) = q.period_start
            AND (
                CASE
                    WHEN a.action = 'admin.monthly_usage.reset'
                        THEN (a.details->'after'->>'period_end')::timestamptz
                END
            ) = q.period_end
      );
END;
$$;
