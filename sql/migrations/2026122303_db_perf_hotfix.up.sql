-- 2026122303_db_perf_hotfix.up.sql
--
-- Performance & indexing hotfix (no BEGIN/COMMIT wrapper; ControlledMigrate wraps
-- each migration in a single transaction).
--
-- NOTE FOR PROD OPERATORS:
-- Because ControlledMigrate executes inside a transaction, CREATE INDEX CONCURRENTLY
-- and DROP INDEX CONCURRENTLY cannot be used here. For large production tables
-- (public.audit_logs, public.billing_ledger), pre-create the new indexes online via
-- `psql` autocommit with CREATE INDEX CONCURRENTLY before registering this migration.

SET lock_timeout = '5s';
SET statement_timeout = '30s';

-- 1. Backport public.expire_account_monthly_usage_reset(uuid, boolean):
-- Check EXISTS (public.audit_logs ...) BEFORE acquiring pg_advisory_xact_lock and
-- scanning public.traffic_minute_buckets so non-reset expired accounts exit immediately.
CREATE OR REPLACE FUNCTION public.expire_account_monthly_usage_reset(target uuid, dual_bucket boolean)
RETURNS void
LANGUAGE plpgsql
AS $$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM public.account_quota_states q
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
          )
    ) THEN
        RETURN;
    END IF;
    PERFORM pg_advisory_xact_lock(hashtextextended(target::text, 0));
    WITH bounds AS (
        SELECT
            date_trunc('month', now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC' AS start_at,
            (date_trunc('month', now() AT TIME ZONE 'UTC') + interval '1 month') AT TIME ZONE 'UTC' AS end_at
    ), usage AS (
        SELECT
            COALESCE(
                SUM(GREATEST(total_bytes, 0)) FILTER (
                    WHERE NOT dual_bucket OR routing_pool != 'Pro-EC2-Pool'
                ),
                0
            ) AS included,
            COALESCE(
                SUM(GREATEST(total_bytes, 0)) FILTER (
                    WHERE dual_bucket AND routing_pool = 'Pro-EC2-Pool'
                ),
                0
            ) AS high_speed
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

-- 2. Partial expression index for monthly usage reset audit lookup (no ::timestamptz cast).
-- squawk-ignore require-concurrent-index-creation
CREATE INDEX IF NOT EXISTS idx_audit_logs_monthly_reset_target
    ON public.audit_logs ((details->>'target_uuid'), created_at DESC)
    WHERE action = 'admin.monthly_usage.reset';

-- 3. Drop redundant duplicate index on overlay_devices (keep idx_overlay_devices_network_id).
-- squawk-ignore require-concurrent-index-deletion
DROP INDEX IF EXISTS public.idx_overlay_devices_network;

-- 4. High-priority unindexed foreign-key indexes (small tables).
-- squawk-ignore require-concurrent-index-creation
CREATE INDEX IF NOT EXISTS idx_task_runs_session_id
    ON public.task_runs (session_id);

-- squawk-ignore require-concurrent-index-creation
CREATE INDEX IF NOT EXISTS idx_task_sessions_account_uuid
    ON public.task_sessions (account_uuid);

-- squawk-ignore require-concurrent-index-creation
CREATE INDEX IF NOT EXISTS idx_scheduler_decisions_account_uuid
    ON public.scheduler_decisions (account_uuid);

-- squawk-ignore require-concurrent-index-creation
CREATE INDEX IF NOT EXISTS idx_subscription_extension_ledger_subscription_uuid
    ON public.subscription_extension_ledger (subscription_uuid);

-- squawk-ignore require-concurrent-index-creation
CREATE INDEX IF NOT EXISTS idx_subscription_lifecycle_states_operation_id
    ON public.subscription_lifecycle_states (operation_id);

-- squawk-ignore require-concurrent-index-creation
CREATE INDEX IF NOT EXISTS idx_referrals_referral_code
    ON public.referrals (referral_code);

-- squawk-ignore require-concurrent-index-creation
CREATE INDEX IF NOT EXISTS idx_referral_reward_campaign_snapshots_campaign_revision
    ON public.referral_reward_campaign_snapshots (campaign_revision);

-- squawk-ignore require-concurrent-index-creation
CREATE INDEX IF NOT EXISTS idx_referral_rewards_invitee_uuid
    ON public.referral_rewards (invitee_uuid);

-- 5. Lightweight BRIN index on billing_ledger(created_at) for time-window scans.
-- squawk-ignore require-concurrent-index-creation
CREATE INDEX IF NOT EXISTS idx_billing_ledger_created_brin
    ON public.billing_ledger USING brin (created_at);
