BEGIN;

ALTER TABLE public.account_quota_states
    ADD COLUMN IF NOT EXISTS operator_paused boolean NOT NULL DEFAULT false,
    ADD COLUMN IF NOT EXISTS quota_exhausted_pause boolean NOT NULL DEFAULT false;

-- Historical 'paused' records remain blocked. Backfill only recorded manual intent.
WITH latest AS (
    SELECT DISTINCT ON (details->>'target_uuid')
        details->>'target_uuid' AS target,
        action
    FROM public.audit_logs
    WHERE action IN ('admin.user.proxy.pause', 'admin.user.proxy.resume')
      AND details->>'target_uuid' IS NOT NULL
    ORDER BY details->>'target_uuid', created_at DESC,
        (action = 'admin.user.proxy.pause') DESC
)
UPDATE public.account_quota_states q
SET operator_paused = true, proxy_access_state = 'paused'
FROM latest
WHERE q.account_uuid::text = latest.target
  AND q.proxy_access_state = 'paused'
  AND latest.action = 'admin.user.proxy.pause';

-- Preserve the existing access flag for older readers and older grant writers.
CREATE FUNCTION public.keep_operator_proxy_pause() RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF NEW.proxy_access_state <> 'paused' THEN
        NEW.quota_exhausted_pause := false;
    END IF;
    IF NEW.operator_paused THEN
        NEW.proxy_access_state := 'paused';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER keep_operator_proxy_pause
BEFORE INSERT OR UPDATE ON public.account_quota_states
FOR EACH ROW EXECUTE FUNCTION public.keep_operator_proxy_pause();

-- Both services use the same calculation when an audited reset crosses UTC month-end.
CREATE FUNCTION public.expire_account_monthly_usage_reset(target uuid, dual_bucket boolean)
RETURNS void
LANGUAGE plpgsql
AS $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM public.account_quota_states WHERE account_uuid = target AND period_end <= now()) THEN
        RETURN;
    END IF;
    PERFORM pg_advisory_xact_lock(hashtextextended(target::text, 0));
    WITH bounds AS (
        SELECT date_trunc('month', now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC' AS start_at,
               (date_trunc('month', now() AT TIME ZONE 'UTC') + interval '1 month') AT TIME ZONE 'UTC' AS end_at
    ), usage AS (
        SELECT COALESCE(SUM(GREATEST(total_bytes, 0)) FILTER
                   (WHERE NOT dual_bucket OR routing_pool <> 'Pro-EC2-Pool'), 0) AS included,
               COALESCE(SUM(GREATEST(total_bytes, 0)) FILTER
                   (WHERE dual_bucket AND routing_pool = 'Pro-EC2-Pool'), 0) AS high_speed
        FROM public.traffic_minute_buckets b, bounds
        WHERE b.account_uuid = target AND b.rating_status <> 'exempt'
          AND b.bucket_start >= bounds.start_at AND b.bucket_start < bounds.end_at
    ), allowance AS (
        SELECT GREATEST(0, p.included_quota_bytes - usage.included) AS included,
               GREATEST(0, p.high_speed_quota_bytes - usage.high_speed) AS high_speed,
               p.package_name
        FROM public.account_billing_profiles p, usage WHERE p.account_uuid = target
    )
    UPDATE public.account_quota_states q SET
        remaining_included_quota = allowance.included,
        remaining_high_speed_quota = allowance.high_speed,
        proxy_access_state = CASE WHEN q.quota_exhausted_pause AND lower(trim(allowance.package_name)) <> 'paused'
            AND (allowance.included > 0 OR (dual_bucket AND allowance.high_speed > 0))
            THEN 'active' ELSE q.proxy_access_state END,
        quota_exhausted_pause = q.quota_exhausted_pause AND
            (lower(trim(allowance.package_name)) = 'paused'
                OR (allowance.included <= 0 AND (NOT dual_bucket OR allowance.high_speed <= 0))),
        period_start = bounds.start_at, period_end = bounds.end_at, effective_at = now(), updated_at = now()
    FROM allowance, bounds
    WHERE q.account_uuid = target AND q.period_end <= now()
      AND EXISTS (
        SELECT 1 FROM public.audit_logs a
        WHERE a.action = 'admin.monthly_usage.reset' AND a.details->>'target_uuid' = target::text
          AND (CASE WHEN a.action = 'admin.monthly_usage.reset' THEN (a.details->'after'->>'period_start')::timestamptz END) = q.period_start
          AND (CASE WHEN a.action = 'admin.monthly_usage.reset' THEN (a.details->'after'->>'period_end')::timestamptz END) = q.period_end
    );
END;
$$;

COMMIT;
