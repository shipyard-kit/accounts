-- Account-level Apple IAP Sandbox trial limit: 7 days OR 5,000,000,000 bytes (decimal 5GB).
-- One trial per business account (user_id); immutable start/expiry/quota across renewals, restores, and account switches.

SET lock_timeout = '5s';
SET statement_timeout = '30s';

CREATE TABLE IF NOT EXISTS public.sandbox_trials (
    user_id uuid PRIMARY KEY REFERENCES public.users(uuid) ON DELETE CASCADE,
    status text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'expired', 'revoked')),
    started_at timestamp with time zone NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    quota_bytes bigint NOT NULL DEFAULT 5000000000 CHECK (quota_bytes > 0),
    used_bytes bigint NOT NULL DEFAULT 0 CHECK (used_bytes >= 0),
    ended_at timestamp with time zone,
    end_reason text NOT NULL DEFAULT '' CHECK (end_reason IN ('', 'time_limit', 'quota_exceeded', 'revoked')),
    original_transaction_id text NOT NULL DEFAULT '',
    created_at timestamp with time zone NOT NULL DEFAULT now(),
    updated_at timestamp with time zone NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_sandbox_trials_active_expires
    ON public.sandbox_trials (expires_at)
    WHERE status = 'active';

-- Historical compatibility backfill: seed existing Apple Sandbox subscribers once from their
-- earliest Sandbox subscription timestamp and cumulative traffic since started_at.
WITH legacy_sandbox AS (
    SELECT
        s.user_uuid AS user_id,
        MIN(
            COALESCE(
                CASE
                    WHEN NULLIF(btrim(s.meta->>'purchaseDate'), '') ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}'
                        THEN (NULLIF(btrim(s.meta->>'purchaseDate'), ''))::timestamptz
                    ELSE NULL
                END,
                s.created_at
            )
        ) AS started_at,
        COALESCE(
            (ARRAY_AGG(
                NULLIF(btrim(COALESCE(s.meta->>'originalTransactionId', split_part(s.external_id, ':', 3))), '')
                ORDER BY s.created_at ASC
            ))[1],
            ''
        ) AS original_transaction_id
    FROM public.subscriptions s
    WHERE s.provider = 'apple'
      AND (
          lower(COALESCE(s.meta->>'environment', '')) = 'sandbox'
          OR s.external_id LIKE 'apple:Sandbox:%'
      )
    GROUP BY s.user_uuid
),
with_usage AS (
    SELECT
        ls.user_id,
        ls.started_at,
        ls.started_at + interval '7 days' AS expires_at,
        ls.original_transaction_id,
        COALESCE(
            (
                SELECT SUM(GREATEST(b.total_bytes, 0))::bigint
                FROM public.traffic_minute_buckets b
                WHERE b.account_uuid = ls.user_id
                  AND b.bucket_start >= ls.started_at
            ),
            0
        ) AS used_bytes
    FROM legacy_sandbox ls
)
INSERT INTO public.sandbox_trials (
    user_id,
    status,
    started_at,
    expires_at,
    quota_bytes,
    used_bytes,
    ended_at,
    end_reason,
    original_transaction_id
)
SELECT
    w.user_id,
    CASE
        WHEN now() >= w.expires_at THEN 'expired'
        WHEN w.used_bytes >= 5000000000 THEN 'expired'
        ELSE 'active'
    END,
    w.started_at,
    w.expires_at,
    5000000000,
    w.used_bytes,
    CASE
        WHEN now() >= w.expires_at OR w.used_bytes >= 5000000000 THEN now()
        ELSE NULL
    END,
    CASE
        WHEN now() >= w.expires_at THEN 'time_limit'
        WHEN w.used_bytes >= 5000000000 THEN 'quota_exceeded'
        ELSE ''
    END,
    w.original_transaction_id
FROM with_usage w
ON CONFLICT (user_id) DO NOTHING;
