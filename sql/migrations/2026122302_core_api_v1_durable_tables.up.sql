-- Core API v1 P2 durable state: monotonic entitlement decisions, idempotency
-- replay ledger, usage event deduplication, and structured audit columns.

CREATE TABLE IF NOT EXISTS public.core_entitlement_decisions (
    tenant_id text NOT NULL,
    product_id text NOT NULL,
    status text NOT NULL,
    allowed_actions jsonb NOT NULL DEFAULT '[]'::jsonb,
    quotas jsonb NOT NULL DEFAULT '{}'::jsonb,
    valid_until timestamp with time zone,
    source text NOT NULL,
    decision_version bigint NOT NULL CHECK (decision_version >= 1),
    updated_at timestamp with time zone NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, product_id)
);

CREATE TABLE IF NOT EXISTS public.core_idempotency_keys (
    tenant_id text NOT NULL,
    operation text NOT NULL,
    idempotency_key text NOT NULL,
    payload_digest text NOT NULL,
    status_code integer NOT NULL,
    response_body jsonb NOT NULL,
    created_at timestamp with time zone NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, operation, idempotency_key)
);

CREATE INDEX IF NOT EXISTS idx_core_idempotency_keys_created_at
    ON public.core_idempotency_keys (created_at DESC);

CREATE TABLE IF NOT EXISTS public.core_usage_events (
    tenant_id text NOT NULL,
    product_id text NOT NULL,
    event_id text NOT NULL,
    actor_id text NOT NULL,
    source text NOT NULL,
    unit text NOT NULL,
    quantity double precision NOT NULL CHECK (quantity >= 0),
    occurred_at timestamp with time zone NOT NULL,
    request_id text NOT NULL,
    dimensions jsonb NOT NULL DEFAULT '{}'::jsonb,
    recorded_at timestamp with time zone NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, product_id, event_id)
);

CREATE INDEX IF NOT EXISTS idx_core_usage_events_tenant_occurred_at
    ON public.core_usage_events (tenant_id, occurred_at DESC);

ALTER TABLE public.audit_logs
    ADD COLUMN IF NOT EXISTS event_id text,
    ADD COLUMN IF NOT EXISTS tenant_id text,
    ADD COLUMN IF NOT EXISTS product_id text,
    ADD COLUMN IF NOT EXISTS actor_id text,
    ADD COLUMN IF NOT EXISTS source text,
    ADD COLUMN IF NOT EXISTS request_id text,
    ADD COLUMN IF NOT EXISTS occurred_at timestamp with time zone;

CREATE UNIQUE INDEX IF NOT EXISTS uq_audit_logs_tenant_event_id
    ON public.audit_logs (tenant_id, event_id)
    WHERE tenant_id IS NOT NULL AND event_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_audit_logs_tenant_occurred_uuid
    ON public.audit_logs (tenant_id, occurred_at DESC, uuid DESC)
    WHERE tenant_id IS NOT NULL;
