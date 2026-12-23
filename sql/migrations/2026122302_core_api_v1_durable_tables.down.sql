DROP INDEX IF EXISTS public.idx_audit_logs_tenant_occurred_uuid;
DROP INDEX IF EXISTS public.uq_audit_logs_tenant_event_id;

ALTER TABLE public.audit_logs
    DROP COLUMN IF EXISTS occurred_at,
    DROP COLUMN IF EXISTS request_id,
    DROP COLUMN IF EXISTS source,
    DROP COLUMN IF EXISTS actor_id,
    DROP COLUMN IF EXISTS product_id,
    DROP COLUMN IF EXISTS tenant_id,
    DROP COLUMN IF EXISTS event_id;

DROP TABLE IF EXISTS public.core_usage_events;
DROP TABLE IF EXISTS public.core_idempotency_keys;
DROP TABLE IF EXISTS public.core_entitlement_decisions;
