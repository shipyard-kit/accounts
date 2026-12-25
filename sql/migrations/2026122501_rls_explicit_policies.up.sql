-- Mode 1 (service-scoped) explicit RLS policies for the 15 blueprint tables.
-- See docs/architecture/rls-policy-blueprint.md (Live PROD Reconciliation, 2026-12-25, PG 18.7).
--
-- Reconciles live drift observed on prod-k3s-v6 (account DB, schema_migrations = 2026122401):
--   - 9 tables already exist with RLS=true and both policies (no-op):
--       finance_invoices, finance_operation_events, finance_operations, finance_payments,
--       finance_refunds, mfa_recovery_codes, network_team_members, network_teams,
--       team_agent_enrollments
--   - 1 table exists with RLS=true and ZERO policies (critical gap closed here):
--       password_recovery_challenges
--   - 2 tables exist with RLS=false and ZERO policies (policies added + RLS enabled here):
--       account_lifecycle_events, subscription_lifecycle_states
--   - 3 tables absent on PROD (guarded by to_regclass; safe on full/future schemas):
--       mfa_reset_requests, overlay_config_acks, overlay_nodes
--
-- Safety notes:
--   - Runs inside ControlledMigrate's single transaction (NO CONCURRENTLY, NO BEGIN/COMMIT).
--   - Idempotent: checks pg_policies before CREATE POLICY and pg_class.relrowsecurity before
--     ALTER TABLE ... ENABLE ROW LEVEL SECURITY so already-compliant tables take no DDL lock.
--   - Role-guarded: creates policies only if accounts_migration / operator exist in pg_roles,
--     so empty role-free fixtures (CI/dev) succeed without failing on missing roles.
--   - Do NOT flip FORCE ROW LEVEL SECURITY or require app.current_user_uuid GUC yet:
--     accountsvc currently still connects as postgres superuser.
--   - Do NOT add auditor full-row SELECT policies here. Secret tables require explicit
--     column-level GRANT SELECT (...) or redacted views excluding:
--       * public.mfa_recovery_codes: code_hash
--       * public.mfa_reset_requests: code_hash, mfa_fingerprint, email_snapshot
--       * public.password_recovery_challenges: secret_hash, email_snapshot
--       * public.overlay_nodes: transport_uuid, wireguard_public_key
--       * public.finance_operations / finance_operation_events: review request/response/payload JSONB

SET lock_timeout = '5s';
SET statement_timeout = '30s';

DO $$
DECLARE
    tbl text;
    has_migration_role boolean;
    has_operator_role boolean;
    rls_enabled boolean;
    target_tables text[] := ARRAY[
        'account_lifecycle_events',
        'finance_invoices',
        'finance_operation_events',
        'finance_operations',
        'finance_payments',
        'finance_refunds',
        'mfa_recovery_codes',
        'mfa_reset_requests',
        'network_team_members',
        'network_teams',
        'overlay_config_acks',
        'overlay_nodes',
        'password_recovery_challenges',
        'subscription_lifecycle_states',
        'team_agent_enrollments'
    ];
BEGIN
    SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'accounts_migration')
      INTO has_migration_role;
    SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'operator')
      INTO has_operator_role;

    FOREACH tbl IN ARRAY target_tables LOOP
        IF to_regclass(format('public.%I', tbl)) IS NULL THEN
            CONTINUE;
        END IF;

        IF has_migration_role AND NOT EXISTS (
            SELECT 1
            FROM pg_policies
            WHERE schemaname = 'public'
              AND tablename = tbl
              AND policyname = 'migration_candidate_access'
        ) THEN
            EXECUTE format(
                'CREATE POLICY migration_candidate_access ON public.%I FOR ALL TO accounts_migration USING (true) WITH CHECK (true)',
                tbl
            );
        END IF;

        IF has_operator_role AND NOT EXISTS (
            SELECT 1
            FROM pg_policies
            WHERE schemaname = 'public'
              AND tablename = tbl
              AND policyname = 'operator_business_access'
        ) THEN
            EXECUTE format(
                'CREATE POLICY operator_business_access ON public.%I FOR ALL TO operator USING (true) WITH CHECK (true)',
                tbl
            );
        END IF;

        SELECT c.relrowsecurity
          INTO rls_enabled
          FROM pg_class c
          JOIN pg_namespace n ON n.oid = c.relnamespace
         WHERE n.nspname = 'public'
           AND c.relname = tbl
           AND c.relkind = 'r';

        IF rls_enabled IS FALSE THEN
            EXECUTE format(
                'ALTER TABLE public.%I ENABLE ROW LEVEL SECURITY',
                tbl
            );
        END IF;
    END LOOP;
END;
$$;
