-- Rollback delta for 2026122501_rls_explicit_policies.up.sql.
--
-- IMPORTANT:
--   ControlledMigrate is forward-only and embeds only *.up.sql. Do NOT execute this
--   down script blindly in production; prefer a targeted forward fix migration.
--
-- This script intentionally leaves the 9 tables that ALREADY had RLS=true and both
-- Mode 1 policies live on prod-k3s-v6 (2026-12-25, PG 18.7) untouched:
--   finance_invoices, finance_operation_events, finance_operations, finance_payments,
--   finance_refunds, mfa_recovery_codes, network_team_members, network_teams,
--   team_agent_enrollments
--
-- It reverts only the 6 newly-reconciled tables (drops Mode 1 policies on all 6 and
-- disables RLS only on the 2 tables that had RLS=false live before 2026122501).

SET lock_timeout = '5s';
SET statement_timeout = '30s';

DO $$
DECLARE
    tbl text;
    reconciled_tables text[] := ARRAY[
        'account_lifecycle_events',
        'mfa_reset_requests',
        'overlay_config_acks',
        'overlay_nodes',
        'password_recovery_challenges',
        'subscription_lifecycle_states'
    ];
    rls_off_live_tables text[] := ARRAY[
        'account_lifecycle_events',
        'subscription_lifecycle_states'
    ];
BEGIN
    FOREACH tbl IN ARRAY reconciled_tables LOOP
        IF to_regclass(format('public.%I', tbl)) IS NULL THEN
            CONTINUE;
        END IF;

        EXECUTE format(
            'DROP POLICY IF EXISTS migration_candidate_access ON public.%I',
            tbl
        );
        EXECUTE format(
            'DROP POLICY IF EXISTS operator_business_access ON public.%I',
            tbl
        );
    END LOOP;

    FOREACH tbl IN ARRAY rls_off_live_tables LOOP
        IF to_regclass(format('public.%I', tbl)) IS NULL THEN
            CONTINUE;
        END IF;

        EXECUTE format(
            'ALTER TABLE public.%I DISABLE ROW LEVEL SECURITY',
            tbl
        );
    END LOOP;
END;
$$;
