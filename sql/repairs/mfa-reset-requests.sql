-- Targeted repair for an absent MFA recovery table on an existing database.
-- Bind the independently verified target and runtime role in session settings.
-- This repair intentionally leaves schema_migrations and existing rows alone.
BEGIN;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '30s';

DO $repair$
DECLARE
  runtime_role text := current_setting('accounts_repair.runtime_role', true);
  auditor_role text := current_setting('accounts_repair.auditor_role', true);
  runtime_oid oid;
  auditor_oid oid;
BEGIN
  IF current_setting('accounts_repair.system_identifier', true)
       IS DISTINCT FROM (SELECT system_identifier::text FROM pg_control_system())
     OR current_setting('accounts_repair.database_oid', true)
       IS DISTINCT FROM (SELECT oid::text FROM pg_database WHERE datname = current_database()) THEN
    RAISE EXCEPTION 'database identity is not bound';
  END IF;
  IF current_setting('accounts_repair.expected_version', true) IS NULL
     OR (SELECT count(*) FROM public.schema_migrations) <> 1
     OR EXISTS (
       SELECT 1 FROM public.schema_migrations
       WHERE dirty OR version::text <> current_setting('accounts_repair.expected_version', true)
     ) THEN
    RAISE EXCEPTION 'migration checkpoint differs';
  END IF;
  IF to_regclass('public.mfa_reset_requests') IS NOT NULL
     OR to_regclass('public.mfa_reset_active_user') IS NOT NULL
     OR to_regclass('public.mfa_reset_review_queue') IS NOT NULL THEN
    RAISE EXCEPTION 'recovery objects already exist; inspect before retry';
  END IF;
  SELECT oid INTO runtime_oid FROM pg_roles
    WHERE rolname = runtime_role AND rolcanlogin AND NOT rolsuper
      AND NOT rolcreatedb AND NOT rolcreaterole AND NOT rolreplication
      AND NOT rolbypassrls;
  SELECT oid INTO auditor_oid FROM pg_roles
    WHERE rolname = auditor_role AND rolcanlogin AND NOT rolsuper
      AND NOT rolcreatedb AND NOT rolcreaterole AND NOT rolreplication
      AND NOT rolbypassrls;
  IF runtime_oid IS NULL OR auditor_oid IS NULL OR runtime_oid = auditor_oid
     OR runtime_role = current_user OR auditor_role = current_user
     OR NOT has_schema_privilege(runtime_oid, 'public', 'USAGE')
     OR NOT has_database_privilege(runtime_oid, current_database(), 'CONNECT')
     OR EXISTS (
       SELECT 1 FROM pg_roles privileged
       WHERE (privileged.rolsuper OR privileged.rolcreatedb OR privileged.rolcreaterole
              OR privileged.rolreplication OR privileged.rolbypassrls)
         AND (pg_has_role(runtime_oid, privileged.oid, 'MEMBER')
              OR pg_has_role(auditor_oid, privileged.oid, 'MEMBER'))
     )
     OR EXISTS (
       SELECT 1 FROM pg_namespace n
       WHERE n.nspname !~ '^pg_' AND n.nspname <> 'information_schema'
         AND (has_schema_privilege(auditor_oid, n.oid, 'CREATE')
              OR has_schema_privilege(runtime_oid, n.oid, 'CREATE'))
     )
     OR EXISTS (
       SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
       WHERE n.nspname !~ '^pg_' AND n.nspname <> 'information_schema'
         AND c.relkind IN ('r', 'p', 'v', 'm', 'f')
         AND (has_table_privilege(auditor_oid, c.oid, 'INSERT')
              OR has_table_privilege(auditor_oid, c.oid, 'UPDATE')
              OR has_table_privilege(auditor_oid, c.oid, 'DELETE')
              OR has_table_privilege(auditor_oid, c.oid, 'TRUNCATE'))
     ) THEN
    RAISE EXCEPTION 'runtime or auditor role does not meet repair requirements';
  END IF;
END
$repair$;

CREATE TABLE public.mfa_reset_requests (
  id UUID PRIMARY KEY,
  user_uuid UUID NOT NULL REFERENCES public.users(uuid) ON DELETE RESTRICT,
  email_snapshot TEXT NOT NULL,
  mfa_fingerprint TEXT NOT NULL,
  code_hash TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('pending_email', 'pending_review', 'approved', 'rejected', 'expired')),
  reason TEXT NOT NULL DEFAULT '',
  review_reason TEXT NOT NULL DEFAULT '',
  reviewer_uuid UUID REFERENCES public.users(uuid),
  failed_attempts INTEGER NOT NULL DEFAULT 0 CHECK (failed_attempts >= 0),
  created_at TIMESTAMPTZ NOT NULL,
  expires_at TIMESTAMPTZ NOT NULL,
  authorized_at TIMESTAMPTZ,
  reviewed_at TIMESTAMPTZ
);
CREATE UNIQUE INDEX mfa_reset_active_user ON public.mfa_reset_requests(user_uuid)
  WHERE status IN ('pending_email', 'pending_review');
CREATE INDEX mfa_reset_review_queue ON public.mfa_reset_requests(status, created_at);
ALTER TABLE public.mfa_reset_requests ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON public.mfa_reset_requests FROM PUBLIC;

DO $grant$
DECLARE
  runtime_role text := current_setting('accounts_repair.runtime_role');
BEGIN
  EXECUTE format('GRANT SELECT, INSERT, UPDATE ON public.mfa_reset_requests TO %I', runtime_role);
  EXECUTE format('CREATE POLICY mfa_reset_runtime ON public.mfa_reset_requests TO %I USING (true) WITH CHECK (true)', runtime_role);
END
$grant$;
COMMIT;
