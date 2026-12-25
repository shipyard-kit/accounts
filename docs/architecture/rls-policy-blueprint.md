# RLS Policy Blueprint (`shipyard-kit/accounts`)

> [!IMPORTANT]
> This document is a **read-only audit and design blueprint**. It does **NOT** modify live databases, frozen migrations (`<= 2026122301`), or Go runtime handlers. All SQL snippets below are **reference templates** for a future reviewed `ControlledMigrate` rollout — do not execute them blindly in production.

## 1. Verified Audit Summary

- **Source snapshot**: [`sql/init/accounts-native.sql`](../../sql/init/accounts-native.sql) (4,618 lines)
- **Manifest**: [`sql/init/accounts-native.manifest.json`](../../sql/init/accounts-native.manifest.json)
  - `migration_version`: `2026122401`
  - `business_table_count`: `84`
  - `schema_sha256`: `a2ec848e6d7f2f5b6d86350642230a291152ad483be124baeaf4413d33fc6f4b`
- **Total `CREATE TABLE` statements**: `84`
- **Tables with `ENABLE ROW LEVEL SECURITY`**: **`15`**
- **Tables with `FORCE ROW LEVEL SECURITY`**: **`0`**
- **`CREATE POLICY` statements in `sql/init/accounts-native.sql`**: **`0`**
- **`CREATE POLICY` / `ALTER POLICY` / `DROP POLICY` statements in `sql/migrations/*.sql`**: **`0`**
- **Migrations `> 2026122301` (`2026122302`, `2026122303`, `2026122401`)**: none enable RLS or add policies.

### Why Zero-Policy RLS Matters

1. **Non-owner runtime roles are default-denied**: In PostgreSQL, enabling RLS with zero policies denies all `SELECT`/`INSERT`/`UPDATE`/`DELETE` rows for any role that is neither the table owner nor `SUPERUSER`/`BYPASSRLS`.
2. **Owner / `BYPASSRLS` connections bypass RLS silently**: While the runtime connects as table owner or a privileged role, RLS provides no tenant or row-level isolation at all.
3. **Existing catalog guard already checks this**: [`internal/migrate/native_runtime_rls_postgres_test.go`](../../internal/migrate/native_runtime_rls_postgres_test.go) (`TestRuntimePolicyVisibilityPostgres`) verifies that a non-owner, `NOBYPASSRLS` runtime role fails `validateBusinessTargetCatalog` when an RLS-enabled table lacks a policy or has a restrictive/write-denying policy.

## 2. Exact Verified Inventory (15 RLS-Enabled Tables)

Every row below was parsed directly from [`sql/init/accounts-native.sql`](../../sql/init/accounts-native.sql) (lines 4530–4614) and cross-referenced against `sql/migrations/*.up.sql`.

| # | Table | `CREATE TABLE` Line | `ENABLE RLS` Line | Origin Migration | RLS | `FORCE RLS` | Policies | Pattern | Scope Key / Parent FK | Sensitivity |
|---|---|---:|---:|---|:---:|:---:|:---:|---|---|---|
| 1 | `public.account_lifecycle_events` | L362–L378 | L4530 | `2026092301_account_lifecycle_states.up.sql:66` | YES | NO | 0 | A (direct user) | `user_uuid -> public.users(uuid)` (`ON DELETE RESTRICT`) | Audit / Lifecycle |
| 2 | `public.finance_invoices` | L785–L803 | L4536 | `2026092801_local_finance_ledger.up.sql:116` | YES | NO | 0 | A (direct account) | `account_uuid -> public.users(uuid)`, `subscription_uuid -> public.subscriptions(uuid)` | Finance |
| 3 | `public.finance_operation_events` | L810–L821 | L4542 | `2026092801_local_finance_ledger.up.sql:120` | YES | NO | 0 | B (child via FK) | `operation_id -> public.finance_operations(id)` (`ON DELETE RESTRICT`) | Finance / Audit |
| 4 | `public.finance_operations` | L842–L860 | L4548 | `2026092801_local_finance_ledger.up.sql:119` | YES | NO | 0 | C (global/control) | No user FK (`target_type`, `target_id`) | Finance / Control |
| 5 | `public.finance_payments` | L867–L880 | L4554 | `2026092801_local_finance_ledger.up.sql:117` | YES | NO | 0 | A (direct account) | `account_uuid` + composite FK `(invoice_id, account_uuid, amount_minor, currency) -> public.finance_invoices` | Finance |
| 6 | `public.finance_refunds` | L887–L900 | L4560 | `2026092801_local_finance_ledger.up.sql:118` | YES | NO | 0 | B (child via FK) | `payment_id -> public.finance_payments(id)` (`ON DELETE RESTRICT`) | Finance |
| 7 | `public.mfa_recovery_codes` | L938–L952 | L4566 | `2026092703_mfa_recovery_codes.up.sql:31` | YES | NO | 0 | A (direct user) | `user_uuid -> public.users(uuid)` (`ON DELETE RESTRICT`) | **Secret / Auth** (`code_hash`) |
| 8 | `public.mfa_reset_requests` | L966–L983 | L4572 | `2026102801_mfa_reset_reviews.up.sql:22` | YES | NO | 0 | A (direct user) | `user_uuid -> public.users(uuid)`, `reviewer_uuid -> public.users(uuid)` | **Secret / Auth** (`code_hash`, `mfa_fingerprint`, `email_snapshot`) |
| 9 | `public.network_team_members` | L990–L995 | L4578 | `2026101201_network_teams.up.sql:20` | YES | NO | 0 | A (direct user) | `user_uuid -> public.users(uuid)`, nullable `team_id -> public.network_teams(id)` | Team / Control |
| 10 | `public.network_teams` | L1002–L1011 | L4584 | `2026101201_network_teams.up.sql:19` | YES | NO | 0 | C (global/control) | No user FK (`id`, `name`, `member_limit`, `valid_from`, `valid_until`, `active`) | Team / Control |
| 11 | `public.overlay_config_acks` | L1073–L1081 | L4590 | `2026100601_full_business_legacy_compat.up.sql:44` | YES | NO | 0 | A (direct user) | `user_uuid -> public.users(uuid)`, `(user_uuid, device_id) -> public.overlay_devices` | Overlay / Telemetry |
| 12 | `public.overlay_nodes` | L1233–L1252 | L4596 | `2026100601_full_business_legacy_compat.up.sql:43` | YES | NO | 0 | C (global/control) | No user FK (`id`, `network_id`, `wireguard_public_key`, `transport_uuid`) | **Secret / Control** (`transport_uuid`, `wireguard_public_key`) |
| 13 | `public.password_recovery_challenges` | L1299–L1315 | L4602 | `2026092702_password_recovery_challenges.up.sql:41` | YES | NO | 0 | A (direct user) | `user_uuid -> public.users(uuid)` (`ON DELETE RESTRICT`) | **Secret / Auth** (`secret_hash`, `email_snapshot`) |
| 14 | `public.subscription_lifecycle_states` | L1675–L1685 | L4608 | `2026102001_subscription_lifecycle.up.sql:16` | YES | NO | 0 | A (direct account) | `account_uuid -> public.users(uuid)`, `operation_id -> public.finance_operations(id)` | Finance / Lifecycle |
| 15 | `public.team_agent_enrollments` | L1815–L1824 | L4614 | `2026102002_team_agent_enrollments.up.sql:11` | YES | NO | 0 | C (global/control) | No FK in schema dump (`agent_id`, `suggested_team_id`, `assigned_team_id`) | Team / Control |

**Count verification**: `9` Pattern A + `2` Pattern B + `4` Pattern C = **`15` tables**.

## 3. Three-Role Security Model (`migrator` / `app_rw` / `dba_ro`)

Aligned with the three-role separation standard (`system-db-three-role-security`):

| Role | Responsibility | Key PostgreSQL Attributes | Data & RLS Boundary |
|---|---|---|---|
| `migrator` | Schema owner; executes reviewed DDL via `ControlledMigrate` only. Never used by serving pods. | `NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS` (owns `public` app tables) | Table owner bypasses RLS unless `FORCE ROW LEVEL SECURITY` is enabled. Do **not** set `FORCE ROW LEVEL SECURITY` until migration/backfill jobs have explicit policies tested. |
| `app_rw` | Runtime application DML account for `accountsvc`. | `NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS` | Explicitly granted only required table DML (`SELECT, INSERT, UPDATE` — omit `DELETE` on append-only audit/ledger tables). Governed by explicit RLS policies below. |
| `dba_ro` | Independent read-only audit and diagnostic account. | `NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS` | **Must NOT** hold `pg_read_all_data`, write grants, or `SECURITY DEFINER` write helpers. Use column-level `GRANT SELECT (...)` or redacted views to exclude credential/secret columns (see Section 5). |

### Reference Role Grant Hygiene (Template — Not Applied)

```sql
-- Example template (provisioned by Playbooks/Vault, NOT inside app migrations).
-- Passwords/SCRAM verifiers are supplied via Vault/secret manager, never committed.
CREATE ROLE migrator NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE app_rw   LOGIN   NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE dba_ro   LOGIN   NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;

-- Prevent PUBLIC defaults from leaking privileges.
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC;
```

## 4. Recommended RLS Policy Templates by Pattern

### Decision Gate: Runtime Scoping Mode

Choose **one** policy mode per table before implementing:

- **Mode 1 — Service-Scoped (minimum-change first step)**: Grants `app_rw` explicit policy access (`USING (true) WITH CHECK (true)`) so switching `accountsvc` from owner to non-owner `app_rw` stops failing default-deny while keeping existing Go queries unchanged. Matches the fixture contract tested in `native_runtime_rls_postgres_test.go`.
- **Mode 2 — Session-Scoped Tenant/User Isolation (target hardening)**: Filters rows via transaction-local GUC `NULLIF(current_setting('app.current_user_uuid', true), '')::uuid`. Requires Go middleware/repository code to set `SELECT set_config('app.current_user_uuid', $1, true)` inside each user-scoped transaction, plus a separate narrow policy for explicit admin/background workers (e.g., `current_setting('app.role_context', true) = 'system'`).

Do **not** enable Mode 2 on any table before the Go code reliably sets the session variable on every code path; otherwise user-facing queries silently return zero rows.

### Pattern A — Direct `user_uuid` / `account_uuid` Tables (9 Tables)

Tables:
- Key column `user_uuid`: `account_lifecycle_events`, `mfa_recovery_codes`, `mfa_reset_requests`, `network_team_members`, `overlay_config_acks`, `password_recovery_challenges`
- Key column `account_uuid`: `finance_invoices`, `finance_payments`, `subscription_lifecycle_states`

> Append-only tables (`account_lifecycle_events`, `finance_invoices`, `finance_payments`) should grant `SELECT, INSERT` (no `UPDATE`/`DELETE` unless specifically required by retention/reconciliation workflows).

```sql
-- TEMPLATE ONLY — substitute <table_name> and <owner_col> (`user_uuid` or `account_uuid`).
-- Mode 1 (service-scoped step 1, non-owner app_rw):
CREATE POLICY <table_name>_app_rw_all
    ON public.<table_name>
    FOR ALL
    TO app_rw
    USING (true)
    WITH CHECK (true);

-- Mode 2 (session-scoped target hardening — requires app.current_user_uuid GUC):
CREATE POLICY <table_name>_app_rw_user_scope
    ON public.<table_name>
    FOR ALL
    TO app_rw
    USING (
        current_setting('app.role_context', true) = 'system'
        OR <owner_col> = NULLIF(current_setting('app.current_user_uuid', true), '')::uuid
    )
    WITH CHECK (
        current_setting('app.role_context', true) = 'system'
        OR <owner_col> = NULLIF(current_setting('app.current_user_uuid', true), '')::uuid
    );

-- Audit read-only policy (only for non-secret tables or paired with column grants/views):
CREATE POLICY <table_name>_dba_ro_select
    ON public.<table_name>
    FOR SELECT
    TO dba_ro
    USING (true);
```

Special note for `public.mfa_reset_requests`: it carries both `user_uuid` (subject) and `reviewer_uuid` (admin reviewer). Under Mode 2, reviewer queues must use `app.role_context = 'admin_review'` or an explicit `reviewer_uuid` check.

### Pattern B — Child Tables Joined via Parent FK (2 Tables)

Tables:
- `public.finance_operation_events` (`operation_id -> public.finance_operations(id)`)
- `public.finance_refunds` (`payment_id -> public.finance_payments(id)`)

```sql
-- TEMPLATE ONLY — public.finance_refunds Mode 2 (scoped via parent finance_payments.account_uuid):
CREATE POLICY finance_refunds_app_rw_scope
    ON public.finance_refunds
    FOR ALL
    TO app_rw
    USING (
        current_setting('app.role_context', true) = 'system'
        OR EXISTS (
            SELECT 1
            FROM public.finance_payments p
            WHERE p.id = finance_refunds.payment_id
              AND p.account_uuid = NULLIF(current_setting('app.current_user_uuid', true), '')::uuid
        )
    )
    WITH CHECK (
        current_setting('app.role_context', true) = 'system'
        OR EXISTS (
            SELECT 1
            FROM public.finance_payments p
            WHERE p.id = finance_refunds.payment_id
              AND p.account_uuid = NULLIF(current_setting('app.current_user_uuid', true), '')::uuid
        )
    );

-- TEMPLATE ONLY — public.finance_operation_events (parent finance_operations has no user FK):
CREATE POLICY finance_operation_events_app_rw_system
    ON public.finance_operation_events
    FOR ALL
    TO app_rw
    USING (current_setting('app.role_context', true) = 'system')
    WITH CHECK (current_setting('app.role_context', true) = 'system');

-- Audit read-only (only non-secret columns; consider redacting JSONB payload/error if PII/tokens appear):
CREATE POLICY finance_refunds_dba_ro_select
    ON public.finance_refunds
    FOR SELECT
    TO dba_ro
    USING (true);
```

### Pattern C — Global / Control-Plane / Team Metadata Tables (4 Tables)

Tables:
- `public.finance_operations`
- `public.network_teams`
- `public.overlay_nodes`
- `public.team_agent_enrollments`

None of these 4 tables has a `user_uuid` or `account_uuid` column. Use explicit service-scoped policies for `app_rw`, and restrict `dba_ro` to explicit non-secret columns (especially on `overlay_nodes` and `finance_operations`).

```sql
-- TEMPLATE ONLY — substitute <table_name>:
CREATE POLICY <table_name>_app_rw_service
    ON public.<table_name>
    FOR ALL
    TO app_rw
    USING (true)
    WITH CHECK (true);

CREATE POLICY <table_name>_dba_ro_select
    ON public.<table_name>
    FOR SELECT
    TO dba_ro
    USING (true);
```

## 5. Sensitive Column Restrictions for `dba_ro`

Do **not** grant `SELECT` on full rows of auth/secret tables to `dba_ro`. Instead, grant explicit column lists (or redacted views) excluding hashes, keys, and raw request/response payloads:

| Table | Excluded Columns (Do NOT Grant to `dba_ro`) | Allowed Diagnostic Alternative |
|---|---|---|
| `public.mfa_recovery_codes` | `code_hash` | `SELECT (id, user_uuid, batch_uuid, expires_at, failed_attempts, locked_until, created_at, consumed_at, revoked_at)` |
| `public.mfa_reset_requests` | `code_hash`, `mfa_fingerprint`, `email_snapshot` | `SELECT (id, user_uuid, status, reviewer_uuid, failed_attempts, created_at, expires_at, authorized_at, reviewed_at)` |
| `public.password_recovery_challenges` | `secret_hash`, `email_snapshot` | `SELECT (id, user_uuid, challenge_kind, expires_at, failed_attempts, locked_until, created_at, consumed_at, invalidated_at)` |
| `public.overlay_nodes` | `transport_uuid`, `wireguard_public_key` (unless authorized) | `SELECT (id, network_id, name, role, region, endpoint_host, endpoint_port, transport_type, transport_security, healthy, last_heartbeat, created_at, updated_at)` |
| `public.finance_operations` / `finance_operation_events` | Review `request`, `response`, `payload` JSONB for PII/provider secrets | Redacted view omitting raw provider payloads |

Also ensure `dba_ro` has explicit `statement_timeout` and `lock_timeout` configured at the role level so ad-hoc audit queries cannot exhaust connections or block DDL.

## 6. Live PROD Reconciliation (2026-12-25, PG 18.7)

Read-only inventory against `prod-k3s-v6` (`account` database, PostgreSQL 18.7, `schema_migrations = 2026122401`, active roles: `postgres`, `root`, `accounts_migration`, `operator`, `auditor`, `postgres_exporter`) revealed the following drift across the 15 blueprint tables:

| Group | Count | Tables | Live RLS | Live Policies | Action in `2026122501` |
|---|---:|---|:---:|:---:|---|
| Compliant | **9** | `finance_invoices`, `finance_operation_events`, `finance_operations`, `finance_payments`, `finance_refunds`, `mfa_recovery_codes`, `network_team_members`, `network_teams`, `team_agent_enrollments` | `true` | 2 each (`migration_candidate_access`, `operator_business_access`) | Idempotent no-op |
| Zero-policy RLS gap | **1** | `password_recovery_challenges` | `true` | **0** | Add Mode 1 policies (critical gap closed) |
| RLS disabled | **2** | `account_lifecycle_events`, `subscription_lifecycle_states` | **`false`** | **0** | Add Mode 1 policies and `ENABLE ROW LEVEL SECURITY` |
| Absent on PROD | **3** | `mfa_reset_requests`, `overlay_config_acks`, `overlay_nodes` | N/A | N/A | Guarded via `to_regclass(...) IS NOT NULL` (schema dump only) |

Remediation migration: [`sql/migrations/2026122501_rls_explicit_policies.up.sql`](../../sql/migrations/2026122501_rls_explicit_policies.up.sql) (rollback delta: [`.down.sql`](../../sql/migrations/2026122501_rls_explicit_policies.down.sql)).

Key constraints preserved by `2026122501`:
- **Mode 1 service-scoped only**: creates `migration_candidate_access` (`FOR ALL TO accounts_migration USING (true) WITH CHECK (true)`) and `operator_business_access` (`FOR ALL TO operator USING (true) WITH CHECK (true)`), each guarded by `pg_roles` existence so empty role-free fixtures (CI/dev) succeed.
- **No `FORCE ROW LEVEL SECURITY` / no GUC requirement yet**: `accountsvc` still connects as `postgres` superuser (`5` active connections on `account`); tightening to Mode 2 (`app.current_user_uuid`) requires Go transaction middleware first.
- **No `auditor` full-row `SELECT` policies**: secret tables (`mfa_recovery_codes`, `mfa_reset_requests`, `password_recovery_challenges`, `overlay_nodes`) remain subject to Section 5 column-level exclusions.
- **Native snapshot compatibility**: all 15 tables already declare `ENABLE ROW LEVEL SECURITY` in `sql/init/accounts-native.sql`; empty role-free PG 17 initialization produces the identical schema without embedding role-specific policies.

## 7. Safe Rollout Plan & Companion `CONCURRENTLY` Rule

1. **Pre-flight inventory (read-only)**: In UAT and PROD, inspect `pg_roles`, `pg_class.relrowsecurity`, `pg_class.relforcerowsecurity`, `pg_policies`, and the actual runtime DB role used by `accountsvc`.
2. **Stage 1 (Mode 1 — UAT first)**: Introduce explicit `app_rw` policies via a new reviewed migration (`> 2026122401`) and run `TestRuntimePolicyVisibilityPostgres` plus real non-owner `app_rw` and `dba_ro` allow/deny tests (verify `app_rw` can perform required DML, `dba_ro` is denied DML and excluded secret columns).
3. **Stage 2 (Snapshot sync)**: Re-qualify `sql/init/accounts-native.sql` and `sql/init/accounts-native.manifest.json` per [`sql/init/README.md`](../../sql/init/README.md) so fresh empty DBs include the policies.
4. **Stage 3 (Mode 2 — optional per-table hardening)**: Once Go handlers set transaction-local `app.current_user_uuid` / `app.role_context`, tighten Pattern A/B policies table-by-table behind canary tests.
5. **Rollback**: Keep `migrator` ownership unchanged during initial rollout; if a policy breaks `app_rw`, ship a forward `ControlledMigrate` fix migration dropping/replacing only the offending policy (do not widen `app_rw` to `BYPASSRLS` or `SUPERUSER`).
6. **Transactional DDL constraint**: Because `internal/migrate/controlled.go` runs each `*.up.sql` inside one transaction, new migrations (`> 2026122301`) must **never** contain `CREATE INDEX CONCURRENTLY`, `DROP INDEX CONCURRENTLY`, or `REINDEX CONCURRENTLY`. This invariant is enforced in CI by [`scripts/check_sql_migration_safety.py`](../../scripts/check_sql_migration_safety.py) inside [`.github/workflows/sql-migration-lint.yml`](../../.github/workflows/sql-migration-lint.yml).
