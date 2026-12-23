# Single-Writer Boundary & Decoupling Matrix

Updated: `2026-12-23`

This document records the authoritative production write owner for each shared domain currently touched by `shipyard-kit/accounts`, the decoupling flags controlling legacy HTTP surfaces, and the prerequisites required before deleting remaining transitional modules.

## Authoritative Write Ownership Matrix

| Domain / Table Group | Current Live Write Owner | Status of `accounts` Code | Target Owner | Notes |
| --- | --- | --- | --- | --- |
| Identity, Auth, Sessions, MFA, RBAC, Personal/Team Tenant Membership | `shipyard-kit/accounts` | Authoritative (`api/auth*`, `api/users*`, `internal/auth`) | `shipyard-kit/accounts` | Core shared SaaS control-plane kernel. |
| Stripe Checkout/Webhooks, Apple IAP Notifications, Public Plans, Entitlements (`billing_*`, `subscriptions`, `entitlements`) | `shipyard-kit/accounts` | **Active live single-writer** (`api/billing_*.go`, `api/entitlements.go`, `api/channel_entitlements.go`), gated via `ACCOUNTS_ENABLE_LEGACY_BILLING_ROUTES` (default `true` until cutover) | `shipyard-kit/billing-service` (after reconciliation cutover) | **DO NOT delete** until payment webhook replay, refund/renewal parity, and entitlement diff verification complete against production shadow traffic. Core API v1 `/v1/*` routes remain active regardless of this gate. |
| Usage Snapshots & Idempotent Minute Ledger | `shipyard-kit/billing-service` | Read/summary proxy only | `shipyard-kit/billing-service` | Separate FinOps ledger responsibility. |
| XConnect Zero Overlay Control Plane (`/api/overlay*`, `/api/internal/overlay/*`) | `shipyard-kit/xconnect-controller` | **HTTP handlers removed** (`api/overlay*.go`, `api/internal_overlay.go` deleted; `internal/overlay` schema structs retained for shared PG17 native schema compatibility) | `shipyard-kit/xconnect-controller` | Legacy route registration completely removed from `api/api.go` and `cmd/accountsvc/main.go`. |
| Legacy Agent-Server Node Control Plane (`/api/agent-server/v1/*`, `/api/agent/nodes`, `/api/internal/nodes/heartbeat`) | `shipyard-kit/xconnect-controller` | Gated off in production via `ACCOUNTS_ENABLE_LEGACY_AGENT_SERVER_ROUTES=false` | `shipyard-kit/xconnect-controller` | Code default remains `true` for backward-compatible local setups; production GitOps disables it. |
| Marketing Campaigns, Onboarding & Email Preferences | `shipyard-kit/marketing-email-service` (cutover in progress) | Gated via `ACCOUNTS_ENABLE_LEGACY_MARKETING_EMAIL_ROUTES` / `ACCOUNTS_ENABLE_MARKETING_EMAIL_WORKER` | `shipyard-kit/marketing-email-service` | Transactional auth mail (verification / password reset) stays in `accounts`. |
| Shared Task Sessions & Run Scheduler (`/api/task-sessions*`, `/api/v1/namespaces*`, `/api/v1/sessions*`, `/api/internal/task-scheduler/*`) | `shipyard-kit/accounts` (durable DB facade for stateless `xworkmate-profile-bridge`; `task-session-orchestrator` is standby/worker) | Gated via `ACCOUNTS_ENABLE_LEGACY_TASK_SESSION_ROUTES` (default `true` until GitOps flips) | `shipyard-kit/task-session-orchestrator` | Flipping `ACCOUNTS_ENABLE_LEGACY_TASK_SESSION_ROUTES=false` in GitOps cleanly returns `404` without affecting `/.well-known/jwks.json` or `/api/billing/plans`. |
| Edge / AI Gateway Routing (APISIX contract fields removed) | `cloud-neutral-infra/fluxgate` | **Removed** (`apisix_url`, `ApisixURL`, `tokenConfigured.apisix` dropped in migration `2026122301`; Wave 5 audit confirmed zero remaining Go/API/JSON refs — migration files remain untouched to preserve `sql/init/accounts-native.manifest.json` checksums) | `cloud-neutral-infra/fluxgate` | `shipyard-kit/frontend-router` is archived. |

## Decoupling Feature Flags (`cmd/accountsvc/main.go`)

| Env Var | Code Default | Production Expectation | Affected Route Groups |
| --- | --- | --- | --- |
| `ACCOUNTS_ENABLE_LEGACY_AGENT_SERVER_ROUTES` | `true` | `false` | `/api/agent-server/v1/*`, `/api/agent/nodes`, `/api/internal/nodes/heartbeat`, `/api/observability/internal/xconnect/identity` |
| `ACCOUNTS_ENABLE_LEGACY_MARKETING_EMAIL_ROUTES` | `true` | Flip after cutover | `/api/auth/email-preferences`, `/api/auth/email-unsubscribe`, `/api/auth/admin/email-campaigns*`, `/api/auth/admin/email-onboarding*` |
| `ACCOUNTS_ENABLE_MARKETING_EMAIL_WORKER` | `true` | Flip with routes | Background marketing email lease worker |
| `ACCOUNTS_ENABLE_LEGACY_TASK_SESSION_ROUTES` | `true` | Flip after `task-session-orchestrator` activation | `/api/task-sessions*`, `/api/v1/namespaces*`, `/api/v1/sessions*`, `/api/internal/task-scheduler/*` |
| `ACCOUNTS_ENABLE_LEGACY_BILLING_ROUTES` | `true` | Flip after `billing-service` shadow reconciliation cutover | `/api/auth/subscriptions*`, `/api/auth/stripe/*`, `/api/auth/referrals*`, `/api/auth/admin/referrals/*`, `/api/auth/admin/billing/*`, `/api/auth/admin/users/:userId/plan-group`, `/api/auth/admin/users/plan-groups/batch`, `/api/auth/admin/users/subscription-records`, `/api/billing/*`, `/api/referrals/campaign`, `/api/account/apple/*`, `/api/account/billing/summary` |

Note: `ACCOUNTS_ENABLE_LEGACY_OVERLAY_ROUTES` has been removed permanently alongside the legacy Overlay HTTP handlers.

## Prerequisites Before Moving `billing_*.go` / `entitlements.go`

1. Full read-only shadow comparison between `accounts` entitlement rows and `billing-service` projection across active tenants.
2. Verified idempotent replay for duplicate/out-of-order Stripe webhooks and Apple IAP notifications, including renewals and refunds.
3. Single-writer cutover runbook with explicit rollback and post-cutover reconciliation receipt (zero double-grants / zero lost cancellations).
4. Dedicated `ACCOUNTS_ENABLE_LEGACY_BILLING_ROUTES` gate (implemented; default `true`) verified in CI for both `true` and `false` before toggling in GitOps or removing legacy Billing HTTP handlers.
