# Accounts Service Plus / 账号与身份服务

This `docs/` directory now has a bilingual canonical layer for the current repository state.

本 `docs/` 目录现已补齐双语规范层，用于承接当前仓库状态下的核心文档。

## Quick Entry / 快速入口

- Coverage checklist / 覆盖检查矩阵: `docs/DOC_COVERAGE.md`
- GitHub OAuth setup / GitHub 登录配置: `docs/OAUTH_GITHUB_SETUP.md`
- Tasks & roadmap / 任务归档与规划: `docs/tasks/README.md`
- Apple IAP 1.2.0 plan / Apple IAP 后端规划: `docs/tasks/2026-12-05-apple-iap-billing-plan.md`
- English index / 英文入口: `docs/en/README.md`
- 中文入口 / Chinese index: `docs/zh/README.md`

## Active TODO / 进行中规划

- [ ] **Apple IAP 1.2.0 后端计费（M2，待启动）**：见 `docs/tasks/2026-12-05-apple-iap-billing-plan.md`（Schema 迁移、JWS 验签、`/api/billing/apple/verify`、Server Notifications V2 Webhook、PG17 预检与 TestFlight 联调）

## Canonical Bilingual Pages / 双语规范页

- `docs/en/architecture.md` / `docs/zh/architecture.md`
- `docs/en/design.md` / `docs/zh/design.md`
- `docs/en/deployment.md` / `docs/zh/deployment.md`
- `docs/en/user-guide.md` / `docs/zh/user-guide.md`
- `docs/en/developer-guide.md` / `docs/zh/developer-guide.md`
- `docs/en/vibe-coding-reference.md` / `docs/zh/vibe-coding-reference.md`

## Current Repo Context / 当前仓库背景

- Root README: `accounts.svc.plus`
- Previous docs index: `XWorkmate Account Service 文档`
- Manifest evidence / 构建清单: go.mod (`account`)
- Active code and ops directories / 当前主要目录: `cmd/`, `internal/`, `api/`, `accountsvc/`, `deploy/`, `ansible/`, `scripts/`, `tests/`, `sql/`, `config/`

## Existing Docs To Reconcile / 需要继续归并的现有文档

- `Runbook/Feature-Sandbox-Mode-and-Sync-Fix.md`
- `Runbook/Fix-Agent-404-And-UUID-Change.md`
- `Runbook/Fix-CloudRun-Stunnel-Startup-Failure.md`
- `Runbook/Fix-Rotating-UUID-Sync-Archive-2026-02-06.md`
- `Runbook/README.md`
- `Runbook/Security-Scrubbing-Archive-2026-02-06.md`
- `SMTP_GMAIL_SETUP.md`
- `advanced/customization.md`
- `advanced/performance.md`
- `advanced/scalability.md`
- `advanced/security.md`
- `api/auth.md`
