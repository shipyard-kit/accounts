# accounts.svc.plus

Cloud Neutral Toolkit 的账号与身份服务 (Account Service).

> A production-oriented account service for sign-in, sessions, MFA, and agent coordination.

## 部署要求 (Deployment Requirements)

| 维度 | 要求 / 规格 | 说明 |
|---|---|---|
| 网络 | 可访问的 API 域名 (可选) | 生产建议配置 `server.publicUrl` |
| 端口 | `:8080` | API 服务默认监听端口 |
| 数据库 | PostgreSQL | 存储账号/会话/状态等核心数据 |
| 缓存 (可选) | Redis | `session.cache=redis` 时需要 |
| 最低 | 1 CPU / 1GB RAM | 开发/小规模 |
| 推荐 | 2 CPU / 2GB RAM | 生产建议 |

### 数据库连接配置

VPS 自建 PostgreSQL 继续使用各环境 YAML 中的 `store.dsn`。接入 Supabase
Cloud 时，由部署运行时注入 `SUPABASE_CONNECT_URI`，它会覆盖文件中的 DSN；
`SUPABASE_CONNECT_URL` 仅作为兼容别名；当使用环境变量驱动配置时，
`DATABASE_URL` 作为通用业务层 fallback。迁移/备份连接不得写入这些运行时变量。

运行时应注入 `DATABASE_SESSION_POOLER_URL` 对应的 Session pooler URI；
`DATABASE_DIRECT_URL` 只供 schema/DDL、迁移和备份作业使用，不得注入普通服务。

### 有界数据库升级

UAT 等需要一次只执行一个已审查迁移的场景，使用
`migratectl controlled-migrate`，并通过 `ACCOUNTS_MIGRATION_DSN` 注入迁移专用
连接。该命令要求精确起始版本、紧邻的目标版本及对应 `.up.sql` SHA-256；普通
`migratectl migrate` 保持现有行为。接口、镜像内二进制和执行步骤见
[有界迁移 Runbook](docs/migrations/controlled-migrate.md)。

当注入 `SUPABASE_CONNECT_URI`（或兼容别名 `SUPABASE_CONNECT_URL`）时，容器会直连
Supabase pooler，且不会启动或等待本地 stunnel。stunnel client 只用于自建 PostgreSQL
经 `DB_TLS_HOST` / `DB_TLS_PORT` 连接远端 stunnel server 的部署形态。

### 部署边界

`accounts` 是容器化业务 API，只支持 VPS（Caddy/Docker）和 Cloud Run
运行路径；本仓库不包含 Wrangler、Cloudflare Worker 源码或 Cloudflare
Workers 部署流水线。

Cloudflare Workers 仅由
`ai-workspace-service/edge-gateway.svc.plus` 的 `edge-gateway` 负责，作为
统一入口调度 VPS 与 Cloud Run。Cloudflare Dashboard 中若仍存在名为
`accounts` 的 Workers Builds 项目，应将该项目与本仓库解除 Git 集成，不能
把 Accounts 发布误当成 Edge Gateway 发布。

### CI/CD 部署前置条件 (Vault JWT Role)

`.github/workflows/pipeline.yml` 的 `deploy` / `validate` job 用
`hashicorp/vault-action@v4`（`method: jwt`，OIDC，无长期 GitHub secret）读取
`kv/accounts.svc.plus` 下的部署期 token：

| Vault key (`kv/data/accounts.svc.plus`) | 用途 | 映射到的部署变量 |
|---|---|---|
| `INTERNAL_SERVICE_TOKEN` | accounts → xworkmate-bridge 的服务间鉴权 | `BRIDGE_AUTH_TOKEN` |
| `XCONNECT_OBSERVABILITY_SEARCH_TOKEN` | Grafana diagnostics → Accounts 的 email/Proxy UUID 匿名引用解析；仅授权身份解析路由 | `xconnect-observability-search-token`（Cloud Run Secret Manager）或 Ansible Vault 变量 |
| `BRIDGE_REVIEW_AUTH_TOKEN` | Apple 审核只读账号 `review@svc.plus` 专用 bridge token | `BRIDGE_REVIEW_AUTH_TOKEN` |

在 Vault 中必须预先配置好对应的 JWT role，否则 pipeline 会自动退回到
`secrets.BRIDGE_AUTH_TOKEN` / `secrets.BRIDGE_REVIEW_AUTH_TOKEN` 作为临时
fallback。本机需要先装 `vault` CLI，并对目标 Vault 完成 `vault login`
（或设好 `VAULT_ADDR` / `VAULT_TOKEN`）：

```bash
brew tap hashicorp/tap
brew install hashicorp/tap/vault

# accounts 服务运行时读写 xworkmate/* 密钥用的 policy —— CI 每次部署会以
# 这个 policy 铸造一个新的 runtime token 写入主机(见下)
vault policy write xworkmate-accounts - <<'EOF'
path "kv/data/xworkmate/*" {
  capabilities = ["create", "read", "update"]
}
path "kv/metadata/xworkmate/*" {
  capabilities = ["read", "list"]
}
EOF

vault policy write github-actions-accounts - <<'EOF'
path "kv/data/accounts.svc.plus" {
  capabilities = ["read"]
}
path "kv/metadata/accounts.svc.plus" {
  capabilities = ["read", "list"]
}

# Stripe 密钥域(SANDBOX_*/PROD_* 两对,deploy 时按 STRIPE_MODE 选取)
path "kv/data/billing-service" {
  capabilities = ["read"]
}
path "kv/metadata/billing-service" {
  capabilities = ["read", "list"]
}

# 允许 CI 为 accounts 服务铸造 orphan runtime token
# (sudo 同时授权 orphan 创建与跨 policy 赋权)
path "auth/token/create-orphan" {
  capabilities = ["create", "update", "sudo"]
}
EOF

vault write auth/jwt/role/github-actions-accounts - <<'EOF'
{
  "role_type": "jwt",
  "user_claim": "repository",
  "bound_audiences": ["vault"],
  "bound_claims_type": "glob",
  "bound_claims": {
    "repository": "ai-workspace-services/accounts",
    "sub": "repo:ai-workspace-services/accounts:*"
  },
  "token_policies": ["github-actions-accounts"],
  "token_ttl": "20m",
  "token_max_ttl": "30m"
}
EOF
```

`workflow_dispatch` 里的 `secrets.BRIDGE_AUTH_TOKEN` /
`secrets.BRIDGE_REVIEW_AUTH_TOKEN` 仍然是 Vault 读取失败时的 fallback，长期
应以 Vault 值为准。

**手动触发时的 Vault fallback**：OIDC role（`github-actions-accounts`）失效或
需要临时排障时，`workflow_dispatch` 提供两个可选 input：

| Input | 作用 |
|---|---|
| `vault_addr` | 覆盖默认 `https://vault.svc.plus`；只在 `vault_token` 也填了才生效 |
| `vault_token` | 提供后 `Load Vault secrets` 改用 `method: token` 直接鉴权，跳过 OIDC role |

⚠️ **`vault_token` 会明文出现在这次 run 的 Inputs 摘要里** —— GitHub 不会像
对待 repo/org secret 那样自动打码 `workflow_dispatch` 的手动输入，pipeline
里加的 `::add-mask::` 只能防止它出现在后续步骤日志中，防不住触发页本身的
回显。因此：

- 只在 OIDC role 确认坏掉、需要临时验证时用，不要作为常规部署方式；
- 用完后到 Vault 里 revoke 这个 token；
- 优先修 `github-actions-accounts` role 本身（policy / bound_claims 见上），
  而不是长期依赖这个 fallback。

**运行时 token 自动轮换**：`XWORKMATE_VAULT_TOKEN`（accounts 服务运行时读取
`xworkmate/*` 密钥用的 Vault token）**不需要手工管理**。deploy job 的
`Mint Runtime Vault Token` 步骤在每次部署时用 OIDC job token 通过
`auth/token/create-orphan` 铸造一个 orphan periodic token（`period: 768h`，
policy `xworkmate-accounts`），playbook 将其写入主机 `app.env` 并重建容器。
注意：

- 当 Vault 认证可用但 `auth/token/create-orphan` 铸造失败时，deploy 仍会
  fail（防止带着失效 token 静默上线——这正是 2026-07-12 review 账号同步
  事故的根源）；如果 Vault 认证本身不可用，workflow 会退回到 GitHub secrets
  并跳过这一步，部署继续进行；
- token 有效期 32 天（768h），每次部署都会换新——只要部署间隔不超过 32 天
  就永远新鲜；若长时间不部署，手动触发一次 `workflow_dispatch` 即可续期；
- 旧 token 不主动 revoke，到期自然失效。

### CI 临时 PostgreSQL 验证与镜像发布

CI 中的四项 PostgreSQL 验证均在 GitHub Actions 的临时 PostgreSQL 17
实例中执行，不连接 UAT/生产数据库，也不修改线上数据。四项检查彼此并行，
全部通过后进入 Build 矩阵；Build 只生成一次 Accounts 镜像归档，随后由发布
矩阵分别推送到 GitHub Container Registry 和 GCP Artifact Registry。

| 检查项 | 实际用途 |
|---|---|
| `Native Schema Initialization` | 验证原生 PostgreSQL schema、初始化逻辑和迁移保护；创建临时 `account` 数据库。 |
| `Managed Database Runtime` | 验证 Accounts 在托管数据库模式下的启动、只读能力、数据库角色和连接配置，并编译服务。 |
| `Full Business Transfer` | 在临时数据库中验证完整业务数据迁移、字段可见性、批处理、回滚和旧数据兼容性。 |
| `Account Lifecycle Migration` | 在临时 PostgreSQL 中验证账户生命周期迁移、财务账本迁移、重复执行幂等性和兼容性。 |

流水线结构收敛为 3 个 Job 定义：

```text
pre_check 矩阵：Prep + 四项临时 PostgreSQL 验证
        ↓
Build 矩阵：生成带完整 SHA 的 Accounts 镜像归档
        ↓
发布矩阵：GitHub Container Registry / GCP Artifact Registry / Release Manifest
```

CI 通过只表示数据库初始化、运行时角色控制、业务数据迁移和历史数据兼容性
满足构建门禁；不等同于线上数据库已经完成迁移或服务已经完成部署验收。

## 快速开始 (Quickstart)

### 一键初始化 (Setup Script)

```bash
curl -fsSL "https://raw.githubusercontent.com/cloud-neutral-toolkit/accounts.svc.plus/main/scripts/setup.sh?$(date +%s)" \
  | bash -s -- accounts.svc.plus --mode process --deploy
```

Docker 部署模式：

```bash
curl -fsSL "https://raw.githubusercontent.com/cloud-neutral-toolkit/accounts.svc.plus/main/scripts/setup.sh?$(date +%s)" \
  | bash -s -- accounts.svc.plus --mode docker --deploy
```

Cloud Run 部署模式：

```bash
curl -fsSL "https://raw.githubusercontent.com/cloud-neutral-toolkit/accounts.svc.plus/main/scripts/setup.sh?$(date +%s)" \
  | bash -s -- accounts.svc.plus --mode cloudrun
```

单机 `process` / `docker` 模式默认会写入 Caddy 站点配置到 `/etc/caddy/conf.d/accounts.svc.plus.conf`，并反向代理到本机 `127.0.0.1:8080`。

### 本地运行 (Local Dev)

```bash
cp .env.example .env
make dev
```

## 提交前同步要求 (Pre-Commit Sync Requirement)

控制仓库中的 `subrepos/accounts.svc.plus` 在每次提交前，必须先同步当前线上运行实例。

线上实例命名规则：

- `<server-name>-<hostname-or-env>-<git-commit-short-id>.<domain>`

例如：

- `accounts-us-xhttp-2886a64.svc.plus`

执行要求：

```bash
cd /Users/shenlan/workspaces/cloud-neutral-toolkit/github-org-cloud-neutral-toolkit/subrepos/accounts.svc.plus

# 1. 确认线上当前运行 revision / image
ssh root@us-xhttp.svc.plus 'docker ps --format "table {{.Names}}\t{{.Image}}\t{{.RunningFor}}" | grep accounts'

# 2. 动态定位当前 active accounts 实例并核对 compose 目录与镜像 tag
ssh root@us-xhttp.svc.plus '
name=$(docker ps --format "{{.Names}}" | grep "^accounts-" | head -n 1) &&
echo "$name" &&
sed -n "1,80p" "/opt/cloud-neutral/accounts/${name}/docker-compose.yml"
'

# 3. 再开始本地提交
git status
```

如果线上 revision 已变化，应先以新的 `<server-name>-<hostname-or-env>-<git-commit-short-id>.<domain>` 实例为准完成同步，再提交本地改动。

## Stripe 配置 (Stripe Billing Setup)

Stripe 相关服务端能力现在由 `accounts.svc.plus` 承担，包括：

- Checkout Session 创建
- Customer Portal 跳转
- Webhook 验签与订阅状态回写

需要的环境变量：

| 变量 | 用途 |
| --- | --- |
| `STRIPE_SECRET_KEY` | Stripe API secret key |
| `STRIPE_MODE` | Optional `test`/`sandbox` or `live`; must match the secret or restricted API key. When omitted, the mode is derived from the supported key type. Unknown keys or a mismatch disable Stripe. |
| `STRIPE_WEBHOOK_SECRET` | Stripe webhook endpoint secret |
| `STRIPE_ALLOWED_PRICE_IDS` | 允许下单的 `price_...` 白名单，逗号分隔 |

联调说明见 `docs/usage/stripe-billing.md`。

## 核心特性 & 技术栈 (Features & Tech Stack)

核心特性：
- 账号体系：注册/登录/会话/角色与权限
- 安全能力：邮件验证、TOTP MFA（可选）
- Agent 协同：与节点/控制面协作的同步与状态上报
- 多部署形态：本地/VM、Docker、Cloud Run（含 stunnel sidecar 示例）

技术栈：
- Go + Gin
- PostgreSQL (primary store)
- Redis (optional session cache)
- stunnel (optional secure DB connectivity; Cloud Run example included)

## 说明文档 (Docs)

- 文档入口：`docs/README.md`
- 快速开始：`docs/getting-started/quickstart.md`
- 配置说明：`docs/usage/config.md`
- Stripe 联调：`docs/usage/stripe-billing.md`
- 部署方式：`docs/usage/deployment.md`
- API 参考：`docs/api/overview.md`
- 运维：`docs/operations/monitoring.md`, `docs/operations/troubleshooting.md`
- Runbooks：`docs/Runbook/README.md`

## CI/CD 与 Vault 鉴权 (Vault OIDC Role)

本仓库的持续集成流水线 (`.github/workflows/ci-pipeline.yml`) 使用 GitHub Actions OIDC 机制与 HashiCorp Vault (`vault.svc.plus`) 进行无密钥身份认证。

为了遵循最小权限原则（Least Privilege）和环境隔离，本仓库的 CI 拥有独立的 Vault Policy 和 Role，具体安全约束如下：

1. **凭据访问范围（路径隔离）**
   - CI 流水线仅拥有 `kv/data/CICD` 的**只读**权限。
   - 该路径仅包含基础的公共服务凭据（例如 GHCR_USERNAME 和 GHCR_TOKEN），用于构建完成后推送镜像。
   - CI 无法读取任何环境特有的底层云资源凭据、Terraform State 或主机 SSH 部署私钥。

2. **身份铸造限制（绑定收紧）**
   - 本服务在 Vault 中对应 3 个独立环境的 Role（`sit`、`uat`、`prod`）。
   - **`job_workflow_ref` 白名单钉死**：Vault 强制校验调用方的流水线文件。只有本仓库白名单内的流水线（即 `ci-pipeline.yml`）发起的请求才能成功换取 Token。
   - 仓库内任何人**新增**或**重命名**未经授权的 workflow 文件，皆无法绕过限制获取凭据。

> **⚠️ 排障指南 (403 Forbidden)**
> 如果 CI 流水线在 `Fetch Vault Secrets` 步骤报 `403` 权限拒绝，请确认：
> 1. 请求的凭据路径是否超出了 `kv/data/CICD` 层的范围。
> 2. 流水线文件名称或仓库名称是否发生了变更。
> 
> 如果确需修改流水线名称，必须由管理员在 `platform-ops-toolkit` 仓的 `docs/tasks/vault_service_repo_roles.sh` 中更新白名单，并重新对 Vault 服务端执行该脚本。

## TODO（Apple IAP 1.2.0 后端计费计划）

详见 [`docs/tasks/2026-12-05-apple-iap-billing-plan.md`](docs/tasks/2026-12-05-apple-iap-billing-plan.md)（当前仅规划归档，待 M1 前置确认后启动实施）：

- [ ] **前置准备（M1）**：确认 App Store Connect Paid Applications 协议生效；确定 3 个 SKU（`PLUS-MONTHLY-2026` / `PRO-MONTHLY-V2` / `PRO-YEARLY-V2`）的 `apple_product_id`；将 `.p8` 等凭据写入 Vault `kv/prod/payments/apple-iap` 并经 `gitops` ESO 注入；确认 Cloudflare WAF 放行 `POST /api/billing/apple/notifications`
- [ ] **Schema 与 PG17 兼容**：同步更新 `sql/migrations/`、`sql/init/accounts-native.sql`、`sql/compat/target-scope-upgrade.sql` 与 `internal/migrate/target_scope_upgrade_postgres_test.go`（`billing_plans.apple_product_id`、`apple_iap_notifications`、`subscriptions` 防串号唯一索引）
- [ ] **核心服务与接口（M2）**：实现 `internal/appleiap`（Apple Root CA - G3 `x5c` JWS 验签、Production/Sandbox 双环境隔离打标、`price / 10` 换算、Server API 查单）、`POST /api/billing/apple/verify` 与 `POST /api/billing/apple/notifications`
- [ ] **存量兼容与 5.1.1(v) 联动**：在 `api/api.go` / `api/billing_refund_*.go` / `api/account_deletion.go` 中处理 Stripe 互斥、`provider == "apple"` 取消指引以及账号注销活跃订阅提示
- [ ] **验证与灰度上线**：补齐 Go 单测、本地 PostgreSQL 17 预检、经 GitOps PR + Flagger 渐进发布，并用 Apple `Request a Test Notification` 验证双向 Webhook 连通
### XConnect review access

Set `XCONNECT_REVIEW_ACCOUNT_UUID_SHA256` on all Accounts replicas to the 64 lowercase hex digits of SHA-256 over the raw Accounts UUID string of `review@svc.plus` (no newline or normalization). Keep the UUID out of GitOps and logs. There is no plaintext fallback. Admins grant or revoke access by adding or removing `Review` through the existing user groups editor (preserve other groups), and can optionally bound the active UTC review time window via `PUT /api/auth/admin/users/{userId}/subscription-validity` (`validFrom` / `validUntil`). Only the active, verified, unarchived pinned account with the `Review` group inside its configured window qualifies. The public node ID and entry host must both be `us-xconnect-01.svc.plus`. Active review access keeps `review@svc.plus` whitelisted without traffic limits, arrears, suspension, or expiry downgrade on that public node; removing `Review` or closing the time window fails closed immediately (even with Beta, User, segment:whitelist:free or node email allowances). Existing billing history and stored group assignments are preserved. Rotation requires the UUID pin and verified review email even when the group is absent or outside the window.

An administrator can manually POST `/api/auth/admin/users/{userId}/rotate-review-password` with an admin Bearer session over HTTPS before each review. The no-store response contains the new random password once. Transfer it to App Review Information securely. Rotation invalidates Accounts sessions, not previously exported VPN credentials. No scheduled rotation.

## License

[![License: MITNC-1.0](https://img.shields.io/badge/License-MITNC--1.0-red.svg)](https://github.com/the-shop/mitnc/blob/main/LICENSE)

- **Primary License**: [Apache-2.0](LICENSE)
- **Supplemental Addendum**: [NO CLAUDE License (`MITNC-1.0`)](LICENSE-MITNC-1.0) (upstream reference: <https://github.com/the-shop/mitnc>)
- **SPDX Expression**: `Apache-2.0 AND LicenseRef-MITNC-1.0`

The supplemental `MITNC-1.0` addendum applies to Shipyard original works and modifications only. It is a source-available addendum (not OSI-approved open source); existing upstream and third-party license notices remain intact.
