# Apple IAP 1.2.0 后端计费实施方案（Schema / 接口 / 测试）

> **Status**: 📋 规划中（仅归档方案，暂不执行）
> **Date**: 2026-12-05
> **Related PRs / Docs**:
> - 本仓前置：`accounts` [#363](https://github.com/ai-workspace-services/accounts/pull/363) [MERGED] · Stripe 计费 P1 [`2026-07-11-stripe-billing-p1.md`](2026-07-11-stripe-billing-p1.md)
> - 客户端总览与 1.2.0 跨仓规划：[`xconnect-app` `docs/app-store-workflow/2026-12-05-apple-iap-v1.2.0-plan.md`](https://github.com/ai-workspace-xstream/xconnect-app/blob/main/docs/app-store-workflow/2026-12-05-apple-iap-v1.2.0-plan.md)

---

## 1. 服务归属与架构边界

- **归属服务**：全部 Apple IAP 校验、Webhook 接收、订阅状态机与配额下发继续落在 `ai-workspace-services/accounts`（`accounts.svc.plus`），**不迁入 `billing-service`**。
- **底座复用**：
  - 复用 `public.billing_plans`（严格保持 `plan_id` 为唯一内部业务主键，满足 `internal/billingcatalog/catalog_test.go` 契约）；
  - 复用 `public.subscriptions`、`public.subscription_records`、`public.subscription_lifecycle_states` 与 `api/entitlements.go`（含 PGMQ `billing_events` 事件队列）；
  - 复用 `public.finance_invoices`、`public.finance_payments`、`public.finance_refunds` 幂等账本。
- **公网入口**：`https://accounts.svc.plus/api/billing/apple/*` 经 `prod-k3s-v6` 网关暴露；上线前须确认 Cloudflare WAF / Bot Fight Mode 不拦截 Apple 服务器发往 `POST /api/billing/apple/notifications` 的请求。

---

## 2. 数据库 Schema 变更计划（PostgreSQL 17 兼容）

### 2.1 强制同步清单（防止 PG17 Pre-check 失败）
凡涉及 Schema 变更，正式实现阶段必须**同步修改以下 4 处**并在本地 PostgreSQL 17 实跑预检测试：
1. `sql/migrations/<YYYYMMDD01>_apple_iap_billing.up.sql`（及对应 `.down.sql`）
2. `sql/init/accounts-native.sql`
3. `sql/compat/target-scope-upgrade.sql`
4. `internal/migrate/target_scope_upgrade_postgres_test.go`（如涉及兼容表/约束/触发器调整）

### 2.2 规划 DDL 草案（仅设计参考，暂未写入迁移目录）

#### (1) `billing_plans` 增加 Apple Product ID 映射
```sql
ALTER TABLE public.billing_plans
  ADD COLUMN IF NOT EXISTS apple_product_id text;

CREATE UNIQUE INDEX IF NOT EXISTS billing_plans_apple_product_id_uidx
  ON public.billing_plans (apple_product_id)
  WHERE apple_product_id IS NOT NULL AND apple_product_id <> '';
```
- 首期规划上架 IAP 的 3 个自动续费 SKU：
  - `PLUS-MONTHLY-2026`（¥30/月）
  - `PRO-MONTHLY-V2`（¥50/月）
  - `PRO-YEARLY-V2`（¥500/年）
- 不上架 `CUSTOM-NODE-MONTHLY-2026` 与 `CUSTOM-AI-CONSULT-2026`。

#### (2) 新增 `apple_iap_notifications` 幂等审计表
参照现有 `public.stripe_webhook_events` 结构设计：
```sql
CREATE TABLE IF NOT EXISTS public.apple_iap_notifications (
  notification_uuid text PRIMARY KEY,
  notification_type text DEFAULT ''::text NOT NULL,
  subtype text DEFAULT ''::text NOT NULL,
  environment text DEFAULT ''::text NOT NULL,
  original_transaction_id text DEFAULT ''::text NOT NULL,
  transaction_id text DEFAULT ''::text NOT NULL,
  payload jsonb DEFAULT '{}'::jsonb NOT NULL,
  status text DEFAULT 'received'::text NOT NULL,
  last_error text DEFAULT ''::text NOT NULL,
  signed_at timestamp with time zone,
  received_at timestamp with time zone DEFAULT now() NOT NULL,
  processed_at timestamp with time zone
);

CREATE INDEX IF NOT EXISTS apple_iap_notifications_orig_tx_idx
  ON public.apple_iap_notifications (original_transaction_id, signed_at DESC);
```

#### (3) `subscriptions` 防跨账号串号唯一约束
```sql
CREATE UNIQUE INDEX IF NOT EXISTS subscriptions_apple_external_id_uidx
  ON public.subscriptions (provider, external_id)
  WHERE provider = 'apple';
```
- 约定：`provider = 'apple'`，`kind = 'subscription'`，`payment_method = 'apple_iap'`，`external_id = originalTransactionId`。
- 唯一部分索引保证同一 Apple 原始订阅链路全局最多绑定 1 个 `user_uuid`，从数据库层杜绝一单多充。

---

## 3. JWS 验签与 Sandbox / Production 双环境隔离

1. **拒绝旧版 `/verifyReceipt`**：全面使用 App Store StoreKit 2 / Server Notifications V2 的 **JWS（`x5c` 证书链签名）** 离线本地验签 + App Store Server API 补充查单。
2. **证书链验签器（`internal/appleiap`）**：
   - 将 Apple 官方 **Apple Root CA - G3** 根证书内嵌到 Go 二进制（`//go:embed`）；
   - 解析 JWS Header 中的 `x5c` DER 证书链，基于标准库 `crypto/x509` 校验叶子证书 → 中间证书 → Apple Root CA - G3 的完整信任链，再使用现有依赖 `github.com/golang-jwt/jwt/v5` 验证签名；
   - 严格校验签发载荷 `bundleId == "plus.svc.xconnect"`。
3. **双环境同时放行 + 财务严格隔离**：
   - Apple 审核员审核 1.2.0 正式版时使用的是 Sandbox 支付环境。因此生产 `accounts` **必须同时接受**由 Apple 真实 Root CA 签名的 `Production` 和 `Sandbox` JWS；
   - 必须在 `subscriptions.meta`（`{"environment": "sandbox" | "production"}`）及 `finance_payments` / `finance_refunds` / PGMQ 事件中显式打标 `environment`，**Sandbox 交易严禁计入真实营收报表**。
4. **App Store Server API 主动查单**：
   - 从环境变量（由 Vault `kv/prod/payments/apple-iap` 经 ESO 注入）读取 `APPLE_IAP_ISSUER_ID`、`APPLE_IAP_KEY_ID`、`APPLE_IAP_PRIVATE_KEY_P8`、`APPLE_IAP_BUNDLE_ID`，生成 ES256 JWT，用于补偿对账或管理员核单。

---

## 4. HTTP 接口契约与新增模块规划

### 4.1 规划文件结构
- `internal/appleiap/verifier.go`：Apple Root CA - G3 内嵌、x5c JWS 验签、Transaction / Renewal / NotificationV2 结构体解析、`price` 换算工具
- `internal/appleiap/client.go`：App Store Server API ES256 客户端（按 `transactionId` 查历史/状态、触发 Test Notification 辅助）
- `internal/store/apple_iap.go` / `apple_iap_postgres.go` / `apple_iap_memory.go`：Store 层接口与 Postgres / Memory 双实现
- `api/apple_iap.go`：`POST /api/billing/apple/verify` Handler 与订阅归属/互斥/记账编排
- `api/apple_iap_webhook.go`：`POST /api/billing/apple/notifications` Handler 与状态机分发
- `api/apple_iap_test.go`：全链路单元测试

### 4.2 `POST /api/billing/apple/verify`（挂载在 `authProtected`，需登录态）

#### 请求体
```json
{
  "signedTransactionInfo": "<StoreKit 2 jwsRepresentation>",
  "source": "purchase"
}
```
（`source` 可选：`purchase` | `restore` | `sync`，仅用于审计与日志标记。）

#### 核心校验与处理步骤
1. 从鉴权上下文获取当前登录用户 `user`（含 `user.ID` 即 `user.uuid`）。
2. 调用 `appleiap.VerifyTransaction(signedTransactionInfo)` 校验 x5c 链与 `bundleId == "plus.svc.xconnect"`；校验 `revocationDate` 为空且交易未撤销。
3. 以 `productId` 查 `billing_plans`（匹配 `apple_product_id` 且 `active = true`），未配置则返回 `422 unknown_apple_product`。
4. **账号归属与防串号检查**：
   - 若 JWS 中携带 `appAccountToken`（非空 UUID）且不等于 `user.ID`，返回 `409 subscription_bound_to_another_account`。
   - 按 `(provider='apple', external_id=originalTransactionId)` 查 `subscriptions`：若已存在且 `existing.UserID != user.ID`，返回 `409 subscription_bound_to_another_account`。
5. **与 Stripe 订阅互斥**：
   - 查询用户是否存在有效中的 `provider = 'stripe'` 订阅（`status IN ('active', 'trialing', 'past_due')`）；若存在且为不同付费渠道，返回 `409 active_stripe_subscription_conflict`，阻止双端同时扣费。
6. **幂等事务写入与权益下发**：
   - 创建或更新 `subscriptions`（`provider='apple'`, `external_id=originalTransactionId`, `plan_id=plan.PlanID`, `status='active'`, `meta` 写入 `environment` / `latestTransactionId` / `expiresAt`）；
   - 若 `transactionId` 尚未记账，按 `amount_minor = price / 10`（milliunits → 分）及交易实际 `currency` 幂等写入 `finance_invoices` + `finance_payments`（`idempotency_key = "apple:tx:" + transactionId`）；
   - 调用 `api/entitlements.go` 同步 `subscription_records`、`account_billing_profiles` 与 `account_quota_states`，并 best-effort 发送 PGMQ `billing_events`；若原用户有存量 trial，参照 Stripe P1 规则将其标为 `superseded`。

#### 响应与错误码
- **成功 `200 OK`**：
  ```json
  {
    "subscription": {
      "provider": "apple",
      "planId": "PRO-MONTHLY-V2",
      "externalId": "2000000123456789",
      "status": "active",
      "environment": "sandbox",
      "expiresAt": "2026-12-05T12:25:00Z"
    },
    "duplicate": false
  }
  ```
- **错误码矩阵**：
  - `400 invalid_apple_jws`：请求体缺失、JWS 格式非法或 `x5c` 验签/证书链失败
  - `401 unauthorized`：缺少有效登录态
  - `409 subscription_bound_to_another_account`：`appAccountToken` 不匹配或 `originalTransactionId` 已归属其他账号
  - `409 active_stripe_subscription_conflict`：当前账号存在活跃 Stripe 订阅
  - `422 unknown_apple_product`：`productId` 未绑定任何启用的 `billing_plans.plan_id`
  - `422 revoked_apple_transaction`：交易已带有 `revocationDate`

### 4.3 `POST /api/billing/apple/notifications`（公开入口，Server Notifications V2）

#### 请求与幂等框架
1. 读取 JSON `{ "signedPayload": "<JWS>" }`；校验顶层及内嵌 `data.signedTransactionInfo`、`data.signedRenewalInfo` 均须通过 Apple Root CA - G3 x5c 验签。
2. 以 `notificationUUID` 为主键插入 `public.apple_iap_notifications`：
   - 若命中唯一冲突且 `status = 'processed'`，直接返回 `200 {"received": true, "duplicate": true}`，零副作用；
   - 若发生乱序（如 `signedDate` 早于当前记录已知最新 `last_apple_signed_at`），记录通知但不允许旧事件倒退覆盖新状态；
   - 失败时记录 `status = 'failed'` 与 `last_error`，便于排障与重放。

#### 事件状态机矩阵

| `notificationType` | `subtype`（如有） | 处理动作 |
|---|---|---|
| `SUBSCRIBED` | `INITIAL_BUY` / `RESUBSCRIBE` | 根据 `originalTransactionId` 关联用户（若已绑定或带 `appAccountToken`），激活订阅、写账本、下发当期配额 |
| `DID_RENEW` | — | 以 `apple:tx:<transactionId>` 幂等写入续费账本；更新 `valid_until` 为新周期结束时间并刷新周期配额 |
| `DID_CHANGE_RENEWAL_PREF` | `UPGRADE` / `DOWNGRADE` / 空 | `DOWNGRADE` / 空：仅写 `subscription_lifecycle_states.pending_plan_id` 与 `effective_at`；`UPGRADE` 若已生成新交易则按新交易即时生效 |
| `DID_CHANGE_RENEWAL_STATUS` | `AUTO_RENEW_DISABLED` / `AUTO_RENEW_ENABLED` | 仅更新 `subscriptions.meta.autoRenewEnabled`，**绝不提前中止当前周期服务** |
| `DID_FAIL_TO_RENEW` | `GRACE_PERIOD` / 空 | 进入 `GRACE_PERIOD` 时标记宽限期（服务维持可用）；无宽限期且扣费失败时标记 `past_due` |
| `GRACE_PERIOD_EXPIRED` / `EXPIRED` | — | 订阅标为 `expired`，降级用户资源档案至 `FREE` 并结算/清零付费配额 |
| `REFUND` / `REVOKE` | — | 以 `apple:refund:<transactionId>` 幂等写入 `finance_refunds`（记明 `environment` 与撤销原因），**立即撤销对应订阅与配额** |

### 4.4 财务记账精度与多币种契约
- **金额换算**：`amountMinor := tx.PriceMilliunits / 10`（例：`30000` milliunits → `3000` 分 = ¥30.00）。若测试环境存在非 10 整除或促销 0 元交易（`amount_minor == 0`），需跳过或单独兼容 `finance_payments_amount_minor_check (amount_minor > 0)` 约束。
- **币种校验**：严格取 Apple `tx.Currency`（转大写 3 字母校验 `^[A-Z]{3}$`），避免硬编码 `"CNY"` 或 `"USD"`。

---

## 5. 存量代码改造清单

1. **`api/api.go`（L3328 取消订阅、L3396 恢复订阅）**：
   - 增加 `Provider == "apple"` 分支判断：Apple 订阅由系统管理，返回 `409 managed_by_apple_app_store`，提示客户端调起 `AppStore.showManageSubscriptions`。
2. **`api/billing_refund_review.go` & `api/billing_refund_operations.go`**：
   - 保持 Stripe 退款审查仅作用域 `provider == "stripe"`；Apple 退款由 `REFUND` Webhook 被动驱动写入 `finance_refunds`，不从本侧发起退款。
3. **`api/account_deletion.go`（5.1.1(v) 合规联动）**：
   - 在注销预检/提交响应中查询 `subscriptions` 是否存在有效 `provider = 'apple'` 记录，返回 `hasActiveAppleSubscription` 布尔字段，供客户端向用户展示「请手动前往 Apple 账户订阅管理退订」提示。

---

## 6. 测试与验证计划

### 6.1 Go 单元测试与 Mock 矩阵（`internal/appleiap/*` + `api/apple_iap_test.go`）
1. **x5c 证书链验签单测**：使用 Go `crypto/x509` 动态签发测试 CA → 中间证书 → 叶子证书模拟 JWS；验证合法链通过、篡改载荷/非目标 `bundleId`/不可信根证书均拒绝。
2. **Sandbox vs Production 隔离断言**：分别构造 `environment: "Sandbox"` 与 `"Production"` JWS 调 `/api/billing/apple/verify`，验证均返回 `200` 且 `subscriptions.meta` 与 `finance_payments` 准确落标 `environment`。
3. **金额换算与多币种单测**：传入 `price=50000, currency="CNY"` 与 `price=9990, currency="USD"`，断言 `amount_minor` 精确为 `5000` 与 `999`。
4. **防跨账号串号 & Stripe 互斥单测**：
   - 账号 B 提交绑定到账号 A 的 `originalTransactionId` 或不匹配的 `appAccountToken` → 返回 `409 subscription_bound_to_another_account`；
   - 已有 `active` Stripe 订阅的账号调 verify → 返回 `409 active_stripe_subscription_conflict`。
5. **Webhook 幂等、乱序与完整状态机单测**：
   - 同一 `notificationUUID` 连发两次 → 第二次返回 `{"received":true,"duplicate":true}`，配额与财务流水无重复写入；
   - `DID_RENEW` → 配额与 `valid_until` 刷新；
   - `DID_CHANGE_RENEWAL_STATUS(AUTO_RENEW_DISABLED)` → 仍保持 `active`；
   - `EXPIRED` → 降级 `FREE`；
   - `REFUND` / `REVOKE` → 写 `finance_refunds` 且配额即时收回；
   - `signedDate` 更早的旧通知晚到 → 不覆盖新状态。
6. **存量接口回归**：Apple 订阅调 Stripe 取消/恢复返回 `409 managed_by_apple_app_store`；账号注销接口对活跃 Apple 订阅返回 `hasActiveAppleSubscription: true`。

### 6.2 本地 PostgreSQL 17 与全量回归命令（正式实施时必跑）
```bash
# 本地启动 PG17 后验证 Schema 与升级兼容脚本
MIGRATECTL_API_TEST_DSN="postgres://postgres@127.0.0.1:55432/postgres?sslmode=disable" \
  go test ./internal/migrate/... -v

go test ./internal/appleiap/... ./internal/billingcatalog/... ./internal/store/... ./api/...
```

### 6.3 Vault / GitOps 与线上冒烟验证
1. `gitops` 将 Vault `kv/prod/payments/apple-iap` 注入 `prod-k3s-v6/web-saas-prod`。
2. `accounts` 新镜像经 GitOps PR 晋级、Flagger 渐进发布后：
   - 使用 Apple App Store Server API 的 `POST /inApps/v1/notifications/test`（分别针对 Sandbox 与 Production）触发 `TEST` 通知，确认 `accounts.svc.plus` 返回 HTTP `200` 且 `apple_iap_notifications` 表记录落库成功（验证 Cloudflare WAF 未拦截）。

---

## 7. 待确认事项与启动前提

- [ ] **M1 前置确认**：App Store Connect Paid Applications 协议生效；确定 3 个 IAP SKU 的正式 `apple_product_id` 命名。
- [ ] **启动条件**：上述 M1 前置确认完成后，按本文第 2–6 节拆分实现 PR 提交编码与测试。
