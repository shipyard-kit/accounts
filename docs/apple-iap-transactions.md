# Apple IAP 与网站订阅权益

## 选档与回落

Apple 交易同步、通知、到期核对、Stripe 已付款订阅更新、发票付款和退款共用双渠道选档逻辑。Apple 交易按账户、环境和原始交易号去重（外部 ID 格式为 `apple:<environment>:<originalTransactionId>`，保证 Sandbox 与 Production 记录严格隔离）。网站订阅按本地已验证的有效期及推荐延长记录判断，欠费续订只认可已验证付款覆盖的尾期。

## 环境配置

通过 `APPLE_IAP_ENVIRONMENT` 控制允许的 Apple IAP 环境（fail-closed）：

- 未设置时默认仅允许 `Production`。
- 支持逗号分隔白名单（例如 `Production,Sandbox`，用于 App Review / TestFlight）。
- 若值为空或包含除 `Production`、`Sandbox` 以外的项，校验直接拒绝，不回退到默认环境。
- App Store Server Notification 按实际 `data.environment` 校验 `appAppleId`（`Production` 必须匹配 `6794950499`，`Sandbox` 允许 `0` 或 `6794950499`），且当存在 `signedTransactionInfo` 时要求内外层环境一致。

- 两个渠道均有效时，沿用套餐目录的 tier_rank 和现有套餐族排序。高档优先，同档优先 Stripe。同渠道同档优先较晚到期，再按外部 ID 排序。
- Apple 到期或撤销后，仍有效的 Stripe 恢复生效。Stripe 退款时重新选择仍有效的 Apple 套餐。仅剩一方有效时，另一方的历史记录不增加额度。
- 两个配额周期有交集时，普通和高速额度独立计算。已用量为原额度减剩余额度，最低为零。新剩余额度为目标额度减已用量，最低为零。网站 Plus 100 已用 40，切到 Apple Pro 500 后剩 460。期间再用 20，回落 Plus 后剩 40。互不重叠的新周期按新额度发放。Stripe 年付继续按自然月计算配额。
- 旧 Stripe 记录缺少套餐 ID 时保留原有权益，需补齐来源数据才能比较。目录缺失且无法由当前网站档案还原时，返回错误并回滚。通用订阅接口禁止直接写入 Apple 和 Stripe 托管记录。

## 事务与验收

PostgreSQL 的 WithAppleTx 按用户取得事务级 advisory lock。回调使用传入的 context，复用同一事务处理 Apple 收据、用户组、账单档案、配额、试用结束和待取消状态清理。锁冲突返回 apple sync in progress，调用方需重试。回调出错回滚，提交错误向上返回。内存实现仅串行执行。Stripe 远端查询、网站订阅快照和财务事实仍走原结算流程，权益变更在锁内重新读取订阅。无需数据库迁移。

本地使用 PostgreSQL 17，确保 initdb、pg_ctl 在 PATH 中。运行以下命令会创建并清理独立临时集群，不读取外部数据库地址。

```sh
go test -tags integration ./api -run 'TestPaidChannel|TestApple' -count=1
go test ./...
```

两种购买顺序和两种高档归属均覆盖到期、双方退款、重复同步、额度耗尽和新周期。另有配额写入故障、跨连接隔离、并发锁冲突和重放测试。真实支付及线上部署需另行验收。
