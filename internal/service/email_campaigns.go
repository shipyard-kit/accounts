package service

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"time"

	"account/internal/model"
	"github.com/google/uuid"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

var ErrEmailQueueConflict = errors.New("email campaign or delivery changed; reload before continuing")
var ErrNoEmailDelivery = errors.New("no due email delivery")
var ErrOnboardingStopped = errors.New("previous onboarding step was stopped")

func ValidateEmailContent(subject, body, label, link string) error {
	if strings.TrimSpace(subject) == "" || len(subject) > 200 || strings.ContainsAny(subject, "\r\n") || strings.TrimSpace(body) == "" || len(body) > 12000 {
		return errors.New("subject (1–200 characters) and plain-text content (up to 12000 bytes) are required")
	}
	if len(label) > 120 || (label == "") != (link == "") {
		return errors.New("action label and URL must be supplied together")
	}
	if link != "" {
		u, err := url.Parse(link)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || strings.ContainsAny(link, "\r\n") {
			return errors.New("action URL must be HTTPS")
		}
	}
	return nil
}
func ValidateEmailCampaign(c model.EmailCampaign) error {
	if c.Kind != "feature" && c.Kind != "app_release" && c.Kind != "announcement" {
		return errors.New("invalid announcement kind")
	}
	if c.Audience != "all" && c.Audience != "free" && c.Audience != "subscriber" && c.Audience != "team" {
		return errors.New("invalid audience")
	}
	if c.DeliveryMode != "important" && c.DeliveryMode != "monthly" {
		return errors.New("invalid delivery mode")
	}
	return ValidateEmailContent(c.Subject, c.Body, c.ActionLabel, c.ActionURL)
}
func ListEmailCampaigns(ctx context.Context) ([]model.EmailCampaign, error) {
	d := currentDB()
	if d == nil {
		return nil, ErrServiceDBNotInitialized
	}
	rows := []model.EmailCampaign{}
	err := d.WithContext(ctx).Order("created_at DESC, id DESC").Limit(100).Find(&rows).Error
	if err == nil {
		for i := range rows {
			if rows[i].Status != "queued" {
				continue
			}
			var pending int64
			if countErr := d.WithContext(ctx).Model(&model.EmailDelivery{}).Where("campaign_id = ? AND status IN ?", rows[i].ID, []string{"queued", "retry", "processing", "sending"}).Count(&pending).Error; countErr != nil {
				return nil, countErr
			}
			if pending == 0 {
				rows[i].Status = "completed"
			}
		}
	}
	return rows, err
}
func GetEmailCampaign(ctx context.Context, id string) (model.EmailCampaign, error) {
	var c model.EmailCampaign
	d := currentDB()
	if d == nil {
		return c, ErrServiceDBNotInitialized
	}
	err := d.WithContext(ctx).First(&c, "id = ?", id).Error
	return c, err
}
func CreateEmailCampaign(ctx context.Context, c model.EmailCampaign, actor string) (model.EmailCampaign, error) {
	if err := ValidateEmailCampaign(c); err != nil {
		return c, err
	}
	d := currentDB()
	if d == nil {
		return c, ErrServiceDBNotInitialized
	}
	now := time.Now().UTC()
	c.ID = uuid.NewString()
	c.Version = 1
	c.Status = "draft"
	c.CreatedBy = actor
	c.CreatedAt = now
	c.UpdatedAt = now
	return c, d.WithContext(ctx).Create(&c).Error
}
func SaveEmailCampaign(ctx context.Context, c model.EmailCampaign) error {
	if err := ValidateEmailCampaign(c); err != nil {
		return err
	}
	d := currentDB()
	if d == nil {
		return ErrServiceDBNotInitialized
	}
	result := d.WithContext(ctx).Model(&model.EmailCampaign{}).Where("id = ? AND version = ? AND status = ?", c.ID, c.Version, "draft").Updates(map[string]any{"kind": c.Kind, "subject": c.Subject, "body": c.Body, "action_label": c.ActionLabel, "action_url": c.ActionURL, "audience": c.Audience, "delivery_mode": c.DeliveryMode, "version": c.Version + 1, "updated_at": time.Now().UTC()})
	if result.Error != nil {
		return result.Error
	}
	if result.RowsAffected != 1 {
		return ErrEmailQueueConflict
	}
	return nil
}
func QueueEmailCampaign(ctx context.Context, c model.EmailCampaign, deliveries []model.EmailDelivery) error {
	d := currentDB()
	if d == nil {
		return ErrServiceDBNotInitialized
	}
	return d.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		result := tx.Model(&model.EmailCampaign{}).Where("id = ? AND version = ? AND status = ?", c.ID, c.Version, "draft").Updates(map[string]any{"status": "queued", "version": c.Version + 1, "updated_at": time.Now().UTC()})
		if result.Error != nil {
			return result.Error
		}
		if result.RowsAffected != 1 {
			return ErrEmailQueueConflict
		}
		if len(deliveries) > 0 {
			return tx.CreateInBatches(&deliveries, 100).Error
		}
		return nil
	})
}
func CancelEmailCampaign(ctx context.Context, id string) error {
	d := currentDB()
	if d == nil {
		return ErrServiceDBNotInitialized
	}
	return d.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		result := tx.Model(&model.EmailCampaign{}).Where("id = ? AND status IN ?", id, []string{"draft", "queued"}).Updates(map[string]any{"status": "cancelled", "version": gorm.Expr("version + 1"), "updated_at": time.Now().UTC()})
		if result.Error != nil {
			return result.Error
		}
		if result.RowsAffected != 1 {
			return ErrEmailQueueConflict
		}
		return tx.Model(&model.EmailDelivery{}).Where("campaign_id = ? AND status IN ?", id, []string{"queued", "retry", "processing"}).Updates(map[string]any{"status": "cancelled", "updated_at": time.Now().UTC()}).Error
	})
}
func EmailDeliveryStats(ctx context.Context, campaignID string) (map[string]int64, error) {
	d := currentDB()
	if d == nil {
		return nil, ErrServiceDBNotInitialized
	}
	type count struct {
		Status string
		Count  int64
	}
	rows := []count{}
	q := d.WithContext(ctx).Model(&model.EmailDelivery{})
	if campaignID != "" {
		q = q.Where("campaign_id = ?", campaignID)
	}
	err := q.Select("status, count(*) AS count").Group("status").Scan(&rows).Error
	result := map[string]int64{}
	for _, r := range rows {
		result[r.Status] = r.Count
	}
	return result, err
}
func ListEmailDeliveries(ctx context.Context, campaignID string) ([]model.EmailDelivery, error) {
	d := currentDB()
	if d == nil {
		return nil, ErrServiceDBNotInitialized
	}
	rows := []model.EmailDelivery{}
	q := d.WithContext(ctx)
	if campaignID != "" {
		q = q.Where("campaign_id = ?", campaignID)
	}
	err := q.Order("created_at DESC, id DESC").Limit(100).Find(&rows).Error
	return rows, err
}

// DefaultOnboardingSteps returns the built-in bilingual onboarding step presets.
func DefaultOnboardingSteps(now time.Time) []model.EmailOnboardingStep {
	return []model.EmailOnboardingStep{
		{
			ID:      "hello",
			Version: 1,
			Enabled: true,
			Subject: "欢迎加入 XConnect，你的账户已就绪",
			Body: `你好 {{name}}，

欢迎加入 XWorkmate · XConnect！你的账户已经就绪，三步即可开始：

1. 登录账户：https://xconnect.svc.plus/login
2. 下载客户端：
   - Android（Google Play 公测）：https://play.google.com/apps/testing/plus.svc.xconnect
   - iOS / macOS（TestFlight 公测）：https://testflight.apple.com/join/5gPuRsBr
   - Windows（Microsoft Store）：https://apps.microsoft.com/detail/9mx4zclgfk5h
3. 在客户端中登录同一账户，选择可用入口并连接。

更喜欢自己掌控线路？我们推荐「自建优先」：一台 VPS、只开放 TCP 443，一条命令即可部署通用 / 低延迟 / 加密三条线路，接下来的邮件会附上完整步骤。

需要帮助：
- Slack 社区：{{slack_url}}
- 支持邮箱：support@xworktech.com

XWorkmate 团队`,
			ActionLabel: "打开控制台",
			ActionURL:   "https://xconnect.svc.plus/panel",
			SubjectEn:   "Welcome to XConnect — your account is ready",
			BodyEn: `Hi {{name}},

Welcome to XWorkmate · XConnect! Your account is ready. Get started in three steps:

1. Sign in: https://xconnect.svc.plus/login
2. Download the app:
   - Android (Google Play beta): https://play.google.com/apps/testing/plus.svc.xconnect
   - iOS / macOS (TestFlight beta): https://testflight.apple.com/join/5gPuRsBr
   - Windows (Microsoft Store): https://apps.microsoft.com/detail/9mx4zclgfk5h
3. Sign in to the app with the same account, pick an available entry and connect.

Prefer to run your own line? We recommend self-hosting first: one VPS, only TCP 443 open, and a single command deploys three lines (General / Low-latency / Encrypted). Our next email walks you through it.

Need help?
- Slack community: {{slack_url}}
- Support: support@xworktech.com

The XWorkmate team`,
			ActionLabelEn:       "Open console",
			DelayHours:          0,
			MaxAgeHours:         24,
			SkipPaidSubscribers: false,
			ActivatedAt:         now,
		},
		{
			ID:      "first_steps",
			Version: 1,
			Enabled: true,
			Subject: "上手与排查：XConnect 客户端核心用法与 3 步自检",
			Body: `{{name}}，你好：

用 ChatGPT、Gemini、Claude 做开发和调研，稳定连接最关键。下面直接用 XConnect 客户端自带功能，2 分钟完成上手与排障：

【一、XConnect 客户端核心上手】
1. 登录与选线：打开 XConnect，在「连接器」登录本账号同步节点（或点右上角「+」本地导入 / 扫码），返回首页选定节点启动连接（首次需允许系统安全隧道授权）。
2. 流量方式（设置 → 路由）：默认「智能路由」（国内域名与局域网直连，海外经节点）；如遇部分海外应用未走隧道，可切换「全局代理」，下次连接生效。
3. 加密 DNS（设置 → DNS）：默认已开启 DoH 与「隧道 DNS 走代理」；如调整设置，断开重连隧道即可生效。

【二、连接异常？App 内 3 步自检】
1. 网络自诊断（设置 → 诊断 → 开始诊断）：实时查看延迟、丢包与「本设备 → 路由器 → 节点」分段结果（基于本地 TCP 探测，仅保存在本机），自动识别其他 VPN / 游戏加速器冲突。
2. 冲突检测与一键修复（设置 → 修复）：自动扫描 VPN / DNS 冲突，支持一键「清理 DNS 缓存」与重置隧道。
3. 同步与额度检查：若节点不可用，先看首页顶部「铃铛」额度/到期提醒，或在「连接器」点「立即同步」；需排查出口环境可用「设置 → 系统设置 → 应用隐私检查」。

【三、常用入口与扩展向导（链接直达）】
- 全平台客户端下载：https://xconnect.svc.plus/download?product=xconnect
- 控制台与节点 / 订阅管理：https://xconnect.svc.plus/panel
- Windows DNS 清理与修复（解决运营商缓存导致海外域名无法解析）：https://github.com/ai-workspace-services/knowledge/blob/main/docs/reference/xconnect-guides/dns-cache-cleanup-and-fix-windows.md
- CN 环境海外软件安装与全平台 DNS 向导总览（Win / Mac / Linux / 龙芯 / iOS / Android）：https://github.com/ai-workspace-services/knowledge/blob/main/docs/reference/xconnect-guides/README.md
- 单台 VPS 443 端口一键自建脚本（Fluxgate-443）：https://github.com/shipyard-products/Xray-examples/tree/main/Fluxgate-443

需要帮助：
- Slack 支持社区：{{slack_url}}
- 支持邮箱：support@xworktech.com

XConnect 团队`,
			ActionLabel: "打开控制台与节点",
			ActionURL:   "https://xconnect.svc.plus/panel",
			SubjectEn:   "Getting started: XConnect app essentials & 3-step self-check",
			BodyEn: `Hi {{name}},

When you rely on ChatGPT, Gemini or Claude for development and research, a reliable connection matters most. Use XConnect's built-in tools to get started and troubleshoot in 2 minutes:

[1. XConnect App Essentials]
1. Sign in & connect: open XConnect, sign in under Connector to sync your nodes (or tap "+" to import a local link / QR code), select a node on Home and start the secure tunnel (approve the OS tunnel prompt on first run).
2. Traffic routing (Settings -> Routing): defaults to Smart Routing (local network & CN domains direct, global traffic via tunnel). Switch to Global Proxy if an app bypasses the tunnel (applies on next connection).
3. Encrypted DNS (Settings -> DNS): DoH and Tunnel DNS via Proxy are enabled by default; reconnect the tunnel after any change.

[2. Connection Issues? 3-Step In-App Self-Check]
1. Network Diagnostics (Settings -> Diagnostics -> Start): view live latency, packet loss and segment breakdown (this device -> router -> node; local TCP probes only, stored on device), and detect conflicts with other VPNs or game boosters.
2. Conflict Check & One-Tap Repair (Settings -> Repair): scan for VPN/DNS conflicts, flush DNS cache or reset the tunnel.
3. Sync & Quota Check: check the top bell icon for quota/expiry alerts or tap Sync Now in Connector; use Settings -> System -> App Privacy Check to inspect exit IP and system settings.

[3. Quick Links & Extended Guides]
- Download XConnect (all platforms): https://xconnect.svc.plus/download?product=xconnect
- Console, nodes & subscription: https://xconnect.svc.plus/panel
- Windows DNS cache cleanup & fix: https://github.com/ai-workspace-services/knowledge/blob/main/docs/reference/xconnect-guides/dns-cache-cleanup-and-fix-windows.md
- CN overseas app install & all-platform DNS guides (Win / Mac / Linux / LoongArch / iOS / Android): https://github.com/ai-workspace-services/knowledge/blob/main/docs/reference/xconnect-guides/README.md
- Single-VPS port 443 self-hosting script (Fluxgate-443): https://github.com/shipyard-products/Xray-examples/tree/main/Fluxgate-443

Need help?
- Slack community: {{slack_url}}
- Support email: support@xworktech.com

The XConnect team`,
			ActionLabelEn:       "Open console & nodes",
			DelayHours:          24,
			MaxAgeHours:         72,
			SkipPaidSubscribers: true,
			ActivatedAt:         now,
		},
		{
			ID:      "discover_more",
			Version: 1,
			Enabled: true,
			Subject: "新用户首周专享：Plus 年付 8 折 + 好友推荐奖励",
			Body: `你好 {{name}}，

感谢这几天对 XConnect 的体验。注册首周内，你可以享受：

一、Plus 年订阅 8 折
在订阅页选择 Plus 年付即可享受新用户 8 折优惠：
https://xconnect.svc.plus/panel/subscription

二、好友推荐活动
1. 打开推荐页获取你的专属邀请链接：https://xconnect.svc.plus/referral
2. 分享给好友，好友通过链接注册；
3. 好友完成首单后，你获得订单金额 10% 现金返现；好友首次选择年付，额外获得 +30 天订阅延期。
（退款、拒付或违规订单不计入奖励，详见推荐页活动规则。）

连接遇到问题？先切换网络或线路模式重试，仍未解决请联系我们：
- Slack 社区：{{slack_url}}
- 支持邮箱：support@xworktech.com`,
			ActionLabel: "查看 Plus 年付优惠",
			ActionURL:   "https://xconnect.svc.plus/panel/subscription",
			SubjectEn:   "First-week offer: 20% off Plus annual + referral rewards",
			BodyEn: `Hi {{name}},

Thanks for trying XConnect. During your first week you can enjoy:

1) 20% off the Plus annual plan
Choose Plus annual on the subscription page to get the new-user 20% discount:
https://xconnect.svc.plus/panel/subscription

2) Referral rewards
1. Open the referral page to get your invite link: https://xconnect.svc.plus/referral
2. Share it — your friend signs up through the link;
3. When your friend completes their first order you get 10% cash back; if their first plan is annual, you also get an extra 30 days of subscription.
(Refunded, charged-back or fraudulent orders are not eligible. See the referral page for full rules.)

Connection issues? Try another network or line mode first. Still stuck? Reach us:
- Slack community: {{slack_url}}
- Support: support@xworktech.com`,
			ActionLabelEn:       "See Plus annual offer",
			DelayHours:          72,
			MaxAgeHours:         168,
			SkipPaidSubscribers: true,
			ActivatedAt:         now,
		},
	}
}
func defaultOnboardingSteps(now time.Time) []model.EmailOnboardingStep {
	return DefaultOnboardingSteps(now)
}
func ListOnboardingStepsReadOnly(ctx context.Context) ([]model.EmailOnboardingStep, error) {
	d := currentDB()
	if d == nil {
		return nil, ErrServiceDBNotInitialized
	}
	rows := []model.EmailOnboardingStep{}
	if err := d.WithContext(ctx).Order("delay_hours ASC, id ASC").Find(&rows).Error; err != nil {
		return nil, err
	}
	existing := make(map[string]struct{}, len(rows))
	for _, r := range rows {
		existing[r.ID] = struct{}{}
	}
	defaults := defaultOnboardingSteps(time.Now().UTC())
	for _, def := range defaults {
		if _, ok := existing[def.ID]; !ok {
			rows = append(rows, def)
		}
	}
	return rows, nil
}
func ListOnboardingSteps(ctx context.Context) ([]model.EmailOnboardingStep, error) {
	d := currentDB()
	if d == nil {
		return nil, ErrServiceDBNotInitialized
	}
	rows := []model.EmailOnboardingStep{}
	if err := d.WithContext(ctx).Order("delay_hours ASC, id ASC").Find(&rows).Error; err != nil {
		return nil, err
	}
	existing := make(map[string]struct{}, len(rows))
	for _, r := range rows {
		existing[r.ID] = struct{}{}
	}
	defaults := defaultOnboardingSteps(time.Now().UTC())
	inserted := false
	for i := range defaults {
		if _, ok := existing[defaults[i].ID]; ok {
			continue
		}
		if createErr := d.WithContext(ctx).Clauses(clause.OnConflict{DoNothing: true}).Create(&defaults[i]).Error; createErr == nil {
			inserted = true
		}
	}
	if !inserted {
		return rows, nil
	}
	rows = []model.EmailOnboardingStep{}
	err := d.WithContext(ctx).Order("delay_hours ASC, id ASC").Find(&rows).Error
	return rows, err
}
func ValidateOnboardingStep(s model.EmailOnboardingStep) error {
	if s.ID != "hello" && s.ID != "first_steps" && s.ID != "discover_more" {
		return errors.New("invalid onboarding step")
	}
	if s.DelayHours < 0 || s.DelayHours > 720 || (s.ID == "hello" && s.DelayHours != 0) || (s.ID != "hello" && s.DelayHours < 24) {
		return errors.New("Hello is immediate; tutorial delay must be 24–720 hours")
	}
	if s.MaxAgeHours != 0 && (s.MaxAgeHours <= s.DelayHours || s.MaxAgeHours > 720) {
		return errors.New("maxAgeHours must be 0 or greater than delayHours and at most 720")
	}
	if s.ID == "discover_more" && !s.SkipPaidSubscribers {
		return errors.New("discover_more must skip paid subscribers")
	}
	if err := ValidateEmailContent(s.Subject, s.Body, s.ActionLabel, s.ActionURL); err != nil {
		return err
	}
	hasSubjectEn := strings.TrimSpace(s.SubjectEn) != ""
	hasBodyEn := strings.TrimSpace(s.BodyEn) != ""
	if (s.SubjectEn != "" && !hasSubjectEn) || (s.BodyEn != "" && !hasBodyEn) || (hasSubjectEn != hasBodyEn) {
		return errors.New("subjectEn and bodyEn must either both be empty or both be non-empty")
	}
	if len(s.SubjectEn) > 200 || strings.ContainsAny(s.SubjectEn, "\r\n") {
		return errors.New("English subject must be at most 200 bytes without line breaks")
	}
	if len(s.BodyEn) > 12000 {
		return errors.New("English body must be at most 12000 bytes")
	}
	if len(s.ActionLabelEn) > 120 || (s.ActionLabelEn != "" && strings.TrimSpace(s.ActionLabelEn) == "") {
		return errors.New("English action label must be at most 120 bytes")
	}
	if s.ActionLabelEn != "" && s.ActionURL == "" {
		return errors.New("actionLabelEn requires actionUrl")
	}
	return nil
}

func SaveOnboardingStep(ctx context.Context, s model.EmailOnboardingStep, actor string) error {
	if err := ValidateOnboardingStep(s); err != nil {
		return err
	}
	d := currentDB()
	if d == nil {
		return ErrServiceDBNotInitialized
	}
	return d.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var old model.EmailOnboardingStep
		err := tx.First(&old, "id = ?", s.ID).Error
		if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
			return err
		}
		if err == nil && old.Version != s.Version {
			return ErrEmailQueueConflict
		}
		now := time.Now().UTC()
		s.UpdatedAt = now
		s.UpdatedBy = actor
		s.ActivatedAt = old.ActivatedAt
		if s.Enabled && (!old.Enabled || s.ActivatedAt.IsZero()) {
			s.ActivatedAt = now
		}
		if errors.Is(err, gorm.ErrRecordNotFound) {
			if s.Version != 0 {
				return ErrEmailQueueConflict
			}
			s.Version = 1
			result := tx.Clauses(clause.OnConflict{DoNothing: true}).Create(&s)
			if result.Error != nil {
				return result.Error
			}
			if result.RowsAffected != 1 {
				return ErrEmailQueueConflict
			}
			return nil
		}
		result := tx.Model(&model.EmailOnboardingStep{}).Where("id = ? AND version = ?", s.ID, s.Version).Updates(map[string]any{
			"version":               s.Version + 1,
			"enabled":               s.Enabled,
			"subject":               s.Subject,
			"body":                  s.Body,
			"action_label":          s.ActionLabel,
			"action_url":            s.ActionURL,
			"subject_en":            s.SubjectEn,
			"body_en":               s.BodyEn,
			"action_label_en":       s.ActionLabelEn,
			"delay_hours":           s.DelayHours,
			"max_age_hours":         s.MaxAgeHours,
			"skip_paid_subscribers": s.SkipPaidSubscribers,
			"activated_at":          s.ActivatedAt,
			"updated_by":            actor,
			"updated_at":            now,
		})
		if result.Error != nil {
			return result.Error
		}
		if result.RowsAffected != 1 {
			return ErrEmailQueueConflict
		}
		return nil
	})
}
func InsertEmailDeliveries(ctx context.Context, rows []model.EmailDelivery) error {
	_, err := InsertEmailDeliveriesCount(ctx, rows)
	return err
}
func InsertEmailDeliveriesCount(ctx context.Context, rows []model.EmailDelivery) (int, error) {
	if len(rows) == 0 {
		return 0, nil
	}
	d := currentDB()
	if d == nil {
		return 0, ErrServiceDBNotInitialized
	}
	var inserted int64
	for start := 0; start < len(rows); start += 100 {
		end := start + 100
		if end > len(rows) {
			end = len(rows)
		}
		batch := rows[start:end]
		result := d.WithContext(ctx).Clauses(clause.OnConflict{DoNothing: true}).Create(&batch)
		if result.Error != nil {
			return int(inserted), result.Error
		}
		inserted += result.RowsAffected
	}
	return int(inserted), nil
}
func OnboardingDeliveryExists(ctx context.Context, stepID, userID string) (bool, error) {
	d := currentDB()
	if d == nil {
		return false, ErrServiceDBNotInitialized
	}
	var n int64
	err := d.WithContext(ctx).Model(&model.EmailDelivery{}).
		Where("campaign_id = ? AND step_id = ? AND user_id = ?", "", stepID, userID).
		Count(&n).Error
	return n > 0, err
}
func EmailSuppressed(ctx context.Context, email string) (bool, error) {
	d := currentDB()
	if d == nil {
		return false, ErrServiceDBNotInitialized
	}
	var n int64
	err := d.WithContext(ctx).Model(&model.EmailSuppression{}).Where("email = ?", strings.ToLower(strings.TrimSpace(email))).Count(&n).Error
	return n > 0, err
}
func PutEmailSuppression(ctx context.Context, email, reason, actor string) error {
	d := currentDB()
	if d == nil {
		return ErrServiceDBNotInitialized
	}
	row := model.EmailSuppression{Email: strings.ToLower(strings.TrimSpace(email)), Reason: reason, UpdatedBy: actor, CreatedAt: time.Now().UTC()}
	return d.WithContext(ctx).Clauses(clause.OnConflict{UpdateAll: true}).Create(&row).Error
}
func ListEmailSuppressions(ctx context.Context) ([]model.EmailSuppression, error) {
	d := currentDB()
	if d == nil {
		return nil, ErrServiceDBNotInitialized
	}
	rows := []model.EmailSuppression{}
	err := d.WithContext(ctx).Order("created_at DESC").Limit(100).Find(&rows).Error
	return rows, err
}
func EmailFrequencyAvailable(ctx context.Context, userID, frequency string, now time.Time) (bool, error) {
	d := currentDB()
	if d == nil {
		return false, ErrServiceDBNotInitialized
	}
	var week, month, uncertain int64
	query := func() *gorm.DB {
		return d.WithContext(ctx).Model(&model.EmailDelivery{}).Where("user_id = ? AND category <> ''", userID)
	}
	if err := query().Where("status = ?", "uncertain").Count(&uncertain).Error; err != nil {
		return false, err
	}
	if uncertain > 0 {
		return false, nil
	}
	if err := query().Where("status = ? AND sent_at >= ?", "sent", now.Add(-7*24*time.Hour)).Count(&week).Error; err != nil {
		return false, err
	}
	if err := query().Where("status = ? AND sent_at >= ?", "sent", now.Add(-30*24*time.Hour)).Count(&month).Error; err != nil {
		return false, err
	}
	if week >= 1 || month >= 3 {
		return false, nil
	}
	if frequency == "monthly" {
		var calendarMonth int64
		start := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)
		if err := query().Where("status = ? AND sent_at >= ?", "sent", start).Count(&calendarMonth).Error; err != nil {
			return false, err
		}
		if calendarMonth > 0 {
			return false, nil
		}
	}
	return true, nil
}

// A per-recipient durable lease serializes sends across processes/campaigns.
// Expired pre-send leases are retryable; an interrupted SMTP send is uncertain.
func ClaimEmailDelivery(ctx context.Context, now time.Time) (model.EmailDelivery, error) {
	var result model.EmailDelivery
	d := currentDB()
	if d == nil {
		return result, ErrServiceDBNotInitialized
	}
	if err := d.WithContext(ctx).Model(&model.EmailDelivery{}).Where("status = ? AND lease_until < ?", "sending", now).Updates(map[string]any{"status": "uncertain", "last_error": "delivery outcome unknown; verify before retry", "updated_at": now}).Error; err != nil {
		return result, err
	}
	if err := d.WithContext(ctx).Model(&model.EmailDelivery{}).Where("status = ? AND lease_until < ?", "processing", now).Updates(map[string]any{"status": "retry", "due_at": now, "updated_at": now}).Error; err != nil {
		return result, err
	}
	var candidates []model.EmailDelivery
	if err := d.WithContext(ctx).Where("status IN ? AND due_at <= ?", []string{"queued", "retry"}, now).Order("due_at ASC, id ASC").Limit(30).Find(&candidates).Error; err != nil {
		return result, err
	}
	for _, candidate := range candidates {
		token := uuid.NewString()
		until := now.Add(2 * time.Minute)
		err := d.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
			lease := model.EmailRecipientLease{UserID: candidate.UserID, Token: token, ExpiresAt: until}
			acquired := tx.Clauses(clause.OnConflict{Columns: []clause.Column{{Name: "user_id"}}, DoUpdates: clause.Assignments(map[string]any{"token": token, "expires_at": until}), Where: clause.Where{Exprs: []clause.Expression{clause.Expr{SQL: "email_recipient_leases.expires_at < ?", Vars: []any{now}}}}}).Create(&lease)
			if acquired.Error != nil {
				return acquired.Error
			}
			if acquired.RowsAffected != 1 {
				return ErrEmailQueueConflict
			}
			claimed := tx.Model(&model.EmailDelivery{}).Where("id = ? AND status IN ? AND due_at <= ?", candidate.ID, []string{"queued", "retry"}, now).Updates(map[string]any{"status": "processing", "lease_token": token, "lease_until": until, "attempts": gorm.Expr("attempts + 1"), "updated_at": now})
			if claimed.Error != nil {
				return claimed.Error
			}
			if claimed.RowsAffected != 1 {
				return ErrEmailQueueConflict
			}
			candidate.LeaseToken = token
			candidate.LeaseUntil = &until
			candidate.Attempts++
			candidate.Status = "processing"
			result = candidate
			return nil
		})
		if err == nil {
			return result, nil
		}
		if !errors.Is(err, ErrEmailQueueConflict) {
			return result, err
		}
	}
	return result, ErrNoEmailDelivery
}
func MarkEmailSending(ctx context.Context, row model.EmailDelivery, consentVersion ...uint64) error {
	d := currentDB()
	if d == nil {
		return ErrServiceDBNotInitialized
	}
	query := d.WithContext(ctx).Model(&model.EmailDelivery{}).Where("id = ? AND status = ? AND lease_token = ? AND lease_until > ?", row.ID, "processing", row.LeaseToken, time.Now().UTC())
	query = query.Where("NOT EXISTS (SELECT 1 FROM email_suppressions WHERE email = ?)", row.Email)
	if row.StepID != "" {
		query = query.Where("EXISTS (SELECT 1 FROM email_onboarding_steps WHERE id = ? AND enabled = ? AND activated_at <= ?)", row.StepID, true, row.CreatedAt)
	}
	if row.Category != "" && len(consentVersion) > 0 {
		column := map[string]string{"productUpdates": "product_updates", "tutorials": "tutorials", "offers": "offers"}[row.Category]
		if column == "" {
			return ErrEmailQueueConflict
		}
		query = query.Where("EXISTS (SELECT 1 FROM email_preferences WHERE user_id = ? AND version = ? AND "+column+" = ?)", row.UserID, consentVersion[0], true)
	}
	result := query.Updates(map[string]any{"status": "sending", "updated_at": time.Now().UTC()})
	if result.Error != nil {
		return result.Error
	}
	if result.RowsAffected != 1 {
		return ErrEmailQueueConflict
	}
	return nil
}
func FinishEmailDelivery(ctx context.Context, row model.EmailDelivery, status, reason string, due time.Time) error {
	d := currentDB()
	if d == nil {
		return ErrServiceDBNotInitialized
	}
	now := time.Now().UTC()
	return d.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		updates := map[string]any{"status": status, "last_error": reason, "lease_token": "", "lease_until": nil, "updated_at": now}
		if status == "sent" {
			updates["sent_at"] = now
		}
		if status == "retry" {
			updates["due_at"] = due
		}
		result := tx.Model(&model.EmailDelivery{}).Where("id = ? AND lease_token = ? AND status IN ?", row.ID, row.LeaseToken, []string{"processing", "sending"}).Updates(updates)
		if result.Error != nil {
			return result.Error
		}
		if err := tx.Where("user_id = ? AND token = ?", row.UserID, row.LeaseToken).Delete(&model.EmailRecipientLease{}).Error; err != nil {
			return err
		}
		if result.RowsAffected != 1 {
			return ErrEmailQueueConflict
		}
		return nil
	})
}
func RetryEmailDelivery(ctx context.Context, id string, ackUnknown bool) error {
	d := currentDB()
	if d == nil {
		return ErrServiceDBNotInitialized
	}
	var delivery model.EmailDelivery
	if err := d.WithContext(ctx).First(&delivery, "id = ?", id).Error; err != nil {
		return err
	}
	if delivery.CampaignID != "" {
		var campaign model.EmailCampaign
		if err := d.WithContext(ctx).First(&campaign, "id = ?", delivery.CampaignID).Error; err != nil {
			return err
		}
		if campaign.Status == "cancelled" {
			return ErrEmailQueueConflict
		}
	}
	statuses := []string{"failed"}
	if ackUnknown {
		statuses = append(statuses, "uncertain")
	}
	result := d.WithContext(ctx).Model(&model.EmailDelivery{}).Where("id = ? AND status IN ?", id, statuses).Updates(map[string]any{"status": "retry", "due_at": time.Now().UTC(), "attempts": 0, "last_error": "", "updated_at": time.Now().UTC()})
	if result.Error != nil {
		return result.Error
	}
	if result.RowsAffected != 1 {
		return ErrEmailQueueConflict
	}
	return nil
}

func DeferEmailDelivery(ctx context.Context, row model.EmailDelivery, due time.Time, reason string) error {
	d := currentDB()
	if d == nil {
		return ErrServiceDBNotInitialized
	}
	return d.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		result := tx.Model(&model.EmailDelivery{}).Where("id = ? AND status = ? AND lease_token = ?", row.ID, "processing", row.LeaseToken).Updates(map[string]any{"status": "retry", "due_at": due, "attempts": gorm.Expr("attempts - 1"), "last_error": reason, "lease_token": "", "lease_until": nil, "updated_at": time.Now().UTC()})
		if result.Error != nil {
			return result.Error
		}
		if result.RowsAffected != 1 {
			return ErrEmailQueueConflict
		}
		return tx.Where("user_id = ? AND token = ?", row.UserID, row.LeaseToken).Delete(&model.EmailRecipientLease{}).Error
	})
}
func OnboardingPredecessorSent(ctx context.Context, row model.EmailDelivery) (bool, error) {
	previous := ""
	if row.StepID == "first_steps" {
		previous = "hello"
	}
	if previous == "" {
		return true, nil
	}
	d := currentDB()
	if d == nil {
		return false, ErrServiceDBNotInitialized
	}
	var prior model.EmailDelivery
	err := d.WithContext(ctx).First(&prior, "user_id = ? AND step_id = ? AND campaign_id = ?", row.UserID, previous, "").Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return true, nil
	}
	if err == nil && (prior.Status == "suppressed" || prior.Status == "cancelled") {
		return false, ErrOnboardingStopped
	}
	return prior.Status == "sent", err
}

// Root may resolve a provider-verified acceptance without sending again.
func ConfirmEmailAcceptance(ctx context.Context, id string) error {
	d := currentDB()
	if d == nil {
		return ErrServiceDBNotInitialized
	}
	now := time.Now().UTC()
	result := d.WithContext(ctx).Model(&model.EmailDelivery{}).Where("id = ? AND status = ?", id, "uncertain").Updates(map[string]any{"status": "sent", "sent_at": now, "last_error": "smtp_acceptance_confirmed_by_root", "lease_token": "", "lease_until": nil, "updated_at": now})
	if result.Error != nil {
		return result.Error
	}
	if result.RowsAffected != 1 {
		return ErrEmailQueueConflict
	}
	return nil
}
