package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"time"

	"gorm.io/gorm"

	"account/internal/model"
)

const adsProviderSettingSingletonID = "default"

// ErrInvalidAdsProviderConfig is returned when an ads provider config fails validation.
var ErrInvalidAdsProviderConfig = errors.New("invalid ads provider config")

const (
	AdsProviderOff        = "off"
	AdsProviderHouse      = "house"
	AdsProviderEthicalAds = "ethicalads"
	AdsProviderCarbon     = "carbon"
	AdsProviderAdSense    = "adsense"
)

type EthicalAdsConfig struct {
	PublisherID string   `json:"publisherId"`
	AdType      string   `json:"adType"`
	Keywords    []string `json:"keywords"`
}

type CarbonAdsConfig struct {
	ServeID   string `json:"serveId"`
	Placement string `json:"placement"`
}

type AdSenseConfig struct {
	ClientID string `json:"clientId"`
	SlotID   string `json:"slotId"`
}

type HouseAdCreative struct {
	ID            string   `json:"id"`
	Enabled       bool     `json:"enabled"`
	Title         string   `json:"title"`
	TitleZh       string   `json:"titleZh,omitempty"`
	Description   string   `json:"description"`
	DescriptionZh string   `json:"descriptionZh,omitempty"`
	CTAText       string   `json:"ctaText"`
	CTATextZh     string   `json:"ctaTextZh,omitempty"`
	Href          string   `json:"href"`
	ImageURL      string   `json:"imageUrl"`
	Tags          []string `json:"tags"`
}

type AdFreeCTAConfig struct {
	Enabled bool   `json:"enabled"`
	Text    string `json:"text"`
	TextZh  string `json:"textZh"`
	Href    string `json:"href"`
}

type AdsProviderConfig struct {
	Provider       string            `json:"provider"`
	KillSwitch     bool              `json:"killSwitch"`
	HoldoutPercent int               `json:"holdoutPercent"`
	EthicalAds     EthicalAdsConfig  `json:"ethicalAds"`
	CarbonAds      CarbonAdsConfig   `json:"carbonAds"`
	AdSense        AdSenseConfig     `json:"adsense"`
	HouseAds       []HouseAdCreative `json:"houseAds"`
	AdFreeCTA      AdFreeCTAConfig   `json:"adFreeCta"`
	Version        uint64            `json:"version"`
	UpdatedAt      string            `json:"updatedAt"`
}

var adsProviderCache = &adsProviderSettingsCache{}

type adsProviderSettingsCache struct {
	mu     sync.RWMutex
	loaded bool
	config AdsProviderConfig
}

func (c *adsProviderSettingsCache) get() (AdsProviderConfig, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if !c.loaded {
		return AdsProviderConfig{}, false
	}
	return cloneAdsProviderConfig(c.config), true
}

func (c *adsProviderSettingsCache) set(cfg AdsProviderConfig) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.config = cloneAdsProviderConfig(cfg)
	c.loaded = true
}

func (c *adsProviderSettingsCache) invalidate() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.loaded = false
	c.config = AdsProviderConfig{}
}

// InvalidateAdsProviderConfigCache clears the in-memory ads provider config cache.
func InvalidateAdsProviderConfigCache() {
	adsProviderCache.invalidate()
}

// DefaultAdsProviderConfig returns the default House-Ad-first configuration
// used when no database row has been persisted yet (zero 3rd-party ad SDKs).
func DefaultAdsProviderConfig() AdsProviderConfig {
	return AdsProviderConfig{
		Provider:       AdsProviderHouse,
		KillSwitch:     false,
		HoldoutPercent: 10,
		EthicalAds: EthicalAdsConfig{
			PublisherID: "",
			AdType:      "image",
			Keywords:    []string{"ai", "devops", "cloud", "linux", "selfhosted"},
		},
		CarbonAds: CarbonAdsConfig{
			ServeID:   "",
			Placement: "",
		},
		AdSense: AdSenseConfig{
			ClientID: "",
			SlotID:   "",
		},
		HouseAds: []HouseAdCreative{
			{
				ID:            "xworkmate-workspace",
				Enabled:       true,
				Title:         "XWorkmate",
				TitleZh:       "XWorkmate",
				Description:   "Cross-platform AI workspace for multi-agent workflows, DeepSeek & local/remote gateways.",
				DescriptionZh: "跨平台 AI 工作空间，支持多 Agent 协作、DeepSeek 与本地/远程网关。",
				CTAText:       "Free Trial",
				CTATextZh:     "免费体验",
				Href:          "https://xworktech.com/products/xworkmate",
				ImageURL:      "/marketing/xworkmate/desktop-overview.webp",
				Tags:          []string{"ai", "ai-native", "agent", "deepseek", "dsh", "llm", "mcp", "workspace", "xworkmate"},
			},
			{
				ID:            "xconnect-network",
				Enabled:       true,
				Title:         "XConnect",
				TitleZh:       "XConnect",
				Description:   "Open-source AI connectivity accelerator & self-hostable zero-trust overlay network.",
				DescriptionZh: "开源 AI 连接加速与可自托管零信任组网，覆盖桌面与移动端。",
				CTAText:       "Free Trial",
				CTATextZh:     "免费体验",
				Href:          "https://xworktech.com/products/xconnect",
				ImageURL:      "/marketing/xconnect/homepage.png",
				Tags:          []string{"network", "devops", "remote", "vpn", "zero-trust", "xray", "fluxgate", "proxy", "selfhosted", "xconnect"},
			},
			{
				ID:            "xwork-suite",
				Enabled:       true,
				Title:         "XWork Suite",
				TitleZh:       "XWork 产品套件",
				Description:   "Cloud-neutral AI workspace, GitOps delivery & enterprise infrastructure suite.",
				DescriptionZh: "云中立 AI 工作空间、GitOps 交付与企业级基础设施套件。",
				CTAText:       "Free Sign Up",
				CTATextZh:     "免费注册",
				Href:          "https://xworktech.com/products/open-platform",
				ImageURL:      "/marketing/xworkmate-suite-hero.png",
				Tags:          []string{"enterprise", "data", "infrastructure", "gitops", "iac", "observability", "cloud", "postgres", "kubernetes", "security"},
			},
		},
		AdFreeCTA: AdFreeCTAConfig{
			Enabled: true,
			Text:    "Subscribe for ad-free reading →",
			TextZh:  "订阅会员，享无广告阅读 →",
			Href:    "https://console.svc.plus/panel/subscription?utm_source=xworktech&utm_medium=ad_free_cta",
		},
		Version:   1,
		UpdatedAt: "",
	}
}

func cloneAdsProviderConfig(in AdsProviderConfig) AdsProviderConfig {
	out := in
	if in.EthicalAds.Keywords != nil {
		out.EthicalAds.Keywords = append([]string(nil), in.EthicalAds.Keywords...)
	} else {
		out.EthicalAds.Keywords = []string{}
	}
	if in.HouseAds != nil {
		out.HouseAds = make([]HouseAdCreative, len(in.HouseAds))
		for i, item := range in.HouseAds {
			copied := item
			if item.Tags != nil {
				copied.Tags = append([]string(nil), item.Tags...)
			} else {
				copied.Tags = []string{}
			}
			out.HouseAds[i] = copied
		}
	} else {
		out.HouseAds = []HouseAdCreative{}
	}
	return out
}

// GetAdsProviderConfig returns the current ads provider configuration from the
// in-memory cache, loading once from PostgreSQL on cache miss.
func GetAdsProviderConfig(ctx context.Context) (AdsProviderConfig, error) {
	if cached, ok := adsProviderCache.get(); ok {
		return cached, nil
	}

	database := currentDB()
	if database == nil {
		return DefaultAdsProviderConfig(), nil
	}

	var row model.AdsProviderSetting
	err := database.WithContext(ctx).Where("id = ?", adsProviderSettingSingletonID).First(&row).Error
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			def := DefaultAdsProviderConfig()
			adsProviderCache.set(def)
			return def, nil
		}
		return AdsProviderConfig{}, err
	}

	var cfg AdsProviderConfig
	if err := json.Unmarshal([]byte(row.ConfigJSON), &cfg); err != nil {
		return AdsProviderConfig{}, fmt.Errorf("decode ads_provider_settings: %w", err)
	}
	cfg.Version = row.Version
	if !row.UpdatedAt.IsZero() {
		cfg.UpdatedAt = row.UpdatedAt.UTC().Format(time.RFC3339)
	}
	cfg = ensureNonNilAdsSlices(cfg)
	adsProviderCache.set(cfg)
	return cloneAdsProviderConfig(cfg), nil
}

// SaveAdsProviderConfig validates, persists with an incremented version and
// updated timestamp, and invalidates/refreshes the in-memory cache.
func SaveAdsProviderConfig(ctx context.Context, input AdsProviderConfig, updatedBy string) (AdsProviderConfig, error) {
	normalized, err := ValidateAndNormalizeAdsProviderConfig(input)
	if err != nil {
		return AdsProviderConfig{}, err
	}

	database := currentDB()
	if database == nil {
		return AdsProviderConfig{}, ErrServiceDBNotInitialized
	}

	now := time.Now().UTC().Truncate(time.Second)
	updatedBy = strings.TrimSpace(updatedBy)

	var saved AdsProviderConfig
	err = database.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var existing model.AdsProviderSetting
		var currentVersion uint64
		findErr := tx.Where("id = ?", adsProviderSettingSingletonID).First(&existing).Error
		switch {
		case findErr == nil:
			currentVersion = existing.Version
		case errors.Is(findErr, gorm.ErrRecordNotFound):
			// Default unpersisted config starts at version 1 so first save becomes version 2.
			currentVersion = 1
		default:
			return findErr
		}

		nextVersion := currentVersion + 1
		toPersist := cloneAdsProviderConfig(normalized)
		toPersist.Version = nextVersion
		toPersist.UpdatedAt = now.Format(time.RFC3339)

		raw, marshalErr := json.Marshal(toPersist)
		if marshalErr != nil {
			return marshalErr
		}

		if errors.Is(findErr, gorm.ErrRecordNotFound) {
			row := model.AdsProviderSetting{
				ID:         adsProviderSettingSingletonID,
				ConfigJSON: string(raw),
				Version:    nextVersion,
				UpdatedBy:  updatedBy,
				CreatedAt:  now,
				UpdatedAt:  now,
			}
			if err := tx.Create(&row).Error; err != nil {
				return err
			}
		} else {
			if err := tx.Model(&model.AdsProviderSetting{}).
				Where("id = ?", adsProviderSettingSingletonID).
				Updates(map[string]any{
					"config_json": string(raw),
					"version":     nextVersion,
					"updated_by":  updatedBy,
					"updated_at":  now,
				}).Error; err != nil {
				return err
			}
		}

		saved = toPersist
		return nil
	})
	if err != nil {
		adsProviderCache.invalidate()
		return AdsProviderConfig{}, err
	}

	adsProviderCache.invalidate()
	adsProviderCache.set(saved)
	return cloneAdsProviderConfig(saved), nil
}

// ValidateAndNormalizeAdsProviderConfig validates and sanitizes an AdsProviderConfig payload.
func ValidateAndNormalizeAdsProviderConfig(input AdsProviderConfig) (AdsProviderConfig, error) {
	out := cloneAdsProviderConfig(input)

	out.Provider = strings.ToLower(strings.TrimSpace(out.Provider))
	switch out.Provider {
	case AdsProviderOff, AdsProviderHouse, AdsProviderEthicalAds, AdsProviderCarbon, AdsProviderAdSense:
	default:
		return AdsProviderConfig{}, fmt.Errorf("%w: provider must be one of off, house, ethicalads, carbon, adsense", ErrInvalidAdsProviderConfig)
	}

	if out.HoldoutPercent < 0 || out.HoldoutPercent > 100 {
		return AdsProviderConfig{}, fmt.Errorf("%w: holdoutPercent must be between 0 and 100", ErrInvalidAdsProviderConfig)
	}

	out.EthicalAds.PublisherID = strings.TrimSpace(out.EthicalAds.PublisherID)
	out.EthicalAds.AdType = strings.ToLower(strings.TrimSpace(out.EthicalAds.AdType))
	if out.EthicalAds.AdType == "" {
		out.EthicalAds.AdType = "image"
	}
	if out.EthicalAds.AdType != "image" && out.EthicalAds.AdType != "text" {
		return AdsProviderConfig{}, fmt.Errorf("%w: ethicalAds.adType must be image or text", ErrInvalidAdsProviderConfig)
	}
	out.EthicalAds.Keywords = sanitizeStringList(out.EthicalAds.Keywords)

	out.CarbonAds.ServeID = strings.TrimSpace(out.CarbonAds.ServeID)
	out.CarbonAds.Placement = strings.TrimSpace(out.CarbonAds.Placement)

	out.AdSense.ClientID = strings.TrimSpace(out.AdSense.ClientID)
	out.AdSense.SlotID = strings.TrimSpace(out.AdSense.SlotID)

	if !out.KillSwitch {
		switch out.Provider {
		case AdsProviderEthicalAds:
			if out.EthicalAds.PublisherID == "" {
				return AdsProviderConfig{}, fmt.Errorf("%w: ethicalAds.publisherId is required when provider is ethicalads", ErrInvalidAdsProviderConfig)
			}
		case AdsProviderCarbon:
			if out.CarbonAds.ServeID == "" || out.CarbonAds.Placement == "" {
				return AdsProviderConfig{}, fmt.Errorf("%w: carbonAds.serveId and carbonAds.placement are required when provider is carbon", ErrInvalidAdsProviderConfig)
			}
		case AdsProviderAdSense:
			if out.AdSense.ClientID == "" || out.AdSense.SlotID == "" {
				return AdsProviderConfig{}, fmt.Errorf("%w: adsense.clientId and adsense.slotId are required when provider is adsense", ErrInvalidAdsProviderConfig)
			}
		}
	}

	seenIDs := make(map[string]struct{}, len(out.HouseAds))
	sanitizedHouse := make([]HouseAdCreative, 0, len(out.HouseAds))
	for i, item := range out.HouseAds {
		item.ID = strings.TrimSpace(item.ID)
		item.Title = strings.TrimSpace(item.Title)
		item.TitleZh = strings.TrimSpace(item.TitleZh)
		item.Description = strings.TrimSpace(item.Description)
		item.DescriptionZh = strings.TrimSpace(item.DescriptionZh)
		item.CTAText = strings.TrimSpace(item.CTAText)
		item.CTATextZh = strings.TrimSpace(item.CTATextZh)
		item.Href = strings.TrimSpace(item.Href)
		item.ImageURL = strings.TrimSpace(item.ImageURL)
		item.Tags = sanitizeStringList(item.Tags)

		if item.ID == "" {
			return AdsProviderConfig{}, fmt.Errorf("%w: houseAds[%d].id is required", ErrInvalidAdsProviderConfig, i)
		}
		if _, dup := seenIDs[item.ID]; dup {
			return AdsProviderConfig{}, fmt.Errorf("%w: houseAds[%d].id must be unique", ErrInvalidAdsProviderConfig, i)
		}
		seenIDs[item.ID] = struct{}{}

		if !isSafeAdsURL(item.Href) {
			return AdsProviderConfig{}, fmt.Errorf("%w: houseAds[%d].href must be empty or start with https:// or /", ErrInvalidAdsProviderConfig, i)
		}
		if !isSafeAdsURL(item.ImageURL) {
			return AdsProviderConfig{}, fmt.Errorf("%w: houseAds[%d].imageUrl must be empty or start with https:// or /", ErrInvalidAdsProviderConfig, i)
		}
		sanitizedHouse = append(sanitizedHouse, item)
	}
	out.HouseAds = sanitizedHouse

	out.AdFreeCTA.Text = strings.TrimSpace(out.AdFreeCTA.Text)
	out.AdFreeCTA.TextZh = strings.TrimSpace(out.AdFreeCTA.TextZh)
	out.AdFreeCTA.Href = strings.TrimSpace(out.AdFreeCTA.Href)
	if !isSafeAdsURL(out.AdFreeCTA.Href) {
		return AdsProviderConfig{}, fmt.Errorf("%w: adFreeCta.href must be empty or start with https:// or /", ErrInvalidAdsProviderConfig)
	}

	return out, nil
}

func isSafeAdsURL(raw string) bool {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return true
	}
	for _, r := range trimmed {
		if r <= 0x20 || r == 0x7f {
			return false
		}
	}
	if strings.HasPrefix(trimmed, "/") {
		// Reject protocol-relative //evil.com and backslash-escaped /\evil.com.
		if strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "/\\") {
			return false
		}
		return true
	}
	if !strings.HasPrefix(trimmed, "https://") {
		return false
	}
	parsed, err := url.Parse(trimmed)
	if err != nil {
		return false
	}
	return parsed.Scheme == "https" && parsed.Host != ""
}

func sanitizeStringList(items []string) []string {
	out := make([]string, 0, len(items))
	for _, item := range items {
		trimmed := strings.TrimSpace(item)
		if trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func ensureNonNilAdsSlices(cfg AdsProviderConfig) AdsProviderConfig {
	if cfg.EthicalAds.Keywords == nil {
		cfg.EthicalAds.Keywords = []string{}
	}
	if cfg.HouseAds == nil {
		cfg.HouseAds = []HouseAdCreative{}
	}
	for i := range cfg.HouseAds {
		if cfg.HouseAds[i].Tags == nil {
			cfg.HouseAds[i].Tags = []string{}
		}
	}
	return cfg
}
