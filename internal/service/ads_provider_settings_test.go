package service

import (
	"context"
	"errors"
	"testing"

	"gorm.io/driver/sqlite"
	"gorm.io/gorm"

	"account/internal/model"
)

func setupAdsProviderTestDB(t *testing.T) *gorm.DB {
	t.Helper()
	db, err := gorm.Open(sqlite.Open("file:ads_provider_service_test?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatalf("open sqlite db: %v", err)
	}
	if err := db.AutoMigrate(&model.AdsProviderSetting{}); err != nil {
		t.Fatalf("automigrate ads_provider_settings: %v", err)
	}
	SetDB(db)
	t.Cleanup(func() {
		SetDB(nil)
		sqlDB, _ := db.DB()
		_ = sqlDB.Close()
	})
	return db
}

func TestAdsProviderConfigDefaultsAndCacheInvalidation(t *testing.T) {
	db := setupAdsProviderTestDB(t)
	ctx := context.Background()

	var queryCount int
	if err := db.Callback().Query().Before("gorm:query").Register("count_ads_queries", func(*gorm.DB) {
		queryCount++
	}); err != nil {
		t.Fatalf("register query callback: %v", err)
	}

	// First read loads from DB (no row yet -> default house config) and populates cache.
	cfg, err := GetAdsProviderConfig(ctx)
	if err != nil {
		t.Fatalf("GetAdsProviderConfig: %v", err)
	}
	if cfg.Provider != AdsProviderHouse {
		t.Fatalf("expected default provider %q, got %q", AdsProviderHouse, cfg.Provider)
	}
	if cfg.KillSwitch {
		t.Fatalf("expected default killSwitch false, got true")
	}
	if cfg.HoldoutPercent != 10 {
		t.Fatalf("expected default holdoutPercent 10, got %d", cfg.HoldoutPercent)
	}
	if cfg.Version != 1 {
		t.Fatalf("expected default version 1, got %d", cfg.Version)
	}
	if len(cfg.HouseAds) != 3 {
		t.Fatalf("expected 3 default house ads, got %d", len(cfg.HouseAds))
	}
	if cfg.HouseAds[0].ID != "xworkmate-workspace" || cfg.HouseAds[1].ID != "xconnect-network" || cfg.HouseAds[2].ID != "xwork-suite" {
		t.Fatalf("unexpected default house ad IDs: %+v", cfg.HouseAds)
	}
	if queryCount != 1 {
		t.Fatalf("expected 1 SQL query on cold cache, got %d", queryCount)
	}

	// Subsequent reads MUST hit in-memory cache with 0 SQL queries.
	for i := 0; i < 5; i++ {
		cached, err := GetAdsProviderConfig(ctx)
		if err != nil {
			t.Fatalf("cached GetAdsProviderConfig: %v", err)
		}
		if cached.Provider != AdsProviderHouse || len(cached.HouseAds) != 3 {
			t.Fatalf("unexpected cached config: %+v", cached)
		}
	}
	if queryCount != 1 {
		t.Fatalf("expected 0 additional SQL queries after cache warm, got total %d", queryCount)
	}

	// Save updates version, updatedAt, DB, and refreshes cache.
	next := DefaultAdsProviderConfig()
	next.Provider = AdsProviderEthicalAds
	next.KillSwitch = false
	next.HoldoutPercent = 25
	next.EthicalAds.PublisherID = "xworktech-pub"
	next.EthicalAds.AdType = "text"

	saved, err := SaveAdsProviderConfig(ctx, next, "admin@example.com")
	if err != nil {
		t.Fatalf("SaveAdsProviderConfig: %v", err)
	}
	if saved.Version != 2 {
		t.Fatalf("expected version 2 after first save, got %d", saved.Version)
	}
	if saved.UpdatedAt == "" {
		t.Fatalf("expected non-empty updatedAt")
	}

	queriesAfterSave := queryCount
	got, err := GetAdsProviderConfig(ctx)
	if err != nil {
		t.Fatalf("GetAdsProviderConfig after save: %v", err)
	}
	if got.Provider != AdsProviderEthicalAds || got.HoldoutPercent != 25 || got.Version != 2 {
		t.Fatalf("unexpected config after save: %+v", got)
	}
	if queryCount != queriesAfterSave {
		t.Fatalf("expected 0 SQL queries immediately after save, got %d -> %d", queriesAfterSave, queryCount)
	}

	// Force cache miss to confirm persistence in DB.
	InvalidateAdsProviderConfigCache()
	reloaded, err := GetAdsProviderConfig(ctx)
	if err != nil {
		t.Fatalf("GetAdsProviderConfig after invalidate: %v", err)
	}
	if reloaded.Provider != AdsProviderEthicalAds || reloaded.EthicalAds.PublisherID != "xworktech-pub" || reloaded.Version != 2 {
		t.Fatalf("unexpected reloaded config: %+v", reloaded)
	}
	if queryCount != queriesAfterSave+1 {
		t.Fatalf("expected exactly 1 SQL query after invalidation, got %d -> %d", queriesAfterSave, queryCount)
	}
}

func TestValidateAdsProviderConfig(t *testing.T) {
	base := DefaultAdsProviderConfig()

	t.Run("accepts default house config", func(t *testing.T) {
		if _, err := ValidateAndNormalizeAdsProviderConfig(base); err != nil {
			t.Fatalf("expected default valid, got %v", err)
		}
	})

	t.Run("rejects unknown provider", func(t *testing.T) {
		c := base
		c.Provider = "taboola"
		if _, err := ValidateAndNormalizeAdsProviderConfig(c); !errors.Is(err, ErrInvalidAdsProviderConfig) {
			t.Fatalf("expected ErrInvalidAdsProviderConfig, got %v", err)
		}
	})

	t.Run("rejects out of range holdoutPercent", func(t *testing.T) {
		for _, bad := range []int{-1, 101} {
			c := base
			c.HoldoutPercent = bad
			if _, err := ValidateAndNormalizeAdsProviderConfig(c); !errors.Is(err, ErrInvalidAdsProviderConfig) {
				t.Fatalf("expected error for holdoutPercent=%d, got %v", bad, err)
			}
		}
	})

	t.Run("rejects invalid ethicalAds adType", func(t *testing.T) {
		c := base
		c.EthicalAds.AdType = "video"
		if _, err := ValidateAndNormalizeAdsProviderConfig(c); !errors.Is(err, ErrInvalidAdsProviderConfig) {
			t.Fatalf("expected error for invalid adType, got %v", err)
		}
	})

	t.Run("rejects unsafe URLs", func(t *testing.T) {
		unsafeURLs := []string{
			"javascript:alert(1)",
			"data:text/html,<script>alert(1)</script>",
			"http://xworktech.com/insecure",
			"//evil.com/phish",
			`/\evil.com/phish`,
			"vbscript:msgbox(1)",
		}
		for _, bad := range unsafeURLs {
			c := cloneAdsProviderConfig(base)
			c.HouseAds[0].Href = bad
			if _, err := ValidateAndNormalizeAdsProviderConfig(c); !errors.Is(err, ErrInvalidAdsProviderConfig) {
				t.Fatalf("expected rejection for houseAds.href=%q, got %v", bad, err)
			}

			c = cloneAdsProviderConfig(base)
			c.HouseAds[0].ImageURL = bad
			if _, err := ValidateAndNormalizeAdsProviderConfig(c); !errors.Is(err, ErrInvalidAdsProviderConfig) {
				t.Fatalf("expected rejection for houseAds.imageUrl=%q, got %v", bad, err)
			}

			c = cloneAdsProviderConfig(base)
			c.AdFreeCTA.Href = bad
			if _, err := ValidateAndNormalizeAdsProviderConfig(c); !errors.Is(err, ErrInvalidAdsProviderConfig) {
				t.Fatalf("expected rejection for adFreeCta.href=%q, got %v", bad, err)
			}
		}
	})

	t.Run("requires third-party credentials when killSwitch is false", func(t *testing.T) {
		c := cloneAdsProviderConfig(base)
		c.KillSwitch = false
		c.Provider = AdsProviderEthicalAds
		c.EthicalAds.PublisherID = ""
		if _, err := ValidateAndNormalizeAdsProviderConfig(c); !errors.Is(err, ErrInvalidAdsProviderConfig) {
			t.Fatalf("expected error for missing ethicalAds.publisherId, got %v", err)
		}

		c = cloneAdsProviderConfig(base)
		c.KillSwitch = false
		c.Provider = AdsProviderCarbon
		c.CarbonAds.ServeID = "SRV"
		c.CarbonAds.Placement = ""
		if _, err := ValidateAndNormalizeAdsProviderConfig(c); !errors.Is(err, ErrInvalidAdsProviderConfig) {
			t.Fatalf("expected error for missing carbonAds.placement, got %v", err)
		}

		c = cloneAdsProviderConfig(base)
		c.KillSwitch = false
		c.Provider = AdsProviderAdSense
		c.AdSense.ClientID = "ca-pub-123"
		c.AdSense.SlotID = ""
		if _, err := ValidateAndNormalizeAdsProviderConfig(c); !errors.Is(err, ErrInvalidAdsProviderConfig) {
			t.Fatalf("expected error for missing adsense.slotId, got %v", err)
		}
	})

	t.Run("preserves provider when killSwitch is true without requiring third-party credentials", func(t *testing.T) {
		c := cloneAdsProviderConfig(base)
		c.KillSwitch = true
		c.Provider = AdsProviderCarbon
		c.CarbonAds.ServeID = ""
		c.CarbonAds.Placement = ""
		got, err := ValidateAndNormalizeAdsProviderConfig(c)
		if err != nil {
			t.Fatalf("expected valid config with killSwitch=true, got %v", err)
		}
		if got.Provider != AdsProviderCarbon || !got.KillSwitch {
			t.Fatalf("expected provider preserved with killSwitch=true, got %+v", got)
		}
	})
}
