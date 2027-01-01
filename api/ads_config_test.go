package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"golang.org/x/crypto/bcrypt"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"

	"account/internal/model"
	"account/internal/service"
	"account/internal/store"
)

type adsConfigTestEnv struct {
	router        *gin.Engine
	store         store.Store
	adminToken    string
	operatorToken string
	readOnlyToken string
	userToken     string
	userID        string
	suspendedID   string
	suspendedTok  string
}

func setupAdsConfigTestEnv(t *testing.T) adsConfigTestEnv {
	t.Helper()
	gin.SetMode(gin.TestMode)

	db, err := gorm.Open(sqlite.Open("file:"+t.Name()+"?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	if err := db.AutoMigrate(&model.AdminSetting{}, &model.AdsProviderSetting{}); err != nil {
		t.Fatalf("auto migrate: %v", err)
	}
	service.SetDB(db)
	t.Cleanup(func() {
		service.SetDB(nil)
		sqlDB, _ := db.DB()
		_ = sqlDB.Close()
	})

	memoryStore := store.NewMemoryStore()
	ctx := context.Background()

	createUser := func(name, email, password, role string, level int, perms []string, active bool) (*store.User, string) {
		hashed, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.MinCost)
		if err != nil {
			t.Fatalf("hash password: %v", err)
		}
		user := &store.User{
			Name:          name,
			Email:         email,
			PasswordHash:  string(hashed),
			Role:          role,
			Level:         level,
			Permissions:   perms,
			EmailVerified: true,
			Active:        active,
		}
		if err := memoryStore.CreateUser(ctx, user); err != nil {
			t.Fatalf("create user %s: %v", email, err)
		}
		if !active {
			user.Active = false
			if err := memoryStore.UpdateUser(ctx, user); err != nil {
				t.Fatalf("deactivate user %s: %v", email, err)
			}
		}
		return user, password
	}

	_, adminPass := createUser("admin", "admin@example.com", "AdminPass123!", store.RoleAdmin, store.LevelAdmin, nil, true)
	_, operatorPass := createUser("operator", "operator@example.com", "OperatorPass123!", store.RoleOperator, store.LevelOperator, nil, true)
	_, readOnlyPass := createUser("readonly", "readonly@example.com", "ReadOnlyPass123!", store.RoleReadOnly, store.LevelUser, []string{permissionAdminSettingsRead, permissionAdminSettingsWrite}, true)
	regularUser, userPass := createUser("user", "user@example.com", "UserPass123!", store.RoleUser, store.LevelUser, nil, true)
	suspendedUser, suspendedPass := createUser("suspended", "suspended@example.com", "SuspendedPass123!", store.RoleUser, store.LevelUser, nil, true)

	router := gin.New()
	RegisterRoutes(router, WithStore(memoryStore), WithEmailVerification(false))

	login := func(email, password string) string {
		payload := map[string]string{
			"email":    email,
			"password": password,
		}
		body, _ := json.Marshal(payload)
		req := httptest.NewRequest(http.MethodPost, "/api/auth/login", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		resp := httptest.NewRecorder()
		router.ServeHTTP(resp, req)
		if resp.Code != http.StatusOK {
			t.Fatalf("login failed for %s: %d %s", email, resp.Code, resp.Body.String())
		}
		var result struct {
			Token string `json:"token"`
		}
		if err := json.Unmarshal(resp.Body.Bytes(), &result); err != nil {
			t.Fatalf("decode login response: %v", err)
		}
		return result.Token
	}

	suspendedTok := login("suspended@example.com", suspendedPass)
	suspendedUser.Active = false
	if err := memoryStore.UpdateUser(ctx, suspendedUser); err != nil {
		t.Fatalf("suspend user after login: %v", err)
	}

	return adsConfigTestEnv{
		router:        router,
		store:         memoryStore,
		adminToken:    login("admin@example.com", adminPass),
		operatorToken: login("operator@example.com", operatorPass),
		readOnlyToken: login("readonly@example.com", readOnlyPass),
		userToken:     login("user@example.com", userPass),
		userID:        regularUser.ID,
		suspendedID:   suspendedUser.ID,
		suspendedTok:  suspendedTok,
	}
}

func TestAdsConfigDefaultAndAdminRBAC(t *testing.T) {
	env := setupAdsConfigTestEnv(t)

	// 1. Default config on both admin paths (/api/admin/ads-config and /api/auth/admin/ads-config)
	for _, path := range []string{"/api/admin/ads-config", "/api/auth/admin/ads-config"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Authorization", "Bearer "+env.adminToken)
		resp := httptest.NewRecorder()
		env.router.ServeHTTP(resp, req)
		if resp.Code != http.StatusOK {
			t.Fatalf("GET %s expected 200, got %d (%s)", path, resp.Code, resp.Body.String())
		}
		var cfg service.AdsProviderConfig
		if err := json.Unmarshal(resp.Body.Bytes(), &cfg); err != nil {
			t.Fatalf("decode %s: %v", path, err)
		}
		if cfg.Provider != service.AdsProviderHouse || cfg.KillSwitch || cfg.HoldoutPercent != 10 || len(cfg.HouseAds) != 3 {
			t.Fatalf("unexpected default config from %s: %+v", path, cfg)
		}
	}

	// 2. Unauthenticated -> 401
	req := httptest.NewRequest(http.MethodGet, "/api/admin/ads-config", nil)
	resp := httptest.NewRecorder()
	env.router.ServeHTTP(resp, req)
	if resp.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated admin GET, got %d", resp.Code)
	}

	// 3. Regular user -> 403 on GET and PUT
	req = httptest.NewRequest(http.MethodGet, "/api/admin/ads-config", nil)
	req.Header.Set("Authorization", "Bearer "+env.userToken)
	resp = httptest.NewRecorder()
	env.router.ServeHTTP(resp, req)
	if resp.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for user GET, got %d", resp.Code)
	}

	validBody, _ := json.Marshal(service.DefaultAdsProviderConfig())
	req = httptest.NewRequest(http.MethodPut, "/api/admin/ads-config", bytes.NewReader(validBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+env.userToken)
	resp = httptest.NewRecorder()
	env.router.ServeHTTP(resp, req)
	if resp.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for user PUT, got %d", resp.Code)
	}

	// 4. Operator -> 200 on GET (admin.settings.read), 403 on PUT (no admin.settings.write)
	req = httptest.NewRequest(http.MethodGet, "/api/admin/ads-config", nil)
	req.Header.Set("Authorization", "Bearer "+env.operatorToken)
	resp = httptest.NewRecorder()
	env.router.ServeHTTP(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200 for operator GET, got %d (%s)", resp.Code, resp.Body.String())
	}

	req = httptest.NewRequest(http.MethodPut, "/api/admin/ads-config", bytes.NewReader(validBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+env.operatorToken)
	resp = httptest.NewRecorder()
	env.router.ServeHTTP(resp, req)
	if resp.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for operator PUT, got %d", resp.Code)
	}

	// 5. Read-only account -> 200 on GET, 403 read_only_account on PUT
	req = httptest.NewRequest(http.MethodGet, "/api/admin/ads-config", nil)
	req.Header.Set("Authorization", "Bearer "+env.readOnlyToken)
	resp = httptest.NewRecorder()
	env.router.ServeHTTP(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200 for readonly GET, got %d (%s)", resp.Code, resp.Body.String())
	}

	req = httptest.NewRequest(http.MethodPut, "/api/admin/ads-config", bytes.NewReader(validBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+env.readOnlyToken)
	resp = httptest.NewRecorder()
	env.router.ServeHTTP(resp, req)
	if resp.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for readonly PUT, got %d (%s)", resp.Code, resp.Body.String())
	}
}

func TestAdsConfigValidationErrors(t *testing.T) {
	env := setupAdsConfigTestEnv(t)

	cases := []struct {
		name   string
		mutate func(*service.AdsProviderConfig)
	}{
		{
			name: "invalid provider",
			mutate: func(c *service.AdsProviderConfig) {
				c.Provider = "unknown-network"
			},
		},
		{
			name: "holdout negative",
			mutate: func(c *service.AdsProviderConfig) {
				c.HoldoutPercent = -5
			},
		},
		{
			name: "holdout over 100",
			mutate: func(c *service.AdsProviderConfig) {
				c.HoldoutPercent = 101
			},
		},
		{
			name: "invalid ethicalAds adType",
			mutate: func(c *service.AdsProviderConfig) {
				c.EthicalAds.AdType = "popup"
			},
		},
		{
			name: "javascript XSS href",
			mutate: func(c *service.AdsProviderConfig) {
				c.HouseAds[0].Href = "javascript:alert(document.cookie)"
			},
		},
		{
			name: "data URI imageUrl",
			mutate: func(c *service.AdsProviderConfig) {
				c.HouseAds[0].ImageURL = "data:image/svg+xml,<svg onload=alert(1)>"
			},
		},
		{
			name: "insecure http adFreeCta href",
			mutate: func(c *service.AdsProviderConfig) {
				c.AdFreeCTA.Href = "http://console.svc.plus/panel/subscription"
			},
		},
		{
			name: "ethicalads missing publisherId when killSwitch false",
			mutate: func(c *service.AdsProviderConfig) {
				c.Provider = service.AdsProviderEthicalAds
				c.KillSwitch = false
				c.EthicalAds.PublisherID = ""
			},
		},
		{
			name: "carbon missing serveId/placement when killSwitch false",
			mutate: func(c *service.AdsProviderConfig) {
				c.Provider = service.AdsProviderCarbon
				c.KillSwitch = false
				c.CarbonAds.ServeID = "CKY"
				c.CarbonAds.Placement = ""
			},
		},
		{
			name: "adsense missing clientId/slotId when killSwitch false",
			mutate: func(c *service.AdsProviderConfig) {
				c.Provider = service.AdsProviderAdSense
				c.KillSwitch = false
				c.AdSense.ClientID = "ca-pub-123"
				c.AdSense.SlotID = ""
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := service.DefaultAdsProviderConfig()
			tc.mutate(&cfg)
			body, _ := json.Marshal(cfg)
			req := httptest.NewRequest(http.MethodPut, "/api/admin/ads-config", bytes.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Authorization", "Bearer "+env.adminToken)
			resp := httptest.NewRecorder()
			env.router.ServeHTTP(resp, req)
			if resp.Code != http.StatusBadRequest {
				t.Fatalf("%s: expected 400, got %d (%s)", tc.name, resp.Code, resp.Body.String())
			}
		})
	}
}

func TestPublicAdsConfigCacheETagAndKillSwitch(t *testing.T) {
	env := setupAdsConfigTestEnv(t)

	// 1. Public GET works without auth and sets Cache-Control + ETag.
	req := httptest.NewRequest(http.MethodGet, "/api/public/ads-config", nil)
	resp := httptest.NewRecorder()
	env.router.ServeHTTP(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (%s)", resp.Code, resp.Body.String())
	}
	if gotCC := resp.Header().Get("Cache-Control"); gotCC != publicAdsCacheControl {
		t.Fatalf("unexpected Cache-Control: %q", gotCC)
	}
	etag1 := resp.Header().Get("ETag")
	if etag1 == "" {
		t.Fatalf("expected non-empty ETag")
	}

	// 2. If-None-Match returns 304 Not Modified.
	req = httptest.NewRequest(http.MethodGet, "/api/public/ads-config", nil)
	req.Header.Set("If-None-Match", etag1)
	resp = httptest.NewRecorder()
	env.router.ServeHTTP(resp, req)
	if resp.Code != http.StatusNotModified {
		t.Fatalf("expected 304 Not Modified, got %d", resp.Code)
	}
	if resp.Body.Len() != 0 {
		t.Fatalf("expected empty body on 304, got %q", resp.Body.String())
	}

	// 3. Admin saves ethicalads with killSwitch=true -> admin preserves provider & credentials,
	//    public returns effective provider="off" with killSwitch=true, and ETag rotates.
	cfg := service.DefaultAdsProviderConfig()
	cfg.Provider = service.AdsProviderEthicalAds
	cfg.KillSwitch = true
	cfg.EthicalAds.PublisherID = "xworktech-pub"
	body, _ := json.Marshal(cfg)
	req = httptest.NewRequest(http.MethodPut, "/api/admin/ads-config", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+env.adminToken)
	resp = httptest.NewRecorder()
	env.router.ServeHTTP(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("PUT killSwitch=true expected 200, got %d (%s)", resp.Code, resp.Body.String())
	}
	var saved service.AdsProviderConfig
	if err := json.Unmarshal(resp.Body.Bytes(), &saved); err != nil {
		t.Fatalf("decode saved: %v", err)
	}
	if saved.Provider != service.AdsProviderEthicalAds || !saved.KillSwitch || saved.EthicalAds.PublisherID != "xworktech-pub" || saved.Version != 2 {
		t.Fatalf("admin response should preserve provider & credentials with version 2: %+v", saved)
	}

	req = httptest.NewRequest(http.MethodGet, "/api/public/ads-config", nil)
	req.Header.Set("If-None-Match", etag1)
	resp = httptest.NewRecorder()
	env.router.ServeHTTP(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200 after config change, got %d", resp.Code)
	}
	etag2 := resp.Header().Get("ETag")
	if etag2 == "" || etag2 == etag1 {
		t.Fatalf("expected rotated ETag, old=%q new=%q", etag1, etag2)
	}
	var pubCfg service.AdsProviderConfig
	if err := json.Unmarshal(resp.Body.Bytes(), &pubCfg); err != nil {
		t.Fatalf("decode public cfg: %v", err)
	}
	if pubCfg.Provider != service.AdsProviderOff || !pubCfg.KillSwitch {
		t.Fatalf("public config must return effective provider=off when killSwitch=true, got %+v", pubCfg)
	}

	// 4. Admin flips killSwitch=false -> public serves provider="ethicalads".
	cfg.KillSwitch = false
	body, _ = json.Marshal(cfg)
	req = httptest.NewRequest(http.MethodPut, "/api/auth/admin/ads-config", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+env.adminToken)
	resp = httptest.NewRecorder()
	env.router.ServeHTTP(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("PUT killSwitch=false expected 200, got %d (%s)", resp.Code, resp.Body.String())
	}

	req = httptest.NewRequest(http.MethodGet, "/api/public/ads-config", nil)
	resp = httptest.NewRecorder()
	env.router.ServeHTTP(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.Code)
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &pubCfg); err != nil {
		t.Fatalf("decode public cfg: %v", err)
	}
	if pubCfg.Provider != service.AdsProviderEthicalAds || pubCfg.KillSwitch || pubCfg.Version != 3 {
		t.Fatalf("expected active ethicalads v3, got %+v", pubCfg)
	}
}

func TestAdTierEndpointMatrix(t *testing.T) {
	now := time.Now().UTC()

	fetchTier := func(t *testing.T, router *gin.Engine, bearer string, cookie string) adTierResponse {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/api/auth/ad-tier", nil)
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		if cookie != "" {
			req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: cookie})
		}
		resp := httptest.NewRecorder()
		router.ServeHTTP(resp, req)
		if resp.Code != http.StatusOK {
			t.Fatalf("expected HTTP 200 from /api/auth/ad-tier, got %d (%s)", resp.Code, resp.Body.String())
		}
		if cc := resp.Header().Get("Cache-Control"); cc != "private, no-store" {
			t.Fatalf("expected Cache-Control private, no-store, got %q", cc)
		}
		// Ensure zero PII: response must contain ONLY the 3 expected keys.
		var rawMap map[string]any
		if err := json.Unmarshal(resp.Body.Bytes(), &rawMap); err != nil {
			t.Fatalf("decode raw map: %v", err)
		}
		if len(rawMap) != 3 {
			t.Fatalf("unexpected extra fields (PII risk): %+v", rawMap)
		}
		for _, k := range []string{"authenticated", "hasActivePaidSubscription", "tier"} {
			if _, ok := rawMap[k]; !ok {
				t.Fatalf("missing expected key %q in %+v", k, rawMap)
			}
		}
		var out adTierResponse
		if err := json.Unmarshal(resp.Body.Bytes(), &out); err != nil {
			t.Fatalf("decode adTierResponse: %v", err)
		}
		return out
	}

	t.Run("guest missing invalid expired and suspended tokens", func(t *testing.T) {
		env := setupAdsConfigTestEnv(t)

		got := fetchTier(t, env.router, "", "")
		if got.Authenticated || got.HasActivePaidSubscription || got.Tier != "guest" {
			t.Fatalf("expected guest, got %+v", got)
		}

		got = fetchTier(t, env.router, "invalid-token-xyz", "")
		if got.Authenticated || got.HasActivePaidSubscription || got.Tier != "guest" {
			t.Fatalf("expected guest for invalid bearer, got %+v", got)
		}

		got = fetchTier(t, env.router, "", "expired-cookie-xyz")
		if got.Authenticated || got.HasActivePaidSubscription || got.Tier != "guest" {
			t.Fatalf("expected guest for invalid cookie, got %+v", got)
		}

		got = fetchTier(t, env.router, env.suspendedTok, "")
		if got.Authenticated || got.HasActivePaidSubscription || got.Tier != "guest" {
			t.Fatalf("expected guest for suspended account, got %+v", got)
		}
	})

	subCases := []struct {
		name     string
		subs     []store.Subscription
		quota    *store.AccountQuotaState
		wantPaid bool
		wantTier string
	}{
		{
			name:     "logged-in free (no subscriptions)",
			wantPaid: false,
			wantTier: "free",
		},
		{
			name: "non-paid plans TRIAL_ONCE_5GB WHITELIST_FREE FREE",
			subs: []store.Subscription{
				{Provider: "stripe", Kind: "subscription", PlanID: "TRIAL_ONCE_5GB", ExternalID: "sub_t1", Status: "active"},
				{Provider: "stripe", Kind: "subscription", PlanID: store.BillingPlanWhitelistFree, ExternalID: "sub_w1", Status: "active"},
				{Provider: "stripe", Kind: "subscription", PlanID: store.BillingPlanFree, ExternalID: "sub_f1", Status: "active"},
			},
			wantPaid: false,
			wantTier: "free",
		},
		{
			name: "stripe trialing strictly excluded",
			subs: []store.Subscription{
				{
					Provider: "stripe", Kind: "subscription", PlanID: "PLUS-MONTHLY", ExternalID: "sub_trial", Status: "trialing",
					Meta: map[string]any{"expiresAt": now.Add(7 * 24 * time.Hour).Format(time.RFC3339)},
				},
			},
			wantPaid: false,
			wantTier: "free",
		},
		{
			name: "stripe active paid",
			subs: []store.Subscription{
				{
					Provider: "stripe", Kind: "subscription", PlanID: "PLUS-MONTHLY", ExternalID: "sub_active", Status: "active",
					Meta: map[string]any{"expiresAt": now.Add(20 * 24 * time.Hour).Format(time.RFC3339)},
				},
			},
			wantPaid: true,
			wantTier: "paid",
		},
		{
			name: "stripe canceled within paid period",
			subs: []store.Subscription{
				{
					Provider: "stripe", Kind: "subscription", PlanID: "PRO-MONTHLY", ExternalID: "sub_cancel_in_period", Status: "canceled",
					Meta: map[string]any{"expiresAt": now.Add(5 * 24 * time.Hour).Format(time.RFC3339)},
				},
			},
			wantPaid: true,
			wantTier: "paid",
		},
		{
			name: "stripe canceled expired",
			subs: []store.Subscription{
				{
					Provider: "stripe", Kind: "subscription", PlanID: "PRO-MONTHLY", ExternalID: "sub_cancel_expired", Status: "canceled",
					Meta: map[string]any{"expiresAt": now.Add(-1 * time.Hour).Format(time.RFC3339)},
				},
			},
			wantPaid: false,
			wantTier: "free",
		},
		{
			name: "stripe expired and non-active statuses",
			subs: []store.Subscription{
				{Provider: "stripe", Kind: "subscription", PlanID: "PLUS-MONTHLY", ExternalID: "sub_1", Status: "expired", Meta: map[string]any{"expiresAt": now.Add(24 * time.Hour).Format(time.RFC3339)}},
				{Provider: "stripe", Kind: "subscription", PlanID: "PLUS-MONTHLY", ExternalID: "sub_2", Status: "revoked", Meta: map[string]any{"expiresAt": now.Add(24 * time.Hour).Format(time.RFC3339)}},
				{Provider: "stripe", Kind: "subscription", PlanID: "PLUS-MONTHLY", ExternalID: "sub_3", Status: "refunded", Meta: map[string]any{"expiresAt": now.Add(24 * time.Hour).Format(time.RFC3339)}},
				{Provider: "stripe", Kind: "subscription", PlanID: "PLUS-MONTHLY", ExternalID: "sub_4", Status: "unpaid", Meta: map[string]any{"expiresAt": now.Add(24 * time.Hour).Format(time.RFC3339)}},
				{Provider: "stripe", Kind: "subscription", PlanID: "PLUS-MONTHLY", ExternalID: "sub_5", Status: "paused", Meta: map[string]any{"expiresAt": now.Add(24 * time.Hour).Format(time.RFC3339)}},
				{Provider: "stripe", Kind: "subscription", PlanID: "PLUS-MONTHLY", ExternalID: "sub_6", Status: "incomplete", Meta: map[string]any{"expiresAt": now.Add(24 * time.Hour).Format(time.RFC3339)}},
				{Provider: "stripe", Kind: "subscription", PlanID: "PLUS-MONTHLY", ExternalID: "sub_7", Status: "incomplete_expired", Meta: map[string]any{"expiresAt": now.Add(24 * time.Hour).Format(time.RFC3339)}},
			},
			wantPaid: false,
			wantTier: "free",
		},
		{
			name: "stripe replaced subscription excluded",
			subs: []store.Subscription{
				{
					Provider: "stripe", Kind: "subscription", PlanID: "PLUS-MONTHLY", ExternalID: "sub_old", Status: "active",
					Meta: map[string]any{
						"expiresAt":                   now.Add(20 * 24 * time.Hour).Format(time.RFC3339),
						"replaced_by_subscription_id": "sub_new",
					},
				},
			},
			wantPaid: false,
			wantTier: "free",
		},
		{
			name: "stripe past_due within payment grace",
			subs: []store.Subscription{
				{
					Provider: "stripe", Kind: "subscription", PlanID: "PLUS-MONTHLY", ExternalID: "sub_past_due_grace", Status: "past_due",
					Meta: map[string]any{"expiresAt": now.Add(-12 * time.Hour).Format(time.RFC3339)},
				},
			},
			quota: func() *store.AccountQuotaState {
				since := now.Add(-24 * time.Hour)
				return &store.AccountQuotaState{Arrears: true, ArrearsSince: &since}
			}(),
			wantPaid: true,
			wantTier: "paid",
		},
		{
			name: "stripe past_due beyond payment grace",
			subs: []store.Subscription{
				{
					Provider: "stripe", Kind: "subscription", PlanID: "PLUS-MONTHLY", ExternalID: "sub_past_due_expired", Status: "past_due",
					Meta: map[string]any{"expiresAt": now.Add(-5 * 24 * time.Hour).Format(time.RFC3339)},
				},
			},
			quota: func() *store.AccountQuotaState {
				since := now.Add(-5 * 24 * time.Hour)
				return &store.AccountQuotaState{Arrears: true, ArrearsSince: &since}
			}(),
			wantPaid: false,
			wantTier: "free",
		},
		{
			name: "apple sandbox trial strictly excluded",
			subs: []store.Subscription{
				{
					Provider: "apple", Kind: "subscription", PlanID: "PRO-MONTHLY", ExternalID: "apple:sandbox:tx-1", Status: "active",
					Meta: map[string]any{
						"environment":  "Sandbox",
						"purchaseDate": now.Add(-1 * time.Hour).Format(time.RFC3339),
						"expiresAt":    now.Add(7 * 24 * time.Hour).Format(time.RFC3339),
					},
				},
			},
			wantPaid: false,
			wantTier: "free",
		},
		{
			name: "apple production active paid",
			subs: []store.Subscription{
				{
					Provider: "apple", Kind: "subscription", PlanID: "PRO-MONTHLY", ExternalID: "apple:production:tx-2", Status: "active",
					Meta: map[string]any{
						"environment":  "Production",
						"purchaseDate": now.Add(-2 * time.Hour).Format(time.RFC3339),
						"expiresAt":    now.Add(30 * 24 * time.Hour).Format(time.RFC3339),
					},
				},
			},
			wantPaid: true,
			wantTier: "paid",
		},
		{
			name: "apple production expired",
			subs: []store.Subscription{
				{
					Provider: "apple", Kind: "subscription", PlanID: "PRO-MONTHLY", ExternalID: "apple:production:tx-3", Status: "active",
					Meta: map[string]any{
						"environment":  "Production",
						"purchaseDate": now.Add(-31 * 24 * time.Hour).Format(time.RFC3339),
						"expiresAt":    now.Add(-1 * time.Hour).Format(time.RFC3339),
					},
				},
			},
			wantPaid: false,
			wantTier: "free",
		},
	}

	for _, tc := range subCases {
		t.Run(tc.name, func(t *testing.T) {
			env := setupAdsConfigTestEnv(t)
			ctx := context.Background()
			for i := range tc.subs {
				sub := tc.subs[i]
				sub.UserID = env.userID
				if err := env.store.UpsertSubscription(ctx, &sub); err != nil {
					t.Fatalf("upsert sub: %v", err)
				}
			}
			if tc.quota != nil {
				q := *tc.quota
				q.AccountUUID = env.userID
				if err := env.store.UpsertAccountQuotaState(ctx, &q); err != nil {
					t.Fatalf("upsert quota: %v", err)
				}
			}

			// Verify via Bearer token.
			got := fetchTier(t, env.router, env.userToken, "")
			if !got.Authenticated || got.HasActivePaidSubscription != tc.wantPaid || got.Tier != tc.wantTier {
				t.Fatalf("%s (bearer): got %+v, want paid=%v tier=%s", tc.name, got, tc.wantPaid, tc.wantTier)
			}

			// Verify via xc_session cookie (hits cache).
			gotCookie := fetchTier(t, env.router, "", env.userToken)
			if !gotCookie.Authenticated || gotCookie.HasActivePaidSubscription != tc.wantPaid || gotCookie.Tier != tc.wantTier {
				t.Fatalf("%s (cookie): got %+v, want paid=%v tier=%s", tc.name, gotCookie, tc.wantPaid, tc.wantTier)
			}
		})
	}
}

func TestAdTierCacheInvalidatedOnSubscriptionMutation(t *testing.T) {
	env := setupAdsConfigTestEnv(t)

	// Warm cache as logged-in free user.
	req := httptest.NewRequest(http.MethodGet, "/api/auth/ad-tier", nil)
	req.Header.Set("Authorization", "Bearer "+env.userToken)
	resp := httptest.NewRecorder()
	env.router.ServeHTTP(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.Code)
	}
	var before adTierResponse
	_ = json.Unmarshal(resp.Body.Bytes(), &before)
	if before.Tier != "free" {
		t.Fatalf("expected initial free tier, got %+v", before)
	}

	// Mutate store directly WITHOUT invalidating cache -> cached "free" must still be served (proving 120s in-memory cache).
	if err := env.store.UpsertSubscription(context.Background(), &store.Subscription{
		UserID:     env.userID,
		Provider:   "stripe",
		Kind:       "subscription",
		PlanID:     "PLUS-MONTHLY",
		ExternalID: "sub_live_upgrade",
		Status:     "active",
		Meta: map[string]any{
			"expiresAt": time.Now().UTC().Add(30 * 24 * time.Hour).Format(time.RFC3339),
		},
	}); err != nil {
		t.Fatalf("UpsertSubscription: %v", err)
	}

	req = httptest.NewRequest(http.MethodGet, "/api/auth/ad-tier", nil)
	req.Header.Set("Authorization", "Bearer "+env.userToken)
	resp = httptest.NewRecorder()
	env.router.ServeHTTP(resp, req)
	var cached adTierResponse
	_ = json.Unmarshal(resp.Body.Bytes(), &cached)
	if cached.Tier != "free" {
		t.Fatalf("expected cached free tier prior to invalidation, got %+v", cached)
	}

	// Trigger subscription refresh endpoint (calls invalidateAgentUsersCache -> invalidateAdTierCache).
	req = httptest.NewRequest(http.MethodPost, "/api/auth/subscriptions/refresh", nil)
	req.Header.Set("Authorization", "Bearer "+env.userToken)
	resp = httptest.NewRecorder()
	env.router.ServeHTTP(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("POST /api/auth/subscriptions/refresh expected 200, got %d (%s)", resp.Code, resp.Body.String())
	}

	// Immediately query /api/auth/ad-tier -> must reflect paid without waiting 120s TTL.
	req = httptest.NewRequest(http.MethodGet, "/api/auth/ad-tier", nil)
	req.Header.Set("Authorization", "Bearer "+env.userToken)
	resp = httptest.NewRecorder()
	env.router.ServeHTTP(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.Code)
	}
	var after adTierResponse
	_ = json.Unmarshal(resp.Body.Bytes(), &after)
	if !after.Authenticated || !after.HasActivePaidSubscription || after.Tier != "paid" {
		t.Fatalf("expected paid immediately after mutation, got %+v", after)
	}
}
