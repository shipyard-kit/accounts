package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"account/internal/agentserver"
	"account/internal/auth"
	"account/internal/store"
)

func TestDisableLegacyAgentServerRoutes(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	st := store.NewMemoryStore()
	tokens := auth.NewTokenService(auth.TokenConfig{
		PublicToken:   "public-token",
		AccessSecret:  "access-secret",
		RefreshSecret: "refresh-secret",
		AccessExpiry:  time.Hour,
		RefreshExpiry: 24 * time.Hour,
		Store:         st,
	})
	RegisterRoutes(r, WithStore(st), WithTokenService(tokens), WithDisableLegacyAgentServerRoutes(true))

	disabledPaths := []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/api/agent-server/v1/nodes"},
		{http.MethodGet, "/api/agent-server/v1/subscription"},
		{http.MethodGet, "/api/agent-server/v1/regional-pools"},
		{http.MethodGet, "/api/agent-server/v1/managed-config"},
		{http.MethodGet, "/api/agent-server/v1/users"},
		{http.MethodGet, "/api/agent-server/v1/users/events"},
		{http.MethodPost, "/api/agent-server/v1/status"},
		{http.MethodGet, "/api/agent/nodes"},
		{http.MethodPost, "/api/internal/nodes/heartbeat"},
		{http.MethodPost, "/api/observability/internal/xconnect/identity"},
	}
	for _, tc := range disabledPaths {
		req := httptest.NewRequest(tc.method, tc.path, strings.NewReader("{}"))
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		if w.Code != http.StatusNotFound {
			t.Fatalf("%s %s = %d, want 404 when disabled", tc.method, tc.path, w.Code)
		}
	}

	for _, path := range []string{"/.well-known/jwks.json", "/api/billing/plans"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("GET %s = %d, want 200", path, w.Code)
		}
	}

	// Active overlapping subscription-sync, auth, and Core API v1 routes must stay registered.
	for _, tc := range []struct {
		path    string
		want401 bool
	}{
		{path: "/api/auth/sync/subscription"},
		{path: "/api/auth/sync/subscription/vless"},
		{path: "/api/auth/registration-policy"},
		{path: "/v1/tenants/t1/entitlements", want401: true},
	} {
		req := httptest.NewRequest(http.MethodGet, tc.path, nil)
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		if w.Code == http.StatusNotFound {
			t.Fatalf("GET %s returned 404; active route must remain registered", tc.path)
		}
		if tc.want401 && w.Code != http.StatusUnauthorized {
			t.Fatalf("GET %s = %d, want 401 (registered)", tc.path, w.Code)
		}
	}
}

func TestDisableLegacyMarketingEmailRoutesPreservesAuthMail(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	st := store.NewMemoryStore()
	tokens := auth.NewTokenService(auth.TokenConfig{
		PublicToken:   "public-token",
		AccessSecret:  "access-secret",
		RefreshSecret: "refresh-secret",
		AccessExpiry:  time.Hour,
		RefreshExpiry: 24 * time.Hour,
		Store:         st,
	})
	RegisterRoutes(r, WithStore(st), WithTokenService(tokens), WithDisableLegacyMarketingEmailRoutes(true))

	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/api/auth/email-preferences"},
		{http.MethodPost, "/api/auth/email-unsubscribe"},
		{http.MethodGet, "/api/auth/admin/email-campaigns"},
		{http.MethodGet, "/api/auth/admin/email-onboarding"},
		{http.MethodPost, "/api/auth/admin/email-onboarding/hello/test-send"},
		{http.MethodPost, "/api/auth/admin/email-onboarding-batch/preview"},
		{http.MethodPost, "/api/auth/admin/email-onboarding-batch/send"},
	} {
		req := httptest.NewRequest(tc.method, tc.path, strings.NewReader("{}"))
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		if w.Code != http.StatusNotFound {
			t.Fatalf("%s %s = %d, want 404 when disabled", tc.method, tc.path, w.Code)
		}
	}

	for _, tc := range []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodPost, "/api/auth/password/forgot", `{"email":"nobody@example.com"}`},
		{http.MethodPost, "/api/auth/register/send", `{"email":"nobody@example.com"}`},
	} {
		req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		if w.Code == http.StatusNotFound {
			t.Fatalf("%s %s returned 404; transactional auth mail routes must remain registered", tc.method, tc.path)
		}
	}
}

func TestAgentUsersCacheTTL(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	u := seedActiveUser(t, st, "Cached User", "cached@example.com", "proxy-cached-1")
	u.EmailVerified = true
	if err := st.UpdateUser(ctx, u); err != nil {
		t.Fatal(err)
	}

	h := &handler{store: st, agentUsersCacheTTL: time.Minute}
	id := agentserver.Identity{ID: "edge-1", Groups: []string{"resource:free"}}

	c1, _, rev1, err := h.authorizedAgentClientsForIdentityWithPolicy(ctx, id, "")
	if err != nil {
		t.Fatalf("first call: %v", err)
	}
	if len(c1) != 1 {
		t.Fatalf("len(c1) = %d, want 1", len(c1))
	}

	// Add second user while cache is still hot; cached handler must return rev1.
	u2 := seedActiveUser(t, st, "Second User", "second@example.com", "proxy-cached-2")
	u2.EmailVerified = true
	if err := st.UpdateUser(ctx, u2); err != nil {
		t.Fatal(err)
	}

	c2, _, rev2, err := h.authorizedAgentClientsForIdentityWithPolicy(ctx, id, "")
	if err != nil {
		t.Fatalf("cached call: %v", err)
	}
	if rev2 != rev1 || len(c2) != 1 {
		t.Fatalf("expected cached revision %q (len 1), got %q (len %d)", rev1, rev2, len(c2))
	}

	// Uncached handler sees both users immediately.
	hUncached := &handler{store: st}
	c3, _, rev3, err := hUncached.authorizedAgentClientsForIdentityWithPolicy(ctx, id, "")
	if err != nil {
		t.Fatalf("uncached call: %v", err)
	}
	if rev3 == rev1 || len(c3) != 2 {
		t.Fatalf("expected fresh revision with 2 clients, got %q (len %d)", rev3, len(c3))
	}
}

func TestDisableLegacyTaskSessionRoutes(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	st := store.NewMemoryStore()
	tokens := auth.NewTokenService(auth.TokenConfig{
		PublicToken:   "public-token",
		AccessSecret:  "access-secret",
		RefreshSecret: "refresh-secret",
		AccessExpiry:  time.Hour,
		RefreshExpiry: 24 * time.Hour,
		Store:         st,
	})
	RegisterRoutes(r, WithStore(st), WithTokenService(tokens), WithDisableLegacyTaskSessionRoutes(true))

	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodPost, "/api/task-sessions"},
		{http.MethodGet, "/api/v1/namespaces"},
		{http.MethodGet, "/api/v1/sessions/s1"},
		{http.MethodPost, "/api/internal/task-scheduler/claim"},
	} {
		req := httptest.NewRequest(tc.method, tc.path, strings.NewReader("{}"))
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		if w.Code != http.StatusNotFound {
			t.Fatalf("%s %s = %d, want 404 when disabled", tc.method, tc.path, w.Code)
		}
	}

	for _, path := range []string{"/.well-known/jwks.json", "/api/billing/plans"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("GET %s = %d, want 200", path, w.Code)
		}
	}
}

func TestDisableLegacyBillingRoutesToggle(t *testing.T) {
	gin.SetMode(gin.TestMode)
	legacyBillingRoutes := []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/api/billing/plans"},
		{http.MethodGet, "/api/referrals/campaign"},
		{http.MethodPost, "/api/billing/stripe/webhook"},
		{http.MethodPost, "/api/billing/apple/notifications"},
		{http.MethodGet, "/api/account/apple/catalog"},
		{http.MethodPost, "/api/account/apple/sync"},
		{http.MethodGet, "/api/account/billing/summary"},
		{http.MethodGet, "/api/auth/subscriptions"},
		{http.MethodPost, "/api/auth/stripe/checkout"},
		{http.MethodGet, "/api/auth/referrals"},
		{http.MethodGet, "/api/auth/admin/billing/plans"},
		{http.MethodGet, "/api/auth/admin/billing/overview"},
		{http.MethodPut, "/api/auth/admin/users/u1/plan-group"},
		{http.MethodGet, "/api/auth/admin/users/subscription-records"},
	}

	// Case 1: default (enabled, disableLegacyBillingRoutes=false) -> legacy billing routes registered.
	rEnabled := gin.New()
	st1 := store.NewMemoryStore()
	tokens1 := auth.NewTokenService(auth.TokenConfig{
		PublicToken:   "public-token",
		AccessSecret:  "access-secret",
		RefreshSecret: "refresh-secret",
		AccessExpiry:  time.Hour,
		RefreshExpiry: 24 * time.Hour,
		Store:         st1,
	})
	RegisterRoutes(rEnabled, WithStore(st1), WithTokenService(tokens1), WithDisableLegacyBillingRoutes(false))

	for _, tc := range legacyBillingRoutes {
		req := httptest.NewRequest(tc.method, tc.path, strings.NewReader("{}"))
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		rEnabled.ServeHTTP(w, req)
		if w.Code == http.StatusNotFound {
			t.Fatalf("enabled: %s %s = 404, expected legacy billing route to be registered", tc.method, tc.path)
		}
	}

	// Case 2: disabled (disableLegacyBillingRoutes=true) -> legacy billing routes return 404,
	// while JWKS, auth, and Core API v1 routes stay registered.
	rDisabled := gin.New()
	st2 := store.NewMemoryStore()
	tokens2 := auth.NewTokenService(auth.TokenConfig{
		PublicToken:   "public-token",
		AccessSecret:  "access-secret",
		RefreshSecret: "refresh-secret",
		AccessExpiry:  time.Hour,
		RefreshExpiry: 24 * time.Hour,
		Store:         st2,
	})
	RegisterRoutes(rDisabled, WithStore(st2), WithTokenService(tokens2), WithDisableLegacyBillingRoutes(true))

	for _, tc := range legacyBillingRoutes {
		req := httptest.NewRequest(tc.method, tc.path, strings.NewReader("{}"))
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		rDisabled.ServeHTTP(w, req)
		if w.Code != http.StatusNotFound {
			t.Fatalf("disabled: %s %s = %d, want 404", tc.method, tc.path, w.Code)
		}
	}

	// JWKS stays 200.
	w := httptest.NewRecorder()
	rDisabled.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/.well-known/jwks.json", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("disabled: GET /.well-known/jwks.json = %d, want 200", w.Code)
	}
	// Auth route stays registered (returns 400/401/200, never 404).
	w = httptest.NewRecorder()
	rDisabled.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/auth/registration-policy", nil))
	if w.Code == http.StatusNotFound {
		t.Fatalf("disabled: GET /api/auth/registration-policy returned 404")
	}
	// Core API v1 route stays registered (returns 401 without bearer token, never 404).
	w = httptest.NewRecorder()
	rDisabled.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/v1/tenants/t1/entitlements", nil))
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("disabled: GET /v1/tenants/t1/entitlements = %d, want 401 (registered)", w.Code)
	}
}
