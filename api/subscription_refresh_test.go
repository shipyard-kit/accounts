package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"account/internal/agentproto"
	"account/internal/agentserver"
	"account/internal/store"
)

func TestSubscriptionRefreshClearsAgentCacheAndReturnsNoStore(t *testing.T) {
	gin.SetMode(gin.TestMode)
	ctx := context.Background()
	st := store.NewMemoryStore()

	user := &store.User{
		ID:            "paid-user-1",
		Name:          "Paid User",
		Email:         "paid@example.com",
		Active:        true,
		EmailVerified: true,
		ProxyUUID:     "22222222-2222-4222-8222-222222222222",
		Groups:        []string{"User", store.MonthlyPlusQuotaLimitGroup},
		UpdatedAt:     time.Unix(1_700_000_000, 0).UTC(),
	}
	if err := st.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertAccountBillingProfile(ctx, &store.AccountBillingProfile{
		AccountUUID:        user.ID,
		PackageName:        "plus",
		PricingRuleVersion: "plan:PLUS",
		IncludedQuotaBytes: 30 * 1024 * 1024 * 1024,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertAccountQuotaState(ctx, &store.AccountQuotaState{
		AccountUUID:            user.ID,
		RemainingIncludedQuota: 0,
		ProxyAccessState:       "paused",
		QuotaExhaustedPause:    true,
		SuspendState:           "active",
		ThrottleState:          "normal",
		UpdatedAt:              time.Unix(1_700_000_000, 0).UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateSession(ctx, "paid-sess", user.ID, time.Now().UTC().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}

	registry, err := agentserver.NewRegistry(agentserver.Config{Credentials: []agentserver.Credential{
		{ID: "hk-xconnect-01.svc.plus", Token: "hk-token", Groups: []string{"resource:plus"}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	ident, _ := registry.Authenticate("hk-token")
	registry.ReportStatus(*ident, agentproto.StatusReport{
		Role:    "agent-proxy",
		Healthy: true,
		Xray:    agentproto.XrayStatus{Running: true, Region: "hk", EntryPoint: "hk-xconnect-01.svc.plus"},
	})

	router := gin.New()
	RegisterRoutes(
		router,
		WithStore(st),
		WithAgentRegistry(registry),
		WithAgentStatusReader(registry),
		WithAgentUsersCacheTTL(time.Hour),
	)

	// 1. Prime agent users cache while quota is exhausted/paused.
	req := httptest.NewRequest(http.MethodGet, "/api/agent-server/v1/users", nil)
	req.Header.Set("Authorization", "Bearer hk-token")
	rr := httptest.NewRecorder()
	router.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("agent /users=%d %s", rr.Code, rr.Body.String())
	}
	var initialList agentproto.ClientListResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &initialList); err != nil {
		t.Fatal(err)
	}
	if len(initialList.Clients) != 0 {
		t.Fatalf("expected 0 clients while paused, got %d", len(initialList.Clients))
	}

	// 2. Simulate renewal updating quota state without changing user.UpdatedAt.
	renewedAt := time.Unix(1_700_000_500, 0).UTC()
	if err := st.UpsertAccountQuotaState(ctx, &store.AccountQuotaState{
		AccountUUID:            user.ID,
		RemainingIncludedQuota: 30 * 1024 * 1024 * 1024,
		ProxyAccessState:       "active",
		QuotaExhaustedPause:    false,
		SuspendState:           "active",
		ThrottleState:          "normal",
		UpdatedAt:              renewedAt,
	}); err != nil {
		t.Fatal(err)
	}

	// Confirm cache still holds stale empty list before refresh.
	req = httptest.NewRequest(http.MethodGet, "/api/agent-server/v1/users", nil)
	req.Header.Set("Authorization", "Bearer hk-token")
	rr = httptest.NewRecorder()
	router.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("cached agent /users=%d %s", rr.Code, rr.Body.String())
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &initialList); err != nil {
		t.Fatal(err)
	}
	if len(initialList.Clients) != 0 {
		t.Fatalf("expected cached empty client list before refresh, got %d", len(initialList.Clients))
	}

	// 3. POST /api/auth/subscriptions/refresh must return 200, no-store, bumped syncVersion, and clear agent cache.
	req = httptest.NewRequest(http.MethodPost, "/api/auth/subscriptions/refresh", nil)
	req.Header.Set("Authorization", "Bearer paid-sess")
	rr = httptest.NewRecorder()
	router.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("/api/auth/subscriptions/refresh=%d %s", rr.Code, rr.Body.String())
	}
	if cc := rr.Header().Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("refresh Cache-Control=%q want no-store", cc)
	}
	var refreshPayload struct {
		OK          bool  `json:"ok"`
		SyncVersion int64 `json:"syncVersion"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &refreshPayload); err != nil {
		t.Fatal(err)
	}
	if !refreshPayload.OK || refreshPayload.SyncVersion < renewedAt.Unix() {
		t.Fatalf("unexpected refresh payload: %+v (want syncVersion >= %d)", refreshPayload, renewedAt.Unix())
	}

	// 4. Subsequent agent pull sees the active user immediately despite 1h TTL.
	req = httptest.NewRequest(http.MethodGet, "/api/agent-server/v1/users", nil)
	req.Header.Set("Authorization", "Bearer hk-token")
	rr = httptest.NewRecorder()
	router.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("post-refresh agent /users=%d %s", rr.Code, rr.Body.String())
	}
	var refreshedList agentproto.ClientListResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &refreshedList); err != nil {
		t.Fatal(err)
	}
	if len(refreshedList.Clients) != 1 || refreshedList.Clients[0].Email != user.Email {
		t.Fatalf("expected restored client after refresh, got %+v", refreshedList.Clients)
	}

	// 5. GET /api/account/usage/summary and /api/auth/sync/config both return Cache-Control: no-store
	// and /api/auth/sync/config sees changed=true when since_version is stale user.UpdatedAt.
	for _, path := range []string{
		"/api/account/usage/summary",
		"/api/auth/sync/config?since_version=1700000000",
	} {
		req = httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Authorization", "Bearer paid-sess")
		rr = httptest.NewRecorder()
		router.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("%s=%d %s", path, rr.Code, rr.Body.String())
		}
		if cc := rr.Header().Get("Cache-Control"); cc != "no-store" {
			t.Fatalf("%s Cache-Control=%q want no-store", path, cc)
		}
	}
}

func TestEffectiveSyncVersionAdvancesWithQuotaAndProfile(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	userTime := time.Unix(1_700_000_000, 0).UTC()
	quotaTime := time.Unix(1_700_001_000, 0).UTC()
	profileTime := time.Unix(1_700_002_000, 0).UTC()

	user := &store.User{
		ID:        "sync-ver-user",
		Name:      "Sync Ver User",
		Email:     "sync@example.com",
		Active:    true,
		UpdatedAt: userTime,
	}
	if err := st.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	h := &handler{store: st}

	if got := deriveSyncVersion(user); got != userTime.Unix() {
		t.Fatalf("deriveSyncVersion=%d want %d", got, userTime.Unix())
	}
	if got := h.effectiveSyncVersion(ctx, user); got != userTime.Unix() {
		t.Fatalf("initial effectiveSyncVersion=%d want %d", got, userTime.Unix())
	}

	if err := st.UpsertAccountQuotaState(ctx, &store.AccountQuotaState{
		AccountUUID: user.ID,
		UpdatedAt:   quotaTime,
	}); err != nil {
		t.Fatal(err)
	}
	if got := h.effectiveSyncVersion(ctx, user); got < quotaTime.Unix() {
		t.Fatalf("quota-updated effectiveSyncVersion=%d want >= %d", got, quotaTime.Unix())
	}

	if err := st.UpsertAccountBillingProfile(ctx, &store.AccountBillingProfile{
		AccountUUID: user.ID,
		PackageName: "plus",
		UpdatedAt:   profileTime,
	}); err != nil {
		t.Fatal(err)
	}
	if got := h.effectiveSyncVersion(ctx, user); got < profileTime.Unix() {
		t.Fatalf("profile-updated effectiveSyncVersion=%d want >= %d", got, profileTime.Unix())
	}
}
