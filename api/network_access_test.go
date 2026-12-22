package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"account/internal/agentproto"
	"account/internal/agentserver"
	"account/internal/routingpolicy"
	"account/internal/store"
	"github.com/gin-gonic/gin"
)

func TestNetworkScopeMatrix(t *testing.T) {
	personal := networkAccess{Mode: "personal", Allowed: true}
	revoked := networkAccess{Mode: "personal", Allowed: false}
	for _, tc := range []struct {
		access networkAccess
		groups []string
		want   bool
	}{
		{personal, nil, true}, {personal, []string{"internal"}, true}, {personal, []string{"team:acme"}, false},
		{revoked, nil, false}, {revoked, []string{"team:acme"}, false},
		{personal, []string{"access:dedicated-only"}, false},
		{personal, []string{"team-admin:acme"}, false}, {personal, []string{"TEAM:acme"}, false},
		{personal, []string{"Access:Dedicated-Only"}, false},
		{personal, []string{managedTeamMarker}, false},
	} {
		if got := networkScopeAllows(tc.access, tc.groups); got != tc.want {
			t.Errorf("%+v %v got %v", tc.access, tc.groups, got)
		}
	}
}

func TestAgentResourceScopeFiltersPublicEntitlements(t *testing.T) {
	free := &store.User{Groups: []string{store.MonthlyFreeQuotaLimitGroup}}
	plus := &store.User{Groups: []string{store.MonthlyPlusQuotaLimitGroup}}
	pro := &store.User{Groups: []string{store.MonthlyPlusQuotaLimitGroup}}
	personal := networkAccess{Mode: "personal", Allowed: true}
	for _, tc := range []struct {
		name        string
		groups      []string
		user        *store.User
		packageName string
		want        bool
	}{
		{"free accepts free", []string{"resource:free"}, free, "free", true},
		{"free accepts plus", []string{"resource:free"}, plus, "plus", true},
		{"plus accepts plus", []string{"resource:plus"}, plus, "plus", true},
		{"plus rejects free", []string{"resource:plus"}, free, "free", false},
		{"free accepts pro", []string{"resource:free"}, pro, "pro", true},
		{"plus accepts pro", []string{"resource:plus"}, pro, "pro", true},
		{"pro accepts pro", []string{"resource:pro"}, pro, "pro", true},
		{"pro rejects plus", []string{"resource:pro"}, plus, "plus", false},
		{"shared accepts personal", []string{"resource:shared"}, plus, "plus", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			scope, ok := agentResourceScope(tc.groups)
			got := ok && agentResourceScopeAllowsUser(scope, personal, tc.user, tc.packageName)
			if got != tc.want {
				t.Fatalf("scope=%+v valid=%v allowed=%v", scope, ok, got)
			}
		})
	}
}

func TestNetworkTeamsRetiredAndLegacyMembershipsIgnored(t *testing.T) {
	gin.SetMode(gin.TestMode)
	ctx := context.Background()
	st := store.NewMemoryStore()
	teams := st.(store.NetworkTeamStore)
	if err := teams.PutNetworkTeam(ctx, store.NetworkTeam{ID: "acme", Name: "acme", MemberLimit: 10, Active: true, ValidFrom: time.Now().Add(-time.Hour), ValidUntil: time.Now().Add(time.Hour)}, &store.AuditLog{}); err != nil {
		t.Fatal(err)
	}
	u := &store.User{Name: "legacy-dedicated", Email: "legacy-dedicated@example.invalid", Active: true, EmailVerified: true, ProxyUUID: "proxy-legacy-dedicated", Role: store.RoleUser}
	if err := st.CreateUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	if err := teams.PutNetworkMembership(ctx, store.NetworkMembership{UserID: u.ID, DedicatedOnly: true}, &store.AuditLog{}); err != nil {
		t.Fatal(err)
	}
	if err := teams.PutNetworkMembership(ctx, store.NetworkMembership{UserID: u.ID, TeamID: "acme", DedicatedOnly: true}, &store.AuditLog{}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateSession(ctx, "session-legacy", u.ID, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	registry, err := agentserver.NewRegistry(agentserver.Config{Credentials: []agentserver.Credential{
		{ID: "public.example", Token: "public-token"},
		{ID: "acme.example", Token: "acme-token", Groups: []string{"team:acme"}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	publicIdent, _ := registry.Authenticate("public-token")
	registry.ReportStatus(*publicIdent, agentproto.StatusReport{Role: "agent-proxy", Healthy: true, Xray: agentproto.XrayStatus{Running: true, Region: "jp", EntryPoint: "public.example"}})
	acmeIdent, _ := registry.Authenticate("acme-token")
	registry.ReportStatus(*acmeIdent, agentproto.StatusReport{Role: "agent-proxy", Healthy: true, Xray: agentproto.XrayStatus{Running: true, Region: "jp", EntryPoint: "acme.example"}})

	router := gin.New()
	RegisterRoutes(router, WithStore(st), WithAgentRegistry(registry), WithAgentStatusReader(registry), WithEmailVerification(false))

	// Legacy team endpoints must return 410 Gone instead of 500.
	for _, ep := range []struct{ method, path string }{
		{"GET", "/api/auth/network-team"},
		{"POST", "/api/auth/network-team/members"},
		{"PUT", "/api/auth/network-team/members/" + u.ID},
		{"DELETE", "/api/auth/network-team/members/" + u.ID},
	} {
		req := httptest.NewRequest(ep.method, ep.path, nil)
		req.Header.Set("Authorization", "Bearer session-legacy")
		rr := httptest.NewRecorder()
		router.ServeHTTP(rr, req)
		if rr.Code != http.StatusGone {
			t.Fatalf("%s %s = %d %s, want 410", ep.method, ep.path, rr.Code, rr.Body.String())
		}
	}

	// Legacy DedicatedOnly row must NOT block personal public access.
	req := httptest.NewRequest(http.MethodGet, "/api/agent-server/v1/nodes", nil)
	req.Header.Set("Authorization", "Bearer session-legacy")
	rr := httptest.NewRecorder()
	router.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "public.example") || strings.Contains(rr.Body.String(), "acme.example") {
		t.Fatalf("nodes with legacy DedicatedOnly row = %d %s", rr.Code, rr.Body.String())
	}

	// Public node includes the user; retired team:acme agent rejects with 403/invalid scope.
	req = httptest.NewRequest(http.MethodGet, "/api/agent-server/v1/users", nil)
	req.Header.Set("Authorization", "Bearer public-token")
	rr = httptest.NewRecorder()
	router.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), u.Email) {
		t.Fatalf("public users = %d %s", rr.Code, rr.Body.String())
	}
	req = httptest.NewRequest(http.MethodGet, "/api/agent-server/v1/users", nil)
	req.Header.Set("Authorization", "Bearer acme-token")
	rr = httptest.NewRecorder()
	router.ServeHTTP(rr, req)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("retired team agent = %d %s, want 403", rr.Code, rr.Body.String())
	}
}

func TestFreeQuotaAliasReconciliationAndCustomDedicatedIsolation(t *testing.T) {
	// 1. whitelist and trial group classification vs legacy team free alias
	wl := &store.User{Groups: []string{"segment:keep", store.WhitelistFreeQuotaGroup}}
	if !store.IsMonthlyFreeQuotaLimitMember(wl) || !store.IsMonthlyQuotaLimitMember(wl) {
		t.Fatal("whitelist group must be recognized as monthly free quota member")
	}
	trial := &store.User{Groups: []string{"segment:keep", store.OneTimeTrialQuotaGroup}}
	if store.IsMonthlyFreeQuotaLimitMember(trial) || !store.IsMonthlyQuotaLimitMember(trial) {
		t.Fatal("trial group must be quota limited without monthly reset")
	}
	free5 := &store.User{Groups: []string{"segment:keep", store.MonthlyFreeQuota5GBAliasGroup}}
	if got := store.MonthlyQuotaGroup(free5); got != store.MonthlyFreeQuotaLimitGroup {
		t.Fatalf("MonthlyQuotaGroup(free-5gb) = %q, want %q", got, store.MonthlyFreeQuotaLimitGroup)
	}
	replaced := replaceMonthlyQuotaGroup([]string{"segment:keep", store.MonthlyFreeQuota5GBAliasGroup}, store.MonthlyPlusQuotaLimitGroup)
	for _, g := range replaced {
		if g == store.MonthlyFreeQuota5GBAliasGroup || g == store.MonthlyFreeQuotaLimitGroup {
			t.Fatalf("replaceMonthlyQuotaGroup left stale free group in %v", replaced)
		}
	}

	// 2. agentResourceCustom scope + forbid agent:configure-public from claiming resource:custom
	if scope, ok := agentResourceScope([]string{"resource:custom"}); !ok || scope.ResourceClass != agentResourceCustom {
		t.Fatalf("agentResourceScope(resource:custom) = %+v ok=%v", scope, ok)
	}
	if _, ok := agentResourceScope([]string{"agent:configure-public", "resource:custom"}); ok {
		t.Fatal("agent:configure-public combined with resource:custom must fail closed")
	}
	if _, ok := agentResourceScope([]string{"team:acme", "resource:custom"}); ok {
		t.Fatal("team:acme combined with resource:custom must fail closed")
	}

	personal := networkAccess{Mode: "personal", Allowed: true}
	freeUser := &store.User{Groups: []string{store.MonthlyFreeQuotaLimitGroup}}
	proUser := &store.User{Groups: []string{store.MonthlyPlusQuotaLimitGroup}}
	customUser := &store.User{Groups: []string{"segment:custom"}}

	customScope := agentproto.UserScope{ResourceClass: agentResourceCustom}
	if agentResourceScopeAllowsUser(customScope, personal, freeUser, "free") {
		t.Fatal("free user must not access resource:custom without custom:allow-free")
	}
	if !agentResourceScopeAllowsUser(customScope, personal, customUser, "") {
		t.Fatal("custom-whitelisted user must be allowed on resource:custom")
	}
	if !agentResourceScopeAllowsUser(customScope, personal, freeUser, "custom") {
		t.Fatal("packageName=custom user must be allowed on resource:custom")
	}
	// Pro user without Custom-Dedicated whitelist or email allowlist must not see un-allowlisted Custom-Dedicated nodes
	if proUser.Email != "" && agentEmailAllowed([]string{"custom@example.invalid"}, proUser) {
		t.Fatal("unexpected email match")
	}

	// 3. resolveScopedAgent forbids agent:configure-public / internal wildcard from claiming resource:custom
	gin.SetMode(gin.TestMode)
	ctx := context.Background()
	st := store.NewMemoryStore()
	if err := st.CreateUser(ctx, &store.User{
		Name: "custom-whitelisted", Email: "custom@example.invalid", Active: true, EmailVerified: true,
		ProxyUUID: "proxy-custom", Groups: []string{"segment:custom", store.MonthlyFreeQuotaLimitGroup},
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateUser(ctx, &store.User{
		Name: "public-free", Email: "public-free@example.invalid", Active: true, EmailVerified: true,
		ProxyUUID: "proxy-public-free", Groups: []string{store.MonthlyFreeQuota5GBAliasGroup},
	}); err != nil {
		t.Fatal(err)
	}
	registry, err := agentserver.NewRegistry(agentserver.Config{Credentials: []agentserver.Credential{
		{ID: "*", Token: "public-mgr-token", Groups: []string{"agent:configure-public", "resource:shared"}},
		{ID: "us-custom-01", Token: "custom-node-token", Groups: []string{"resource:custom"}},
		{ID: "jp-pro-01", Token: "pro-node-token", Groups: []string{"resource:pro"}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	router := gin.New()
	RegisterRoutes(router, WithStore(st), WithAgentRegistry(registry), WithAgentStatusReader(registry))

	req := httptest.NewRequest(http.MethodGet, "/api/agent-server/v1/users", nil)
	req.Header.Set("Authorization", "Bearer public-mgr-token")
	req.Header.Set("X-Agent-ID", "hijack-custom")
	req.Header.Set("X-Agent-Resource-Class", "custom")
	rr := httptest.NewRecorder()
	router.ServeHTTP(rr, req)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("agent:configure-public claiming resource:custom got HTTP %d: %s", rr.Code, rr.Body.String())
	}

	// Dedicated resource:custom agent receives RoutingPolicy + only allowlisted user
	req = httptest.NewRequest(http.MethodGet, "/api/agent-server/v1/users", nil)
	req.Header.Set("Authorization", "Bearer custom-node-token")
	req.Header.Set("X-Agent-Resource-Class", "custom")
	req.Header.Set("X-Agent-Allowed-Emails", `["custom@example.invalid"]`)
	rr = httptest.NewRecorder()
	router.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("custom agent /users got HTTP %d: %s", rr.Code, rr.Body.String())
	}
	var resp agentproto.ClientListResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.RoutingPolicy == nil || resp.RoutingPolicy.Pool != routingpolicy.RoutingPoolCustomDedicated || resp.RoutingPolicy.PublicResource {
		t.Fatalf("unexpected custom RoutingPolicy: %+v", resp.RoutingPolicy)
	}
	if len(resp.Clients) != 1 || resp.Clients[0].Email != "custom@example.invalid" {
		t.Fatalf("expected only custom user, got %+v", resp.Clients)
	}

	// Pro agent receives RoutingPolicy with MediaOnProAction = "allow" by default
	req = httptest.NewRequest(http.MethodGet, "/api/agent-server/v1/users", nil)
	req.Header.Set("Authorization", "Bearer pro-node-token")
	rr = httptest.NewRecorder()
	router.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("pro agent /users got HTTP %d: %s", rr.Code, rr.Body.String())
	}
	var proResp agentproto.ClientListResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &proResp); err != nil {
		t.Fatal(err)
	}
	if proResp.RoutingPolicy == nil || proResp.RoutingPolicy.Pool != routingpolicy.RoutingPoolProEC2 || proResp.RoutingPolicy.MediaOnProAction != routingpolicy.MediaOnProActionAllow {
		t.Fatalf("unexpected pro RoutingPolicy: %+v", proResp.RoutingPolicy)
	}
	if proResp.Revision == "" || proResp.Revision == resp.Revision {
		t.Fatalf("distinct RoutingPolicy scopes must produce distinct non-empty revisions: pro=%q custom=%q", proResp.Revision, resp.Revision)
	}
}

func TestQuotaExhaustedExemptionsForCustomAndMediaPassthrough(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	h := &handler{store: st}
	start := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	end := start.AddDate(0, 1, 0)

	createExhausted := func(name string, groups []string, pkg string) *store.User {
		u := &store.User{Name: name, Email: name + "@example.invalid", Active: true, EmailVerified: true, Groups: groups}
		if err := st.CreateUser(ctx, u); err != nil {
			t.Fatal(err)
		}
		if err := st.UpsertAccountBillingProfile(ctx, &store.AccountBillingProfile{AccountUUID: u.ID, PackageName: pkg, IncludedQuotaBytes: 5 << 30}); err != nil {
			t.Fatal(err)
		}
		if err := st.UpsertAccountQuotaState(ctx, &store.AccountQuotaState{AccountUUID: u.ID, RemainingIncludedQuota: 0, PeriodStart: &start, PeriodEnd: &end}); err != nil {
			t.Fatal(err)
		}
		return u
	}

	freeUser := createExhausted("free-exhausted", []string{store.MonthlyFreeQuota5GBAliasGroup}, "free")
	customUser := createExhausted("custom-user", []string{store.MonthlyFreeQuota5GBAliasGroup}, "custom")
	mediaPassthroughUser := createExhausted("media-pass", []string{store.MonthlyFreeQuotaLimitGroup, "media:passthrough"}, "free")

	if exhausted, err := h.quotaExhaustedForUser(ctx, freeUser); err != nil || !exhausted {
		t.Fatalf("free user with 0 remaining should be exhausted: exhausted=%v err=%v", exhausted, err)
	}
	if exhausted, err := h.quotaExhaustedForUser(ctx, customUser); err != nil || exhausted {
		t.Fatalf("Custom-Dedicated user must be exempt from quota blocking: exhausted=%v err=%v", exhausted, err)
	}
	if exhausted, err := h.quotaExhaustedForUser(ctx, mediaPassthroughUser); err != nil || exhausted {
		t.Fatalf("Media-Pool media pass-through user must be exempt from quota blocking: exhausted=%v err=%v", exhausted, err)
	}
	if exhausted, err := h.quotaExhaustedForAgentScope(ctx, freeUser, agentproto.UserScope{ResourceClass: agentResourceShared}, []string{"resource:shared", "media:passthrough"}); err != nil || exhausted {
		t.Fatalf("Media-Pool media pass-through agent scope must be exempt: exhausted=%v err=%v", exhausted, err)
	}
}
