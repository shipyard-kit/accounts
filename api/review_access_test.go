package api

import (
	"account/internal/agentproto"
	"account/internal/agentserver"
	"account/internal/store"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
)

func TestReviewAccess(t *testing.T) {
	u := &store.User{ID: "review-id", Email: "review@svc.plus", Active: true, EmailVerified: true, Groups: []string{store.WhitelistFreeQuotaGroup, "review", "segment:xconnect:review"}}
	setReviewPin(t, u.ID)
	if store.HasReviewAccess(u) {
		t.Fatal("missing group")
	}
	u.Groups = append(u.Groups, store.ReviewGroup)
	q := &store.AccountQuotaState{
		AccountUUID:         u.ID,
		ProxyAccessState:    "paused",
		QuotaExhaustedPause: true,
		OperatorPaused:      true,
		SuspendState:        "suspended",
		Arrears:             true,
	}
	if !reviewQuotaPause(u, q) || store.IsMonthlyQuotaLimitMember(u) || effectiveAgentResourceClass(networkAccess{}, u, "free") != agentResourcePro {
		t.Fatal("review grant missing")
	}
	profile := &store.AccountBillingProfile{AccountUUID: u.ID, PackageName: "paused"}
	state, reason := networkAccessPresentation(u, profile, q)
	if state != "active" || reason != "" {
		t.Fatalf("expected active review access despite arrears/paused state, got (%q, %q)", state, reason)
	}
	u.ID = "replacement"
	if store.HasReviewAccess(u) || !store.IsMonthlyQuotaLimitMember(u) {
		t.Fatal("grant transferred")
	}
}

func TestReviewTimeWindowAndWhitelistBypass(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	from := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)
	until := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)
	expiredAt := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	u := &store.User{
		ID:                     "review",
		Name:                   "review",
		Active:                 true,
		EmailVerified:          true,
		Email:                  store.ReviewEmail,
		ProxyUUID:              "11111111-1111-4111-8111-111111111111",
		ProxyUUIDExpiresAt:     &expiredAt,
		Groups:                 []string{store.ReviewGroup, store.WhitelistFreeQuotaGroup},
		SubscriptionValidFrom:  &from,
		SubscriptionValidUntil: &until,
	}
	setReviewPin(t, u.ID)
	if err := st.CreateUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertAccountQuotaState(ctx, &store.AccountQuotaState{
		AccountUUID:         u.ID,
		ProxyAccessState:    "paused",
		QuotaExhaustedPause: true,
		OperatorPaused:      true,
		SuspendState:        "suspended",
		Arrears:             true,
		ArrearsSince:        &expiredAt,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.AddToBlacklist(ctx, store.ReviewEmail); err != nil {
		t.Fatal(err)
	}

	if store.HasReviewAccessAt(u, from.Add(-time.Second)) {
		t.Fatal("window opened before validFrom")
	}
	if !store.HasReviewAccessAt(u, from) || !store.HasReviewAccessAt(u, until.Add(23*time.Hour+59*time.Minute)) {
		t.Fatal("window should stay active throughout [validFrom, validUntil] inclusive")
	}
	if store.HasReviewAccessAt(u, until.Add(24*time.Hour)) {
		t.Fatal("window stayed open after validUntil")
	}

	// Open window for current UTC time and verify no arrears/suspension/blacklist/downgrade blocks access.
	past := time.Now().UTC().Add(-24 * time.Hour)
	future := time.Now().UTC().Add(24 * time.Hour)
	u.SubscriptionValidFrom = &past
	u.SubscriptionValidUntil = &future
	if err := st.UpdateUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	h := handler{store: st}
	if blocked, err := h.proxyAccountBlocked(ctx, u); err != nil || blocked {
		t.Fatalf("active review user blocked=%v err=%v", blocked, err)
	}
	if ids, err := h.proxyBlockedIDs(ctx); err != nil || ids[u.ID] {
		t.Fatalf("active review user remained in blocked IDs: %v err=%v", ids, err)
	}
	if err := h.reconcileSubscriptionAccessAt(ctx, u, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	afterReconcile, err := st.GetUserByID(ctx, u.ID)
	if err != nil || !store.HasReviewAccess(afterReconcile) {
		t.Fatalf("reconcile removed active review access: err=%v groups=%v", err, afterReconcile.Groups)
	}
	clients, _, _, err := h.authorizedAgentClientsWithPolicy(ctx, []string{"resource:pro"}, reviewEntry)
	if err != nil || len(clients) != 1 {
		t.Fatalf("expected review client in US node allowlist, got %d err=%v", len(clients), err)
	}

	// Closing the time window immediately pauses review access and removes node allowlist entry.
	closedUntil := time.Now().UTC().Add(-48 * time.Hour)
	u.SubscriptionValidUntil = &closedUntil
	if err := st.UpdateUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	if !store.ReviewAccessDisabled(u) {
		t.Fatal("expired window should disable review access")
	}
	if blocked, err := h.proxyAccountBlocked(ctx, u); err != nil || !blocked {
		t.Fatalf("expired window should block sync: blocked=%v err=%v", blocked, err)
	}
	state, reason := networkAccessPresentation(u, nil, nil)
	if state != "paused" || reason != "review_disabled" {
		t.Fatalf("expected (paused, review_disabled), got (%q, %q)", state, reason)
	}
	clients, _, _, err = h.authorizedAgentClientsWithPolicy(ctx, []string{"resource:pro"}, reviewEntry)
	if err != nil || len(clients) != 0 {
		t.Fatalf("expected 0 clients after closing review window, got %d err=%v", len(clients), err)
	}
}

func TestReviewNodeSelectionAndAuthorization(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	u := &store.User{ID: "review", Name: "review", Active: true, EmailVerified: true, Email: "review@svc.plus", ProxyUUID: "11111111-1111-4111-8111-111111111111", Groups: []string{store.ReviewGroup, store.OneTimeTrialQuotaGroup}}
	setReviewPin(t, u.ID)
	if err := st.CreateUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	h := handler{store: st}
	now := time.Now().UTC()
	groups := []string{"resource:pro"}
	for _, id := range []string{reviewEntry, "jp.example", ""} {
		clients, _, _, err := h.authorizedAgentClientsWithPolicy(ctx, groups, id)
		if err != nil || (len(clients) == 1) != (id == reviewEntry) {
			t.Fatalf("node %q clients=%d err=%v", id, len(clients), err)
		}
		for _, entry := range []string{reviewEntry, "jp.example"} {
			reader := stubAgentStatusReader{statuses: []agentserver.StatusSnapshot{{
				Agent: agentserver.Identity{ID: "runtime", NodeID: id, Groups: groups}, UpdatedAt: now,
				Report: agentproto.StatusReport{Role: "agent-proxy", Healthy: true, Xray: agentproto.XrayStatus{Running: true, Region: "us", EntryPoint: entry}},
			}}}
			pools := regionalPoolsForUser(reader, networkAccess{Mode: "personal", Allowed: true}, u, "trial", now)
			if (len(pools) == 1) != (id == reviewEntry && entry == reviewEntry) {
				t.Fatalf("node %q entry %q pools=%d", id, entry, len(pools))
			}
		}
	}
}

func TestReviewDisabledOverridesNodeEmailAndFreeAccess(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	u := &store.User{ID: "review", Name: "review", Active: true, EmailVerified: true, Email: "review@svc.plus", ProxyUUID: "11111111-1111-4111-8111-111111111111", Groups: []string{"Beta", "Review", "segment:whitelist:free", "User"}}
	setReviewPin(t, u.ID)
	if err := st.CreateUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	h := handler{store: st, agentUsersCacheTTL: time.Hour}
	identity := agentserver.Identity{ID: "runtime", NodeID: reviewEntry, Groups: []string{"resource:pro", unionEmailPrefix + u.Email, "node-email-policy:" + agentproto.PublicEmailUnionPolicy}}
	check := func(want int) {
		t.Helper()
		clients, _, err := h.authorizedAgentClientsForIdentity(ctx, identity, "")
		if err != nil || len(clients) != want {
			t.Fatalf("clients=%d want=%d err=%v", len(clients), want, err)
		}
	}
	check(1)
	t.Setenv("XCONNECT_REVIEW_ACCOUNT_UUID_SHA256", "")
	check(0)
	setReviewPin(t, u.ID)
	u.Groups = []string{"Beta", "segment:whitelist:free", "User"}
	if err := st.UpdateUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	check(0)
	if publicUnionEmailMatches(identity.Groups, u) {
		t.Fatal("email bypass")
	}
	identity.Groups = []string{"resource:free"}
	check(0)
	if blocked, err := h.proxyAccountBlocked(ctx, u); err != nil || !blocked {
		t.Fatal("sync allowed")
	}
}

func setReviewPin(t *testing.T, id string) {
	t.Helper()
	t.Setenv("XCONNECT_REVIEW_ACCOUNT_UUID_SHA256", fmt.Sprintf("%x", sha256.Sum256([]byte(id))))
}

func TestReviewPinStrict(t *testing.T) {
	u := &store.User{ID: "synthetic-id", Email: store.ReviewEmail, Active: true, EmailVerified: true, Groups: []string{"Review"}}
	t.Setenv("XCONNECT_REVIEW_ACCOUNT_UUID", u.ID)
	digest := fmt.Sprintf("%x", sha256.Sum256([]byte(u.ID)))
	for _, pin := range []string{"", u.ID, strings.ToUpper(digest), digest + "\n", strings.Repeat("z", 64), fmt.Sprintf("%x", sha256.Sum256([]byte(u.ID+"\n")))} {
		t.Setenv("XCONNECT_REVIEW_ACCOUNT_UUID_SHA256", pin)
		if store.IsReviewIdentity(u) || store.HasReviewAccess(u) || !store.ReviewAccessDisabled(u) {
			t.Fatal("invalid pin accepted")
		}
	}
	t.Setenv("XCONNECT_REVIEW_ACCOUNT_UUID_SHA256", digest)
	if !store.HasReviewAccess(u) {
		t.Fatal("valid pin refused")
	}
	u.EmailVerified = false
	if store.IsReviewIdentity(u) || store.HasReviewAccess(u) {
		t.Fatal("unverified identity accepted")
	}
}

func TestReviewDedicatedPlanContractAndLegacyNodeID(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	u := &store.User{
		ID:            "review-plan-user",
		Name:          "review",
		Email:         store.ReviewEmail,
		Active:        true,
		EmailVerified: true,
		ProxyUUID:     "11111111-1111-4111-8111-111111111111",
		Groups:        []string{store.ReviewGroup, store.OneTimeTrialQuotaGroup},
	}
	setReviewPin(t, u.ID)
	if err := st.CreateUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	h := handler{store: st, agentUsersCacheTTL: time.Hour}

	trialProfile := &store.AccountBillingProfile{
		AccountUUID:        u.ID,
		PackageName:        "trial",
		PricingRuleVersion: "plan:" + store.BillingPlanTrialOnce5GB,
		IncludedQuotaBytes: store.DefaultOneTimeTrialQuotaBytes,
	}
	for _, profile := range []*store.AccountBillingProfile{nil, trialProfile} {
		contract, err := h.accountPlanContract(ctx, profile, u)
		if err != nil {
			t.Fatalf("accountPlanContract err=%v", err)
		}
		if contract.AssignmentStatus != "assigned" || contract.CurrentPlan == nil {
			t.Fatalf("expected assigned review plan, got %+v", contract)
		}
		if contract.CurrentPlan.PlanID != store.BillingPlanReview || contract.CurrentPlan.PackageName != "review" || contract.CurrentPlan.MaxTrafficBytes != store.DefaultReviewQuotaBytes || !contract.CurrentPlan.Unlimited || contract.CurrentPlan.Source != "review_plan" {
			t.Fatalf("unexpected review plan contract: %+v", contract.CurrentPlan)
		}
	}

	// Normal trial user must retain the 5GB trial plan untouched.
	normal := &store.User{ID: "normal-user", Email: "normal@example.com", Active: true, EmailVerified: true}
	normalContract, err := h.accountPlanContract(ctx, trialProfile, normal)
	if err != nil || normalContract.CurrentPlan == nil || normalContract.CurrentPlan.PlanID != store.BillingPlanTrialOnce5GB || normalContract.CurrentPlan.Unlimited {
		t.Fatalf("unexpected normal user contract: %+v err=%v", normalContract, err)
	}

	// Legacy shared-credential agent sets ID="us-xconnect-01.svc.plus" with empty NodeID.
	legacyUS := agentserver.Identity{ID: reviewEntry, NodeID: "", Groups: []string{"resource:plus"}}
	clients, _, err := h.authorizedAgentClientsForIdentity(ctx, legacyUS, "")
	if err != nil || len(clients) != 1 {
		t.Fatalf("expected 1 client for legacy US agent identity, got %d err=%v", len(clients), err)
	}
	now := time.Now().UTC()
	reader := stubAgentStatusReader{statuses: []agentserver.StatusSnapshot{
		{
			Agent:     legacyUS,
			UpdatedAt: now,
			Report:    agentproto.StatusReport{Role: "agent-proxy", Healthy: true, Xray: agentproto.XrayStatus{Running: true, Region: "us", EntryPoint: reviewEntry}},
		},
		{
			Agent:     agentserver.Identity{ID: "jp-xconnect-01.svc.plus", NodeID: "", Groups: []string{"resource:plus"}},
			UpdatedAt: now,
			Report:    agentproto.StatusReport{Role: "agent-proxy", Healthy: true, Xray: agentproto.XrayStatus{Running: true, Region: "jp", EntryPoint: "jp-xconnect-01.svc.plus"}},
		},
	}}
	pools := regionalPoolsForUser(reader, networkAccess{Mode: "personal", Allowed: true}, u, "trial", now)
	if len(pools) != 1 || pools[0].Entry != reviewEntry {
		t.Fatalf("expected single pinned US pool, got %+v", pools)
	}
}

func TestReviewIgnoresStaleDedicatedTeamMembership(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	u := &store.User{
		ID:            "review-team-user",
		Name:          "review",
		Email:         store.ReviewEmail,
		Active:        true,
		EmailVerified: true,
		ProxyUUID:     "11111111-1111-4111-8111-111111111111",
		Groups:        []string{store.ReviewGroup},
	}
	setReviewPin(t, u.ID)
	if err := st.CreateUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	if err := st.(store.NetworkTeamStore).PutNetworkMembership(ctx, store.NetworkMembership{
		UserID:        u.ID,
		DedicatedOnly: true,
		Configured:    true,
	}, &store.AuditLog{}); err != nil {
		t.Fatal(err)
	}

	h := handler{store: st}
	access, err := h.networkAccessForUser(ctx, u)
	if err != nil {
		t.Fatalf("networkAccessForUser err=%v", err)
	}
	if access.Mode != "personal" || !access.Allowed {
		t.Fatalf("expected personal allowed access for active review user, got %+v", access)
	}

	legacyUS := agentserver.Identity{ID: reviewEntry, NodeID: "", Groups: []string{"resource:plus"}}
	clients, _, err := h.authorizedAgentClientsForIdentity(ctx, legacyUS, "")
	if err != nil || len(clients) != 1 {
		t.Fatalf("expected 1 client on US node despite stale team membership, got %d err=%v", len(clients), err)
	}

	now := time.Now().UTC()
	reader := stubAgentStatusReader{statuses: []agentserver.StatusSnapshot{{
		Agent:     legacyUS,
		UpdatedAt: now,
		Report:    agentproto.StatusReport{Role: "agent-proxy", Healthy: true, Xray: agentproto.XrayStatus{Running: true, Region: "us", EntryPoint: reviewEntry}},
	}}}
	pools := regionalPoolsForUser(reader, access, u, "review", now)
	if len(pools) != 1 || pools[0].Entry != reviewEntry {
		t.Fatalf("expected single pinned US pool, got %+v", pools)
	}
}

func TestReviewAutoProvisionsMissingProxyUUIDAndBypassesSuspend(t *testing.T) {
	gin.SetMode(gin.TestMode)
	ctx := context.Background()
	st := store.NewMemoryStore()
	u := &store.User{
		ID:            "review-missing-uuid",
		Name:          "review",
		Email:         store.ReviewEmail,
		Active:        true,
		EmailVerified: true,
		ProxyUUID:     "",
		Groups:        []string{store.ReviewGroup},
	}
	setReviewPin(t, u.ID)
	if err := st.CreateUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertAccountQuotaState(ctx, &store.AccountQuotaState{
		AccountUUID:  u.ID,
		SuspendState: "suspended",
	}); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err := st.CreateSession(ctx, "review-sess", u.ID, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	registry, err := agentserver.NewRegistry(agentserver.Config{Credentials: []agentserver.Credential{
		{ID: reviewEntry, Token: "us-token", Groups: []string{"resource:plus"}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	usIdent, _ := registry.Authenticate("us-token")
	registry.ReportStatus(*usIdent, agentproto.StatusReport{
		Role:    "agent-proxy",
		Healthy: true,
		Xray:    agentproto.XrayStatus{Running: true, Region: "us", EntryPoint: reviewEntry},
	})

	router := gin.New()
	RegisterRoutes(router, WithStore(st), WithAgentRegistry(registry), WithAgentStatusReader(registry))

	// 1. Agent /users pull auto-provisions ProxyUUID and returns review@svc.plus.
	req := httptest.NewRequest(http.MethodGet, "/api/agent-server/v1/users", nil)
	req.Header.Set("Authorization", "Bearer us-token")
	rr := httptest.NewRecorder()
	router.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("agent /users=%d %s", rr.Code, rr.Body.String())
	}
	var listResp agentproto.ClientListResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &listResp); err != nil {
		t.Fatal(err)
	}
	if len(listResp.Clients) != 1 || listResp.Clients[0].Email != store.ReviewEmail || listResp.Clients[0].ID == "" {
		t.Fatalf("expected auto-provisioned review client, got %+v", listResp.Clients)
	}
	provisionedUUID := listResp.Clients[0].ID

	// 2. Non-review node must never trigger or receive it.
	nonReview, _ := st.GetUserByID(ctx, u.ID)
	if nonReview.ProxyUUID != provisionedUUID {
		t.Fatalf("persisted ProxyUUID=%q want %q", nonReview.ProxyUUID, provisionedUUID)
	}

	// 3. Session must succeed even if billing quota state had SuspendState=suspended.
	req = httptest.NewRequest(http.MethodGet, "/api/auth/session", nil)
	req.Header.Set("Authorization", "Bearer review-sess")
	rr = httptest.NewRecorder()
	router.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), provisionedUUID) {
		t.Fatalf("/api/auth/session=%d %s", rr.Code, rr.Body.String())
	}

	// 4. Nodes and config sync succeed using the provisioned UUID.
	for _, path := range []string{"/api/agent-server/v1/nodes", "/api/auth/sync/config"} {
		req = httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Authorization", "Bearer review-sess")
		rr = httptest.NewRecorder()
		router.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), reviewEntry) {
			t.Fatalf("%s=%d %s", path, rr.Code, rr.Body.String())
		}
	}

	// 5. Usage summary restores the 5 GiB default allowance instead of reporting 0 B / 0 B.
	req = httptest.NewRequest(http.MethodGet, "/api/account/usage/summary", nil)
	req.Header.Set("Authorization", "Bearer review-sess")
	rr = httptest.NewRecorder()
	router.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("/api/account/usage/summary=%d %s", rr.Code, rr.Body.String())
	}
	var summary struct {
		IncludedQuotaBytes     int64  `json:"includedQuotaBytes"`
		RemainingIncludedQuota int64  `json:"remainingIncludedQuota"`
		UsedBytes              int64  `json:"usedBytes"`
		SuspendState           string `json:"suspendState"`
		QuotaExhausted         bool   `json:"quotaExhausted"`
		NetworkAccessState     string `json:"networkAccessState"`
		BillingProfile         struct {
			IncludedQuotaBytes int64  `json:"includedQuotaBytes"`
			PackageName        string `json:"packageName"`
		} `json:"billingProfile"`
		CurrentPlan struct {
			MaxTrafficBytes int64 `json:"maxTrafficBytes"`
			Unlimited       bool  `json:"unlimited"`
		} `json:"currentPlan"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &summary); err != nil {
		t.Fatal(err)
	}
	if summary.IncludedQuotaBytes != store.DefaultReviewQuotaBytes ||
		summary.RemainingIncludedQuota != store.DefaultReviewQuotaBytes ||
		summary.UsedBytes != 0 ||
		summary.SuspendState != "active" ||
		summary.QuotaExhausted ||
		summary.NetworkAccessState != "active" ||
		summary.BillingProfile.IncludedQuotaBytes != store.DefaultReviewQuotaBytes ||
		summary.BillingProfile.PackageName != "review" ||
		summary.CurrentPlan.MaxTrafficBytes != store.DefaultReviewQuotaBytes ||
		!summary.CurrentPlan.Unlimited {
		t.Fatalf("unexpected review usage summary: %+v", summary)
	}
}
