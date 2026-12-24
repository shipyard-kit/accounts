package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"account/internal/agentserver"
	"account/internal/store"
)

func TestAgentUsersUseAccountEmailAsStatsEmail(t *testing.T) {
	gin.SetMode(gin.TestMode)

	st := store.NewMemoryStore()
	ctx := context.Background()

	if err := st.CreateUser(ctx, &store.User{
		Name:          "Stats User",
		Email:         "stats@example.com",
		PasswordHash:  "hashed",
		EmailVerified: true,
		Role:          store.RoleUser,
		Level:         store.LevelUser,
		Active:        true,
		ProxyUUID:     "proxy-user-id",
	}); err != nil {
		t.Fatalf("create user: %v", err)
	}

	user, err := st.GetUserByEmail(ctx, "stats@example.com")
	if err != nil {
		t.Fatalf("get user: %v", err)
	}

	registry, err := agentserver.NewRegistry(agentserver.Config{
		Credentials: []agentserver.Credential{{
			ID:    "*",
			Name:  "test-agent",
			Token: "agent-token",
		}},
	})
	if err != nil {
		t.Fatalf("new registry: %v", err)
	}

	router := gin.New()
	RegisterRoutes(router, WithStore(st), WithAgentRegistry(registry), WithEmailVerification(false))

	req := httptest.NewRequest(http.MethodGet, "/api/agent-server/v1/users", nil)
	req.Header.Set("Authorization", "Bearer agent-token")
	req.Header.Set("X-Agent-ID", "hk-xhttp.svc.plus")
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("unexpected status: %d body=%s", rec.Code, rec.Body.String())
	}

	var payload struct {
		Clients []struct {
			ID    string `json:"id"`
			Email string `json:"email"`
		} `json:"clients"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode payload: %v", err)
	}

	for _, client := range payload.Clients {
		if client.Email == strings.ToLower(strings.TrimSpace(user.Email)) {
			return
		}
	}

	t.Fatalf("expected stats email %q in payload, got %#v", user.Email, payload.Clients)
}

func TestAgentUsersExcludeOperatorPausedVLESSAccess(t *testing.T) {
	gin.SetMode(gin.TestMode)
	st := store.NewMemoryStore()
	ctx := context.Background()
	if err := st.CreateUser(ctx, &store.User{Name: "Paused VLESS", Email: "paused-vless@example.com", PasswordHash: "hashed", EmailVerified: true, Role: store.RoleUser, Active: true, ProxyUUID: "paused-proxy-id"}); err != nil {
		t.Fatalf("create user: %v", err)
	}
	user, err := st.GetUserByEmail(ctx, "paused-vless@example.com")
	if err != nil {
		t.Fatalf("load user: %v", err)
	}
	if err := st.UpsertAccountQuotaState(ctx, &store.AccountQuotaState{AccountUUID: user.ID, ProxyAccessState: "paused", SuspendState: "active", ThrottleState: "normal"}); err != nil {
		t.Fatalf("pause vless: %v", err)
	}
	registry, err := agentserver.NewRegistry(agentserver.Config{Credentials: []agentserver.Credential{{ID: "*", Name: "test-agent", Token: "agent-token"}}})
	if err != nil {
		t.Fatalf("new registry: %v", err)
	}
	router := gin.New()
	RegisterRoutes(router, WithStore(st), WithAgentRegistry(registry), WithEmailVerification(false))
	req := httptest.NewRequest(http.MethodGet, "/api/agent-server/v1/users", nil)
	req.Header.Set("Authorization", "Bearer agent-token")
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("agent users: %d %s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("ETag") == "" {
		t.Fatal("agent users response must expose a revision ETag for event-driven sync")
	}
	if strings.Contains(rec.Body.String(), "paused-proxy-id") {
		t.Fatalf("paused VLESS client leaked into agent config: %s", rec.Body.String())
	}
	if !user.Active {
		t.Fatal("pausing VLESS must not deactivate the account")
	}
}

func TestAgentUsersWithholdExhaustedQuotaWithoutDeletingAccounts(t *testing.T) {
	gin.SetMode(gin.TestMode)
	st := store.NewMemoryStore()
	ctx := context.Background()

	exhausted := &store.User{Name: "Exhausted", Email: "exhausted@example.com", PasswordHash: "hashed", EmailVerified: true, Role: store.RoleUser, Active: true, ProxyUUID: "exhausted-proxy-id", Groups: []string{store.MonthlyFreeQuotaLimitGroup}}
	plusExhausted := &store.User{Name: "Plus Exhausted", Email: "plus-exhausted@example.com", PasswordHash: "hashed", EmailVerified: true, Role: store.RoleUser, Active: true, ProxyUUID: "plus-exhausted-proxy-id", Groups: []string{store.MonthlyPlusQuotaLimitGroup}}
	internalBeta := &store.User{Name: "Internal Beta", Email: "internal-beta@example.com", PasswordHash: "hashed", EmailVerified: true, Role: store.RoleUser, Active: true, ProxyUUID: "internal-beta-proxy-id", Groups: []string{store.MonthlyUnlimitedBetaQuotaGroup}}
	remaining := &store.User{Name: "Remaining", Email: "remaining@example.com", PasswordHash: "hashed", EmailVerified: true, Role: store.RoleUser, Active: true, ProxyUUID: "remaining-proxy-id"}
	unselected := &store.User{Name: "Unselected", Email: "unselected@example.com", PasswordHash: "hashed", EmailVerified: true, Role: store.RoleUser, Active: true, ProxyUUID: "unselected-proxy-id"}
	legacy := &store.User{Name: "Legacy", Email: "legacy@example.com", PasswordHash: "hashed", EmailVerified: true, Role: store.RoleUser, Active: true, ProxyUUID: "legacy-proxy-id"}
	unverified := &store.User{Name: "Unverified", Email: "unverified@example.com", PasswordHash: "hashed", Role: store.RoleUser, Active: true, ProxyUUID: "unverified-proxy-id", Groups: []string{store.MonthlyFreeQuotaLimitGroup}}
	inactive := &store.User{Name: "Inactive", Email: "inactive@example.com", PasswordHash: "hashed", EmailVerified: true, Role: store.RoleUser, Active: false, ProxyUUID: "inactive-proxy-id"}
	for _, user := range []*store.User{exhausted, plusExhausted, internalBeta, remaining, unselected, legacy, unverified, inactive} {
		if err := st.CreateUser(ctx, user); err != nil {
			t.Fatalf("create user %s: %v", user.Email, err)
		}
	}
	// CreateUser defaults new accounts to active; explicitly disable this fixture.
	inactive.Active = false
	if err := st.UpdateUser(ctx, inactive); err != nil {
		t.Fatalf("disable fixture: %v", err)
	}
	if err := st.UpsertAccountQuotaState(ctx, &store.AccountQuotaState{
		AccountUUID: exhausted.ID, RemainingIncludedQuota: 0,
		SuspendState: "active", ProxyAccessState: "active", ThrottleState: "normal",
	}); err != nil {
		t.Fatalf("set exhausted quota: %v", err)
	}
	if err := st.UpsertAccountBillingProfile(ctx, &store.AccountBillingProfile{
		AccountUUID: exhausted.ID, PackageName: "free", IncludedQuotaBytes: 3 * 1024 * 1024 * 1024,
	}); err != nil {
		t.Fatalf("set exhausted billing profile: %v", err)
	}
	if err := st.UpsertAccountQuotaState(ctx, &store.AccountQuotaState{
		AccountUUID: plusExhausted.ID, RemainingIncludedQuota: 0,
		SuspendState: "active", ProxyAccessState: "active", ThrottleState: "normal",
	}); err != nil {
		t.Fatalf("set plus exhausted quota: %v", err)
	}
	if err := st.UpsertAccountBillingProfile(ctx, &store.AccountBillingProfile{
		AccountUUID: plusExhausted.ID, PackageName: "pro", IncludedQuotaBytes: 20 * 1024 * 1024 * 1024,
	}); err != nil {
		t.Fatalf("set plus exhausted billing profile: %v", err)
	}
	if err := st.UpsertAccountQuotaState(ctx, &store.AccountQuotaState{
		AccountUUID: internalBeta.ID, RemainingIncludedQuota: 0,
		SuspendState: "active", ProxyAccessState: "active", ThrottleState: "normal",
	}); err != nil {
		t.Fatalf("set internal beta quota: %v", err)
	}
	if err := st.UpsertAccountBillingProfile(ctx, &store.AccountBillingProfile{
		AccountUUID: internalBeta.ID, PackageName: "free", IncludedQuotaBytes: 3 * 1024 * 1024 * 1024,
	}); err != nil {
		t.Fatalf("set internal beta billing profile: %v", err)
	}
	if err := st.UpsertAccountQuotaState(ctx, &store.AccountQuotaState{
		AccountUUID: unselected.ID, RemainingIncludedQuota: 0,
		SuspendState: "active", ProxyAccessState: "active", ThrottleState: "normal",
	}); err != nil {
		t.Fatalf("set unselected quota: %v", err)
	}
	if err := st.UpsertAccountBillingProfile(ctx, &store.AccountBillingProfile{
		AccountUUID: unselected.ID, PackageName: "free", IncludedQuotaBytes: 3 * 1024 * 1024 * 1024,
	}); err != nil {
		t.Fatalf("set unselected billing profile: %v", err)
	}
	if err := st.UpsertAccountQuotaState(ctx, &store.AccountQuotaState{
		AccountUUID: remaining.ID, RemainingIncludedQuota: 1,
		SuspendState: "active", ProxyAccessState: "active", ThrottleState: "normal",
	}); err != nil {
		t.Fatalf("set remaining quota: %v", err)
	}
	if err := st.UpsertAccountBillingProfile(ctx, &store.AccountBillingProfile{
		AccountUUID: remaining.ID, PackageName: "default", IncludedQuotaBytes: 1024,
	}); err != nil {
		t.Fatalf("set remaining billing profile: %v", err)
	}
	// Operator pause/resume can create a quota-state row for a legacy account.
	// Without a billing profile, its zero value is not a monthly quota grant.
	if err := st.UpsertAccountQuotaState(ctx, &store.AccountQuotaState{
		AccountUUID: legacy.ID, RemainingIncludedQuota: 0,
		SuspendState: "active", ProxyAccessState: "active", ThrottleState: "normal",
	}); err != nil {
		t.Fatalf("set legacy proxy state: %v", err)
	}

	registry, err := agentserver.NewRegistry(agentserver.Config{Credentials: []agentserver.Credential{{ID: "*", Name: "test-agent", Token: "agent-token"}}})
	if err != nil {
		t.Fatalf("new registry: %v", err)
	}
	router := gin.New()
	RegisterRoutes(router, WithStore(st), WithAgentRegistry(registry), WithEmailVerification(true))
	req := httptest.NewRequest(http.MethodGet, "/api/agent-server/v1/users", nil)
	req.Header.Set("Authorization", "Bearer agent-token")
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("agent users: %d %s", rec.Code, rec.Body.String())
	}

	body := rec.Body.String()
	if strings.Contains(body, unverified.ProxyUUID) || strings.Contains(body, inactive.ProxyUUID) {
		t.Fatalf("unverified or inactive client leaked into agent config: %s", body)
	}
	if strings.Contains(body, exhausted.ProxyUUID) {
		t.Fatalf("quota-exhausted free client leaked into agent config: %s", body)
	}
	if strings.Contains(body, plusExhausted.ProxyUUID) {
		t.Fatalf("quota-exhausted plus client without override leaked into agent config: %s", body)
	}
	if !strings.Contains(body, internalBeta.ProxyUUID) {
		t.Fatalf("unlimited internal beta client was removed: %s", body)
	}
	if !strings.Contains(body, remaining.ProxyUUID) {
		t.Fatalf("client with remaining quota was removed: %s", body)
	}
	if strings.Contains(body, unselected.ProxyUUID) {
		t.Fatalf("exhausted non-subscribed free client leaked into agent config: %s", body)
	}
	unselectedQuota, err := st.GetAccountQuotaState(ctx, unselected.ID)
	if err != nil || unselectedQuota == nil || unselectedQuota.ProxyAccessState != "paused" || unselectedQuota.RemainingIncludedQuota != 0 {
		t.Fatalf("expected exhausted non-subscribed free client paused with 0 quota, got quota=%+v err=%v", unselectedQuota, err)
	}
	if !strings.Contains(body, legacy.ProxyUUID) {
		t.Fatalf("legacy client without billing profile was removed: %s", body)
	}

	if err := st.CreateSession(ctx, "exhausted-session", exhausted.ID, time.Now().UTC().Add(time.Hour)); err != nil {
		t.Fatalf("create exhausted session: %v", err)
	}
	usageReq := httptest.NewRequest(http.MethodGet, "/api/account/usage/summary", nil)
	usageReq.Header.Set("Authorization", "Bearer exhausted-session")
	usageRec := httptest.NewRecorder()
	router.ServeHTTP(usageRec, usageReq)
	if usageRec.Code != http.StatusOK {
		t.Fatalf("usage summary: %d %s", usageRec.Code, usageRec.Body.String())
	}
	var access struct {
		QuotaExhausted      bool   `json:"quotaExhausted"`
		IncludedQuotaBytes  int64  `json:"includedQuotaBytes"`
		RemainingQuota      int64  `json:"remainingIncludedQuota"`
		UsedBytes           int64  `json:"usedBytes"`
		NetworkAccessState  string `json:"networkAccessState"`
		NetworkAccessReason string `json:"networkAccessReason"`
	}
	if err := json.Unmarshal(usageRec.Body.Bytes(), &access); err != nil {
		t.Fatalf("decode access state: %v", err)
	}
	if access.NetworkAccessState != "paused" || access.NetworkAccessReason != "subscription_required" {
		t.Fatalf("unexpected exhausted access state: %+v", access)
	}
	if access.IncludedQuotaBytes != 0 || access.RemainingQuota != 0 || access.UsedBytes != 0 {
		t.Fatalf("paused free account quota must be cleared to zero: %+v", access)
	}
	if persisted, err := st.GetUserByID(ctx, exhausted.ID); err != nil || persisted.Email != exhausted.Email {
		t.Fatalf("quota pause must retain the user record: user=%+v err=%v", persisted, err)
	}
}

func TestAccountUsageAndPolicyEndpoints(t *testing.T) {
	gin.SetMode(gin.TestMode)

	st := store.NewMemoryStore()
	ctx := context.Background()

	if err := st.CreateUser(ctx, &store.User{
		Name:          "Billing User",
		Email:         "billing@example.com",
		PasswordHash:  "hashed",
		EmailVerified: true,
		Role:          store.RoleUser,
		Level:         store.LevelUser,
		Active:        true,
	}); err != nil {
		t.Fatalf("create user: %v", err)
	}

	user, err := st.GetUserByEmail(ctx, "billing@example.com")
	if err != nil {
		t.Fatalf("get user: %v", err)
	}

	sessionToken := "usage-session-token"
	if err := st.CreateSession(ctx, sessionToken, user.ID, time.Now().UTC().Add(time.Hour)); err != nil {
		t.Fatalf("create session: %v", err)
	}

	bucketStart := time.Date(2026, 4, 1, 10, 30, 0, 0, time.UTC)
	if err := st.UpsertTrafficMinuteBucket(ctx, &store.TrafficMinuteBucket{
		BucketStart:   bucketStart,
		NodeID:        "node-a",
		AccountUUID:   user.ID,
		Region:        "hk",
		LineCode:      "premium",
		UplinkBytes:   128,
		DownlinkBytes: 256,
		TotalBytes:    384,
		Multiplier:    1.5,
		RatingStatus:  store.RatingStatusRated,
	}); err != nil {
		t.Fatalf("upsert bucket: %v", err)
	}
	// A second Xray node may report the same user UUID. Accounts must expose
	// one account-level total while Billing keeps independent node checkpoints.
	if err := st.UpsertTrafficMinuteBucket(ctx, &store.TrafficMinuteBucket{
		BucketStart:   bucketStart,
		NodeID:        "node-b",
		AccountUUID:   user.ID,
		Region:        "sg",
		UplinkBytes:   40,
		DownlinkBytes: 60,
		TotalBytes:    100,
		Multiplier:    1.0,
		RatingStatus:  store.RatingStatusRated,
	}); err != nil {
		t.Fatalf("upsert second-node bucket: %v", err)
	}

	periodStart := time.Date(2026, 4, 1, 0, 0, 0, 0, time.UTC)
	periodEnd := periodStart.AddDate(0, 1, 0)
	if err := st.UpsertAccountQuotaState(ctx, &store.AccountQuotaState{
		AccountUUID:            user.ID,
		RemainingIncludedQuota: 2048,
		CurrentBalance:         87.5,
		Arrears:                false,
		ThrottleState:          "normal",
		SuspendState:           "active",
		PeriodStart:            &periodStart,
		PeriodEnd:              &periodEnd,
		EffectiveAt:            time.Now().UTC(),
	}); err != nil {
		t.Fatalf("upsert quota state: %v", err)
	}

	if err := st.UpsertAccountBillingProfile(ctx, &store.AccountBillingProfile{
		AccountUUID:        user.ID,
		PackageName:        "starter",
		IncludedQuotaBytes: 4096,
		BasePricePerByte:   0.125,
		RegionMultiplier:   1.2,
		LineMultiplier:     1.5,
		PeakMultiplier:     1.0,
		OffPeakMultiplier:  1.0,
		PricingRuleVersion: "pricing-v1",
	}); err != nil {
		t.Fatalf("upsert billing profile: %v", err)
	}

	if err := st.InsertBillingLedgerEntry(ctx, &store.BillingLedgerEntry{
		ID:                 "ledger-1",
		AccountUUID:        user.ID,
		BucketStart:        bucketStart,
		BucketEnd:          bucketStart.Add(time.Minute),
		EntryType:          "traffic_charge",
		RatedBytes:         384,
		AmountDelta:        -1.25,
		BalanceAfter:       87.5,
		PricingRuleVersion: "pricing-v1",
	}); err != nil {
		t.Fatalf("insert billing ledger: %v", err)
	}

	if err := st.UpsertAccountPolicySnapshot(ctx, &store.AccountPolicySnapshot{
		AccountUUID:        user.ID,
		PolicyVersion:      "policy-v1",
		AuthState:          "active",
		RateProfile:        "standard",
		ConnProfile:        "standard",
		EligibleNodeGroups: []string{"hk-premium"},
		PreferredStrategy:  "ewma",
		DegradeMode:        "fallback",
		ExpiresAt:          time.Now().UTC().Add(5 * time.Minute),
	}); err != nil {
		t.Fatalf("upsert policy: %v", err)
	}

	router := gin.New()
	RegisterRoutes(router, WithStore(st), WithEmailVerification(false))

	req := httptest.NewRequest(http.MethodGet, "/api/account/usage/summary", nil)
	req.Header.Set("Authorization", "Bearer "+sessionToken)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("usage summary status: %d body=%s", rec.Code, rec.Body.String())
	}

	var usagePayload struct {
		AccountUUID         string     `json:"accountUuid"`
		TotalBytes          int64      `json:"totalBytes"`
		IncludedQuotaBytes  int64      `json:"includedQuotaBytes"`
		UsedBytes           int64      `json:"usedBytes"`
		UsagePercent        float64    `json:"usagePercent"`
		PeriodStart         *time.Time `json:"periodStart"`
		PeriodEnd           *time.Time `json:"periodEnd"`
		SourceOfTruth       string     `json:"sourceOfTruth"`
		QuotaExhausted      bool       `json:"quotaExhausted"`
		NetworkAccessState  string     `json:"networkAccessState"`
		NetworkAccessReason string     `json:"networkAccessReason"`
		BillingProfile      struct {
			PackageName        string  `json:"packageName"`
			BasePricePerByte   float64 `json:"basePricePerByte"`
			RegionMultiplier   float64 `json:"regionMultiplier"`
			LineMultiplier     float64 `json:"lineMultiplier"`
			PricingRuleVersion string  `json:"pricingRuleVersion"`
		} `json:"billingProfile"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &usagePayload); err != nil {
		t.Fatalf("decode usage payload: %v", err)
	}
	if usagePayload.AccountUUID != user.ID {
		t.Fatalf("expected account uuid %q, got %q", user.ID, usagePayload.AccountUUID)
	}
	if usagePayload.TotalBytes != 484 {
		t.Fatalf("expected total bytes across nodes 484, got %d", usagePayload.TotalBytes)
	}
	if usagePayload.IncludedQuotaBytes != 4096 || usagePayload.UsedBytes != 2048 || usagePayload.UsagePercent != 50 {
		t.Fatalf("unexpected quota summary: %+v", usagePayload)
	}
	if usagePayload.QuotaExhausted || usagePayload.NetworkAccessState != "active" || usagePayload.NetworkAccessReason != "" {
		t.Fatalf("expected active network access, got %+v", usagePayload)
	}
	if usagePayload.PeriodStart == nil || !usagePayload.PeriodStart.Equal(periodStart) || usagePayload.PeriodEnd == nil || !usagePayload.PeriodEnd.Equal(periodEnd) {
		t.Fatalf("unexpected quota period: start=%v end=%v", usagePayload.PeriodStart, usagePayload.PeriodEnd)
	}
	if usagePayload.SourceOfTruth != "postgresql" {
		t.Fatalf("expected source of truth postgresql, got %q", usagePayload.SourceOfTruth)
	}
	if usagePayload.BillingProfile.PackageName != "starter" {
		t.Fatalf("expected billing profile package starter, got %q", usagePayload.BillingProfile.PackageName)
	}

	bucketsReq := httptest.NewRequest(http.MethodGet, "/api/account/usage/buckets", nil)
	bucketsReq.Header.Set("Authorization", "Bearer "+sessionToken)
	bucketsRec := httptest.NewRecorder()
	router.ServeHTTP(bucketsRec, bucketsReq)

	if bucketsRec.Code != http.StatusOK {
		t.Fatalf("usage buckets status: %d body=%s", bucketsRec.Code, bucketsRec.Body.String())
	}

	var bucketsPayload struct {
		AccountUUID   string `json:"accountUuid"`
		SourceOfTruth string `json:"sourceOfTruth"`
		Buckets       []struct {
			TotalBytes  int64     `json:"totalBytes"`
			NodeID      string    `json:"nodeId"`
			BucketStart time.Time `json:"bucketStart"`
		} `json:"buckets"`
	}
	if err := json.Unmarshal(bucketsRec.Body.Bytes(), &bucketsPayload); err != nil {
		t.Fatalf("decode usage buckets payload: %v", err)
	}
	if bucketsPayload.AccountUUID != user.ID {
		t.Fatalf("expected usage buckets account uuid %q, got %q", user.ID, bucketsPayload.AccountUUID)
	}
	if bucketsPayload.SourceOfTruth != "postgresql" {
		t.Fatalf("expected usage buckets source of truth postgresql, got %q", bucketsPayload.SourceOfTruth)
	}
	if len(bucketsPayload.Buckets) != 2 {
		t.Fatalf("expected 2 per-node usage buckets, got %d", len(bucketsPayload.Buckets))
	}
	byNode := make(map[string]int64, len(bucketsPayload.Buckets))
	for _, bucket := range bucketsPayload.Buckets {
		byNode[bucket.NodeID] = bucket.TotalBytes
	}
	if byNode["node-a"] != 384 || byNode["node-b"] != 100 {
		t.Fatalf("unexpected per-node usage buckets: %#v", byNode)
	}

	billingReq := httptest.NewRequest(http.MethodGet, "/api/account/billing/summary", nil)
	billingReq.Header.Set("Authorization", "Bearer "+sessionToken)
	billingRec := httptest.NewRecorder()
	router.ServeHTTP(billingRec, billingReq)

	if billingRec.Code != http.StatusOK {
		t.Fatalf("billing summary status: %d body=%s", billingRec.Code, billingRec.Body.String())
	}

	var billingPayload struct {
		AccountUUID   string `json:"accountUuid"`
		SourceOfTruth string `json:"sourceOfTruth"`
		QuotaState    struct {
			CurrentBalance float64 `json:"currentBalance"`
		} `json:"quotaState"`
		BillingProfile struct {
			PackageName        string  `json:"packageName"`
			IncludedQuotaBytes int64   `json:"includedQuotaBytes"`
			BasePricePerByte   float64 `json:"basePricePerByte"`
		} `json:"billingProfile"`
		Ledger []struct {
			ID          string  `json:"id"`
			EntryType   string  `json:"entryType"`
			RatedBytes  int64   `json:"ratedBytes"`
			AmountDelta float64 `json:"amountDelta"`
		} `json:"ledger"`
	}
	if err := json.Unmarshal(billingRec.Body.Bytes(), &billingPayload); err != nil {
		t.Fatalf("decode billing payload: %v", err)
	}
	if billingPayload.AccountUUID != user.ID {
		t.Fatalf("expected billing account uuid %q, got %q", user.ID, billingPayload.AccountUUID)
	}
	if billingPayload.SourceOfTruth != "postgresql" {
		t.Fatalf("expected billing source of truth postgresql, got %q", billingPayload.SourceOfTruth)
	}
	if billingPayload.BillingProfile.IncludedQuotaBytes != 4096 {
		t.Fatalf("expected billing profile included quota 4096, got %d", billingPayload.BillingProfile.IncludedQuotaBytes)
	}
	if billingPayload.QuotaState.CurrentBalance != 87.5 {
		t.Fatalf("expected billing current balance 87.5, got %v", billingPayload.QuotaState.CurrentBalance)
	}
	if len(billingPayload.Ledger) != 1 {
		t.Fatalf("expected 1 billing ledger entry, got %d", len(billingPayload.Ledger))
	}
	if billingPayload.Ledger[0].ID != "ledger-1" {
		t.Fatalf("expected billing ledger id ledger-1, got %q", billingPayload.Ledger[0].ID)
	}
	if billingPayload.Ledger[0].EntryType != "traffic_charge" {
		t.Fatalf("expected billing entry type traffic_charge, got %q", billingPayload.Ledger[0].EntryType)
	}
	if billingPayload.Ledger[0].RatedBytes != 384 {
		t.Fatalf("expected billing rated bytes 384, got %d", billingPayload.Ledger[0].RatedBytes)
	}

	policyReq := httptest.NewRequest(http.MethodGet, "/api/account/policy", nil)
	policyReq.Header.Set("Authorization", "Bearer "+sessionToken)
	policyRec := httptest.NewRecorder()
	router.ServeHTTP(policyRec, policyReq)

	if policyRec.Code != http.StatusOK {
		t.Fatalf("policy status: %d body=%s", policyRec.Code, policyRec.Body.String())
	}

	var policyPayload struct {
		AccountUUID        string   `json:"accountUuid"`
		PreferredStrategy  string   `json:"preferredStrategy"`
		EligibleNodeGroups []string `json:"eligibleNodeGroups"`
	}
	if err := json.Unmarshal(policyRec.Body.Bytes(), &policyPayload); err != nil {
		t.Fatalf("decode policy payload: %v", err)
	}
	if policyPayload.AccountUUID != user.ID {
		t.Fatalf("expected policy account uuid %q, got %q", user.ID, policyPayload.AccountUUID)
	}
	if policyPayload.PreferredStrategy != "ewma" {
		t.Fatalf("expected preferred strategy ewma, got %q", policyPayload.PreferredStrategy)
	}
	if len(policyPayload.EligibleNodeGroups) != 1 || policyPayload.EligibleNodeGroups[0] != "hk-premium" {
		t.Fatalf("unexpected eligible node groups %#v", policyPayload.EligibleNodeGroups)
	}
}

func TestAccountUsageSummaryKeepsLegacyAccountUnassigned(t *testing.T) {
	gin.SetMode(gin.TestMode)
	ctx := context.Background()
	st := store.NewMemoryStore()
	if err := st.CreateUser(ctx, &store.User{
		Name: "Legacy account", Email: "legacy-account@example.com", PasswordHash: "hashed",
		EmailVerified: true, Role: store.RoleUser, Level: store.LevelUser, Active: true,
		Groups: []string{"User", store.MonthlyPlusQuotaLimitGroup},
	}); err != nil {
		t.Fatalf("create user: %v", err)
	}
	user, err := st.GetUserByEmail(ctx, "legacy-account@example.com")
	if err != nil {
		t.Fatalf("get user: %v", err)
	}
	if err := st.UpsertBillingPlan(ctx, &store.BillingPlan{
		PlanID: store.BillingPlanFree, DisplayName: "Free", Kind: "subscription",
		PackageName: "free", IncludedQuotaBytes: 3 * 1024 * 1024 * 1024, Active: true,
	}); err != nil {
		t.Fatalf("seed free plan: %v", err)
	}
	if err := st.CreateSession(ctx, "legacy-account-session", user.ID, time.Now().UTC().Add(time.Hour)); err != nil {
		t.Fatalf("create session: %v", err)
	}

	router := gin.New()
	RegisterRoutes(router, WithStore(st), WithEmailVerification(false))
	req := httptest.NewRequest(http.MethodGet, "/api/account/usage/summary", nil)
	req.Header.Set("Authorization", "Bearer legacy-account-session")
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("usage summary status: %d body=%s", rec.Code, rec.Body.String())
	}

	var payload struct {
		IncludedQuotaBytes     int64      `json:"includedQuotaBytes"`
		RemainingIncludedQuota int64      `json:"remainingIncludedQuota"`
		PeriodStart            *time.Time `json:"periodStart"`
		PeriodEnd              *time.Time `json:"periodEnd"`
		PlanAssignmentStatus   string     `json:"planAssignmentStatus"`
		CurrentPlan            *struct {
			Assigned        bool  `json:"assigned"`
			MaxTrafficBytes int64 `json:"maxTrafficBytes"`
		} `json:"currentPlan"`
		DefaultPlan *struct {
			PlanID          string `json:"planId"`
			MaxTrafficBytes int64  `json:"maxTrafficBytes"`
			Assigned        bool   `json:"assigned"`
		} `json:"defaultPlan"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode usage summary: %v", err)
	}
	if payload.IncludedQuotaBytes != 0 || payload.RemainingIncludedQuota != 0 {
		t.Fatalf("legacy account must remain unassigned, got included=%d remaining=%d", payload.IncludedQuotaBytes, payload.RemainingIncludedQuota)
	}
	if payload.PeriodStart != nil || payload.PeriodEnd != nil {
		t.Fatalf("legacy account must not receive a quota period, got start=%v end=%v", payload.PeriodStart, payload.PeriodEnd)
	}
	if payload.PlanAssignmentStatus != "unassigned" || payload.CurrentPlan != nil {
		t.Fatalf("expected an unassigned legacy account, status=%q current=%+v", payload.PlanAssignmentStatus, payload.CurrentPlan)
	}
	if payload.DefaultPlan != nil {
		t.Fatalf("expected nil defaultPlan after Free retirement, got %+v", payload.DefaultPlan)
	}
	if _, err := st.GetAccountBillingProfile(ctx, user.ID); err == nil {
		t.Fatal("usage GET must not create a billing profile for a legacy account")
	}
	if _, err := st.GetAccountQuotaState(ctx, user.ID); err == nil {
		t.Fatal("usage GET must not create a quota state for a legacy account")
	}

	billingReq := httptest.NewRequest(http.MethodGet, "/api/account/billing/summary", nil)
	billingReq.Header.Set("Authorization", "Bearer legacy-account-session")
	billingRec := httptest.NewRecorder()
	router.ServeHTTP(billingRec, billingReq)
	if billingRec.Code != http.StatusOK {
		t.Fatalf("billing summary status: %d body=%s", billingRec.Code, billingRec.Body.String())
	}
	if _, err := st.GetAccountBillingProfile(ctx, user.ID); err == nil {
		t.Fatal("billing summary GET must not create a billing profile for a legacy account")
	}
	afterRead, err := st.GetUserByID(ctx, user.ID)
	if err != nil {
		t.Fatalf("reload legacy account: %v", err)
	}
	if len(afterRead.Groups) != 2 || afterRead.Groups[1] != store.MonthlyPlusQuotaLimitGroup {
		t.Fatalf("read-only account summaries changed existing groups: %#v", afterRead.Groups)
	}
}

func TestInternalNetworkIdentitiesEndpoint(t *testing.T) {
	gin.SetMode(gin.TestMode)

	t.Setenv("INTERNAL_SERVICE_TOKEN", "test-internal-token")

	st := store.NewMemoryStore()
	ctx := context.Background()

	if err := st.CreateUser(ctx, &store.User{
		Name:          "Exporter User",
		Email:         "exporter@example.com",
		PasswordHash:  "hashed",
		EmailVerified: true,
		Role:          store.RoleUser,
		Level:         store.LevelUser,
		Active:        true,
		ProxyUUID:     "proxy-exporter-id",
	}); err != nil {
		t.Fatalf("create user: %v", err)
	}

	if err := st.CreateUser(ctx, &store.User{
		Name:          "Inactive User",
		Email:         "inactive@example.com",
		PasswordHash:  "hashed",
		EmailVerified: true,
		Role:          store.RoleUser,
		Level:         store.LevelUser,
		Active:        false,
		ProxyUUID:     "proxy-inactive-id",
	}); err != nil {
		t.Fatalf("create inactive user: %v", err)
	}

	router := gin.New()
	RegisterRoutes(router, WithStore(st), WithEmailVerification(false))

	req := httptest.NewRequest(http.MethodGet, "/api/internal/network/identities", nil)
	req.Header.Set("X-Service-Token", os.Getenv("INTERNAL_SERVICE_TOKEN"))
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("internal identities status: %d body=%s", rec.Code, rec.Body.String())
	}

	var payload struct {
		Identities []struct {
			UUID        string `json:"uuid"`
			Email       string `json:"email"`
			AccountUUID string `json:"accountUuid"`
		} `json:"identities"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode internal identities payload: %v", err)
	}

	foundExporter := false
	for _, identity := range payload.Identities {
		if identity.Email != "exporter@example.com" {
			continue
		}
		foundExporter = true
		if identity.UUID == "" {
			t.Fatalf("expected exporter UUID to be populated")
		}
		if identity.AccountUUID == "" {
			t.Fatalf("expected account uuid to be populated")
		}
	}
	if !foundExporter {
		t.Fatalf("expected exporter identity in payload, got %#v", payload.Identities)
	}
}

func TestAccountUsageBucketsCompactsZeroRowsAndRollsUpOlderHours(t *testing.T) {
	gin.SetMode(gin.TestMode)
	ctx := context.Background()
	st := store.NewMemoryStore()

	if err := st.CreateUser(ctx, &store.User{
		Name:          "Compact Buckets User",
		Email:         "compact-usage@example.com",
		PasswordHash:  "hashed",
		EmailVerified: true,
		Role:          store.RoleUser,
		Level:         store.LevelUser,
		Active:        true,
	}); err != nil {
		t.Fatalf("create user: %v", err)
	}
	user, err := st.GetUserByEmail(ctx, "compact-usage@example.com")
	if err != nil {
		t.Fatalf("get user: %v", err)
	}
	sessionToken := "compact-usage-session"
	if err := st.CreateSession(ctx, sessionToken, user.ID, time.Now().UTC().Add(time.Hour)); err != nil {
		t.Fatalf("create session: %v", err)
	}

	now := time.Now().UTC().Truncate(time.Minute)
	oldHour := now.Add(-48 * time.Hour).Truncate(time.Hour)
	recentMinuteA := now.Add(-2 * time.Hour)
	recentMinuteB := now.Add(-90 * time.Minute)

	seedBuckets := []store.TrafficMinuteBucket{
		// Two non-zero rows in the same old hour (>25h ago) -> rolled into 1 hourly row
		{
			BucketStart:   oldHour.Add(5 * time.Minute),
			NodeID:        "node-jp-1",
			AccountUUID:   user.ID,
			Region:        "jp",
			RoutingPool:   "VIP-Edge-Pool",
			UplinkBytes:   100,
			DownlinkBytes: 200,
			TotalBytes:    300,
			Multiplier:    1.0,
			RatingStatus:  store.RatingStatusRated,
		},
		{
			BucketStart:   oldHour.Add(25 * time.Minute),
			NodeID:        "node-jp-1",
			AccountUUID:   user.ID,
			Region:        "jp",
			RoutingPool:   "VIP-Edge-Pool",
			UplinkBytes:   50,
			DownlinkBytes: 150,
			TotalBytes:    200,
			Multiplier:    1.0,
			RatingStatus:  store.RatingStatusRated,
		},
		// Zero-byte idle heartbeat row in old hour -> stripped by default
		{
			BucketStart: oldHour.Add(40 * time.Minute),
			NodeID:      "node-jp-1",
			AccountUUID: user.ID,
			Region:      "jp",
			RoutingPool: "VIP-Edge-Pool",
		},
		// Two recent non-zero rows (<=25h ago) -> preserved at 1-minute precision
		{
			BucketStart:   recentMinuteA,
			NodeID:        "node-jp-1",
			AccountUUID:   user.ID,
			Region:        "jp",
			RoutingPool:   "VIP-Edge-Pool",
			UplinkBytes:   400,
			DownlinkBytes: 600,
			TotalBytes:    1000,
			Multiplier:    1.0,
			RatingStatus:  store.RatingStatusRated,
		},
		{
			BucketStart:   recentMinuteB,
			NodeID:        "node-jp-1",
			AccountUUID:   user.ID,
			Region:        "jp",
			RoutingPool:   "VIP-Edge-Pool",
			UplinkBytes:   150,
			DownlinkBytes: 250,
			TotalBytes:    400,
			Multiplier:    1.0,
			RatingStatus:  store.RatingStatusRated,
		},
		// Recent zero-byte idle row -> stripped by default
		{
			BucketStart: now.Add(-15 * time.Minute),
			NodeID:      "node-jp-1",
			AccountUUID: user.ID,
			Region:      "jp",
			RoutingPool: "VIP-Edge-Pool",
		},
	}
	for i := range seedBuckets {
		if err := st.UpsertTrafficMinuteBucket(ctx, &seedBuckets[i]); err != nil {
			t.Fatalf("seed bucket %d: %v", i, err)
		}
	}

	router := gin.New()
	RegisterRoutes(router, WithStore(st), WithEmailVerification(false))

	// 1. Default compact mode should strip zero-byte rows, merge oldHour into 1 row, and keep 2 recent rows (= 3 total).
	bucketsReq := httptest.NewRequest(http.MethodGet, "/api/account/usage/buckets", nil)
	bucketsReq.Header.Set("Authorization", "Bearer "+sessionToken)
	bucketsRec := httptest.NewRecorder()
	router.ServeHTTP(bucketsRec, bucketsReq)
	if bucketsRec.Code != http.StatusOK {
		t.Fatalf("compact buckets status=%d body=%s", bucketsRec.Code, bucketsRec.Body.String())
	}
	var compactPayload struct {
		Buckets []store.TrafficMinuteBucket `json:"buckets"`
	}
	if err := json.Unmarshal(bucketsRec.Body.Bytes(), &compactPayload); err != nil {
		t.Fatalf("decode compact buckets: %v", err)
	}
	if len(compactPayload.Buckets) != 3 {
		t.Fatalf("expected 3 compacted non-zero buckets, got %d (%+v)", len(compactPayload.Buckets), compactPayload.Buckets)
	}
	var sumTotal, sumUp, sumDown int64
	for _, b := range compactPayload.Buckets {
		if b.TotalBytes == 0 && b.UplinkBytes == 0 && b.DownlinkBytes == 0 {
			t.Fatalf("unexpected zero-byte bucket returned in compact mode: %+v", b)
		}
		sumTotal += b.TotalBytes
		sumUp += b.UplinkBytes
		sumDown += b.DownlinkBytes
	}
	if sumTotal != 1900 || sumUp != 700 || sumDown != 1200 {
		t.Fatalf("compact rollup changed totals: total=%d up=%d down=%d", sumTotal, sumUp, sumDown)
	}

	// 2. Summary must match exact totals AND track latest bucket timestamp (including the recent zero-byte heartbeat).
	summaryReq := httptest.NewRequest(http.MethodGet, "/api/account/usage/summary", nil)
	summaryReq.Header.Set("Authorization", "Bearer "+sessionToken)
	summaryRec := httptest.NewRecorder()
	router.ServeHTTP(summaryRec, summaryReq)
	if summaryRec.Code != http.StatusOK {
		t.Fatalf("summary status=%d body=%s", summaryRec.Code, summaryRec.Body.String())
	}
	var summaryPayload struct {
		TotalBytes    int64 `json:"totalBytes"`
		UplinkBytes   int64 `json:"uplinkBytes"`
		DownlinkBytes int64 `json:"downlinkBytes"`
		LastBucketAt  *time.Time `json:"lastBucketAt"`
		PoolBreakdown map[string]struct {
			TotalBytes int64 `json:"totalBytes"`
		} `json:"poolUsageBreakdown"`
	}
	if err := json.Unmarshal(summaryRec.Body.Bytes(), &summaryPayload); err != nil {
		t.Fatalf("decode summary: %v", err)
	}
	if summaryPayload.TotalBytes != 1900 || summaryPayload.UplinkBytes != 700 || summaryPayload.DownlinkBytes != 1200 {
		t.Fatalf("unexpected summary totals: %+v", summaryPayload)
	}
	if summaryPayload.LastBucketAt == nil || !summaryPayload.LastBucketAt.Equal(now.Add(-15*time.Minute)) {
		t.Fatalf("expected lastBucketAt=%v, got %v", now.Add(-15*time.Minute), summaryPayload.LastBucketAt)
	}
	if summaryPayload.PoolBreakdown["VIP-Edge-Pool"].TotalBytes != 1900 {
		t.Fatalf("unexpected pool breakdown: %+v", summaryPayload.PoolBreakdown)
	}

	// 3. ?raw=true preserves all 6 uncompacted rows.
	rawReq := httptest.NewRequest(http.MethodGet, "/api/account/usage/buckets?raw=true", nil)
	rawReq.Header.Set("Authorization", "Bearer "+sessionToken)
	rawRec := httptest.NewRecorder()
	router.ServeHTTP(rawRec, rawReq)
	if rawRec.Code != http.StatusOK {
		t.Fatalf("raw buckets status=%d body=%s", rawRec.Code, rawRec.Body.String())
	}
	var rawPayload struct {
		Buckets []store.TrafficMinuteBucket `json:"buckets"`
	}
	if err := json.Unmarshal(rawRec.Body.Bytes(), &rawPayload); err != nil {
		t.Fatalf("decode raw buckets: %v", err)
	}
	if len(rawPayload.Buckets) != 6 {
		t.Fatalf("expected 6 raw buckets, got %d", len(rawPayload.Buckets))
	}
}
