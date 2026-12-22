package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"golang.org/x/crypto/bcrypt"

	"account/internal/store"
)

const opsTestPassword = "scrubbed"

// opsHarness wires a router with an admin session plus one ordinary target
// account, which is the shape every ops endpoint is exercised against.
func opsHarness(t *testing.T) (*gin.Engine, store.Store, string, *store.User) {
	t.Helper()
	gin.SetMode(gin.TestMode)

	router := gin.New()
	st := store.NewMemoryStore()
	RegisterRoutes(router, WithStore(st), WithEmailVerification(false))

	hashed, err := bcrypt.GenerateFromPassword([]byte(opsTestPassword), bcrypt.DefaultCost)
	if err != nil {
		t.Fatalf("hash password: %v", err)
	}

	admin := &store.User{
		ID: "admin-1", Name: "administrator", Email: "admin@example.com",
		PasswordHash: string(hashed), EmailVerified: true, Role: store.RoleAdmin,
	}
	if err := st.CreateUser(context.Background(), admin); err != nil {
		t.Fatalf("seed admin: %v", err)
	}
	target := &store.User{
		ID: "user-1", Name: "target", Email: "target@example.com",
		PasswordHash: string(hashed), EmailVerified: true, Role: store.RoleUser,
	}
	if err := st.CreateUser(context.Background(), target); err != nil {
		t.Fatalf("seed target: %v", err)
	}

	body, _ := json.Marshal(map[string]string{"identifier": admin.Email, "password": opsTestPassword})
	req := httptest.NewRequest(http.MethodPost, "/api/auth/login", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("admin login: %d %s", rec.Code, rec.Body.String())
	}
	token := decodeResponse(t, rec).Token
	if token == "" {
		t.Fatal("expected a session token")
	}
	return router, st, token, target
}

func opsPost(t *testing.T, router *gin.Engine, token, path string, payload any) *httptest.ResponseRecorder {
	t.Helper()
	body, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	return rec
}

func opsGet(t *testing.T, router *gin.Engine, token, path string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	return rec
}

func TestOpsCollectionEndpointsReturnCanonicalBillingData(t *testing.T) {
	router, st, token, target := opsHarness(t)
	ctx := context.Background()
	if err := st.UpsertAccountQuotaState(ctx, &store.AccountQuotaState{
		AccountUUID: target.ID, CurrentBalance: -12.5, Arrears: true,
	}); err != nil {
		t.Fatalf("seed quota state: %v", err)
	}
	if err := st.InsertBillingLedgerEntry(ctx, &store.BillingLedgerEntry{
		ID: "negative-balance", AccountUUID: target.ID, EntryType: "traffic_charge",
		AmountDelta: -12.5, BalanceAfter: -12.5,
	}); err != nil {
		t.Fatalf("seed ledger: %v", err)
	}

	overview := opsGet(t, router, token, "/api/auth/admin/billing/overview")
	if overview.Code != http.StatusOK {
		t.Fatalf("overview: expected 200, got %d: %s", overview.Code, overview.Body.String())
	}
	var overviewBody struct {
		ArrearsAmount  float64 `json:"arrearsAmount"`
		PendingActions int     `json:"pendingActions"`
		Trend          []any   `json:"trend"`
	}
	if err := json.Unmarshal(overview.Body.Bytes(), &overviewBody); err != nil {
		t.Fatalf("decode overview: %v", err)
	}
	if overviewBody.ArrearsAmount != 12.5 || overviewBody.PendingActions == 0 || len(overviewBody.Trend) != 7 {
		t.Fatalf("unexpected overview payload: %+v", overviewBody)
	}

	ledger := opsGet(t, router, token, "/api/auth/admin/billing/ledger")
	if ledger.Code != http.StatusOK {
		t.Fatalf("ledger: expected 200, got %d: %s", ledger.Code, ledger.Body.String())
	}
	var ledgerBody struct {
		Items            []map[string]any `json:"items"`
		PendingApprovals []map[string]any `json:"pendingApprovals"`
	}
	if err := json.Unmarshal(ledger.Body.Bytes(), &ledgerBody); err != nil {
		t.Fatalf("decode ledger: %v", err)
	}
	if len(ledgerBody.Items) != 1 || ledgerBody.Items[0]["paymentReference"] != "negative-balance" || len(ledgerBody.PendingApprovals) != 1 {
		t.Fatalf("unexpected ledger payload: %+v", ledgerBody)
	}
}

// Every ops write is answerable later, so a missing reason must be rejected
// before anything changes — not merely discouraged in the UI.
func TestOpsWritesRejectMissingReason(t *testing.T) {
	router, st, token, target := opsHarness(t)

	cases := []struct {
		name    string
		path    string
		payload any
	}{
		{"assign plan", "/api/auth/admin/billing/accounts/user-1/plan",
			map[string]any{"planId": store.BillingPlanFree}},
		{"adjust quota", "/api/auth/admin/billing/accounts/user-1/quota",
			map[string]any{"remainingIncludedQuota": 1024}},
		{"adjust balance", "/api/auth/admin/billing/accounts/user-1/balance",
			map[string]any{"delta": 10.0}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := opsPost(t, router, token, tc.path, tc.payload)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("expected 400 without a reason, got %d: %s", rec.Code, rec.Body.String())
			}
		})
	}

	// Nothing should have been written by any of the rejected calls.
	entries, err := st.ListAuditLogs(context.Background(), store.AuditLogFilter{})
	if err != nil {
		t.Fatalf("list audit: %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("expected no audit entries after rejected writes, got %d", len(entries))
	}
	if state, err := st.GetAccountQuotaState(context.Background(), target.ID); err == nil && state != nil {
		if state.RemainingIncludedQuota != 0 || state.CurrentBalance != 0 {
			t.Fatalf("rejected writes still mutated quota state: %+v", state)
		}
	}
}

func TestOpsAdjustQuotaRecordsAudit(t *testing.T) {
	router, st, token, _ := opsHarness(t)

	rec := opsPost(t, router, token, "/api/auth/admin/billing/accounts/user-1/quota",
		map[string]any{"remainingIncludedQuota": 21474836480, "reason": "goodwill top-up, ticket #1"})
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}

	state, err := st.GetAccountQuotaState(context.Background(), "user-1")
	if err != nil || state == nil {
		t.Fatalf("expected quota state, err=%v", err)
	}
	if state.RemainingIncludedQuota != 21474836480 {
		t.Fatalf("quota not applied, got %d", state.RemainingIncludedQuota)
	}

	entries, err := st.ListAuditLogs(context.Background(),
		store.AuditLogFilter{ActionPrefix: store.AuditActionQuotaAdjust})
	if err != nil {
		t.Fatalf("list audit: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("expected exactly one audit entry, got %d", len(entries))
	}
	entry := entries[0]
	if entry.ActorUUID != "admin-1" {
		t.Fatalf("expected actor admin-1, got %q", entry.ActorUUID)
	}
	if entry.Details["target_uuid"] != "user-1" {
		t.Fatalf("expected target user-1, got %v", entry.Details["target_uuid"])
	}
	if entry.Details["reason"] != "goodwill top-up, ticket #1" {
		t.Fatalf("reason not recorded, got %v", entry.Details["reason"])
	}
	if _, ok := entry.Details["before"]; !ok {
		t.Fatal("audit entry is missing the before value")
	}
	if _, ok := entry.Details["after"]; !ok {
		t.Fatal("audit entry is missing the after value")
	}
}

// Balance must stay equal to the sum of its ledger, otherwise reconciliation
// can no longer explain a difference.
func TestOpsAdjustBalanceWritesLedgerEntry(t *testing.T) {
	router, st, token, _ := opsHarness(t)

	rec := opsPost(t, router, token, "/api/auth/admin/billing/accounts/user-1/balance",
		map[string]any{"delta": 50.0, "reason": "refund for incident #42"})
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}

	state, err := st.GetAccountQuotaState(context.Background(), "user-1")
	if err != nil || state == nil {
		t.Fatalf("expected quota state, err=%v", err)
	}
	if state.CurrentBalance != 50.0 {
		t.Fatalf("expected balance 50, got %v", state.CurrentBalance)
	}

	ledger, err := st.ListBillingLedgerByAccount(context.Background(), "user-1", 10)
	if err != nil {
		t.Fatalf("list ledger: %v", err)
	}
	if len(ledger) != 1 {
		t.Fatalf("expected one ledger entry, got %d", len(ledger))
	}
	if ledger[0].EntryType != "manual_adjustment" {
		t.Fatalf("unexpected entry type %q", ledger[0].EntryType)
	}
	if ledger[0].AmountDelta != 50.0 || ledger[0].BalanceAfter != 50.0 {
		t.Fatalf("ledger does not reconcile with balance: %+v", ledger[0])
	}

	// A second adjustment must accumulate rather than overwrite.
	rec = opsPost(t, router, token, "/api/auth/admin/billing/accounts/user-1/balance",
		map[string]any{"delta": -20.0, "reason": "correcting overcredit"})
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on second adjustment, got %d: %s", rec.Code, rec.Body.String())
	}
	state, _ = st.GetAccountQuotaState(context.Background(), "user-1")
	if state.CurrentBalance != 30.0 {
		t.Fatalf("expected balance 30 after -20, got %v", state.CurrentBalance)
	}
}

// The root account is protected from operator writes the same way role and
// group changes already protect it.
func TestOpsWritesRejectRootTarget(t *testing.T) {
	router, st, token, _ := opsHarness(t)
	root := &store.User{
		ID: "root-1", Name: "root", Email: "root@example.com",
		EmailVerified: true, Role: store.RoleRoot,
	}
	if err := st.CreateUser(context.Background(), root); err != nil {
		t.Fatalf("seed root: %v", err)
	}

	rec := opsPost(t, router, token, "/api/auth/admin/billing/accounts/root-1/balance",
		map[string]any{"delta": 100.0, "reason": "should not be allowed"})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for root target, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestOpsAuditListFiltersByTarget(t *testing.T) {
	router, st, token, _ := opsHarness(t)

	other := &store.User{
		ID: "user-2", Name: "other", Email: "other@example.com",
		EmailVerified: true, Role: store.RoleUser,
	}
	if err := st.CreateUser(context.Background(), other); err != nil {
		t.Fatalf("seed other: %v", err)
	}

	opsPost(t, router, token, "/api/auth/admin/billing/accounts/user-1/quota",
		map[string]any{"remainingIncludedQuota": 100, "reason": "first"})
	opsPost(t, router, token, "/api/auth/admin/billing/accounts/user-2/quota",
		map[string]any{"remainingIncludedQuota": 200, "reason": "second"})

	req := httptest.NewRequest(http.MethodGet, "/api/auth/admin/audit?target=user-2", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}

	var payload struct {
		Entries []store.AuditLog `json:"entries"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(payload.Entries) != 1 {
		t.Fatalf("expected one entry for user-2, got %d", len(payload.Entries))
	}
	if payload.Entries[0].Details["reason"] != "second" {
		t.Fatalf("wrong entry returned: %v", payload.Entries[0].Details)
	}
}

func TestOpsAppIAPAuditLedgerReconciliationAndUsers(t *testing.T) {
	router, st, token, target := opsHarness(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)

	if err := st.UpsertBillingPlan(ctx, &store.BillingPlan{
		PlanID:             "PLUS",
		PackageName:        "plus",
		IncludedQuotaBytes: 30 << 30,
		Active:             true,
		PriceUnit:          "month",
		PriceAmount:        2000,
		PriceCurrency:      "CNY",
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertBillingPlan(ctx, &store.BillingPlan{
		PlanID:              "PRO-MONTHLY-V2",
		PackageName:         "pro",
		IncludedQuotaBytes:  60 << 30,
		HighSpeedQuotaBytes: 30 << 30,
		Active:              true,
		PriceUnit:           "month",
		PriceAmount:         5900,
		PriceCurrency:       "CNY",
	}); err != nil {
		t.Fatal(err)
	}

	// Seed an older expired Stripe subscription + active ungranted Sandbox Apple IAP
	// + paused quota state (matching the live prod issue).
	pStart := now.Add(-10 * 24 * time.Hour)
	pEnd := now.Add(10 * 24 * time.Hour)
	if err := st.UpsertAccountBillingProfile(ctx, &store.AccountBillingProfile{
		AccountUUID:        target.ID,
		PackageName:        "plus",
		IncludedQuotaBytes: 30 << 30,
		PricingRuleVersion: "plan:PLUS",
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertAccountQuotaState(ctx, &store.AccountQuotaState{
		AccountUUID:            target.ID,
		RemainingIncludedQuota: 0,
		ThrottleState:          "normal",
		SuspendState:           "active",
		ProxyAccessState:       "paused",
		PeriodStart:            &pStart,
		PeriodEnd:              &pEnd,
		EffectiveAt:            now.Add(-time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertSubscription(ctx, &store.Subscription{
		UserID:     target.ID,
		Provider:   "stripe",
		Kind:       "subscription",
		PlanID:     "PRO-MONTHLY-V2",
		ExternalID: "sub_expired_1",
		Status:     "active",
		Meta: map[string]any{
			"startsAt":  now.Add(-60 * 24 * time.Hour).Format(time.RFC3339Nano),
			"expiresAt": now.Add(-30 * 24 * time.Hour).Format(time.RFC3339Nano),
		},
	}); err != nil {
		t.Fatal(err)
	}
	appleStart := now.Add(-time.Hour)
	appleEnd := now.Add(23 * time.Hour)
	if err := st.UpsertSubscription(ctx, &store.Subscription{
		UserID:     target.ID,
		Provider:   "apple",
		Kind:       "subscription",
		PlanID:     "PRO-MONTHLY-V2",
		ExternalID: "apple:Sandbox:orig-audit-1",
		Status:     "active",
		Meta: map[string]any{
			"transactionId": "tx-audit-1",
			"productId":     "plus.svc.xconnect.pro.monthly",
			"purchaseDate":  appleStart.Format(time.RFC3339Nano),
			"expiresAt":     appleEnd.Format(time.RFC3339Nano),
		},
	}); err != nil {
		t.Fatal(err)
	}

	// 1. Ledger flags the ungranted active App subscription before reconcile.
	ledgerBefore := opsGet(t, router, token, "/api/auth/admin/billing/ledger")
	if ledgerBefore.Code != http.StatusOK {
		t.Fatalf("ledger before status=%d body=%s", ledgerBefore.Code, ledgerBefore.Body.String())
	}
	if cc := ledgerBefore.Header().Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("expected Cache-Control=no-store on ledger, got %q", cc)
	}
	var beforeBody struct {
		Items            []map[string]any `json:"items"`
		PendingApprovals []map[string]any `json:"pendingApprovals"`
		AppSubscriptions []map[string]any `json:"appSubscriptions"`
	}
	if err := json.Unmarshal(ledgerBefore.Body.Bytes(), &beforeBody); err != nil {
		t.Fatal(err)
	}
	if len(beforeBody.AppSubscriptions) != 1 ||
		beforeBody.AppSubscriptions[0]["auditStatus"] != "exception_ungranted" ||
		beforeBody.AppSubscriptions[0]["environment"] != "Sandbox" ||
		beforeBody.AppSubscriptions[0]["provider"] != "apple" {
		t.Fatalf("expected exception_ungranted sandbox apple sub, got %+v", beforeBody.AppSubscriptions)
	}
	if len(beforeBody.Items) != 1 || beforeBody.Items[0]["exceptionType"] != "App 订阅未放行" || len(beforeBody.PendingApprovals) != 1 {
		t.Fatalf("expected ledger exception and pending approval, got items=%+v approvals=%+v", beforeBody.Items, beforeBody.PendingApprovals)
	}

	// 2. Reconciliation exposes APP-APPLE-SANDBOX without polluting hk/us filters.
	recAll := opsGet(t, router, token, "/api/auth/admin/billing/reconciliation")
	if recAll.Code != http.StatusOK || !strings.Contains(recAll.Body.String(), `"APP-APPLE-SANDBOX"`) {
		t.Fatalf("expected APP-APPLE-SANDBOX in reconciliation all, got %d %s", recAll.Code, recAll.Body.String())
	}
	recHK := opsGet(t, router, token, "/api/auth/admin/billing/reconciliation?stripeProfile=hk")
	if recHK.Code != http.StatusOK || strings.Contains(recHK.Body.String(), `"APP-APPLE-SANDBOX"`) {
		t.Fatalf("expected hk reconciliation free of App Sandbox, got %d %s", recHK.Code, recHK.Body.String())
	}
	recApp := opsGet(t, router, token, "/api/auth/admin/billing/reconciliation?stripeProfile=app")
	if recApp.Code != http.StatusOK || !strings.Contains(recApp.Body.String(), `"APP-APPLE-SANDBOX"`) {
		t.Fatalf("expected app filter to include Apple Sandbox, got %d %s", recApp.Code, recApp.Body.String())
	}

	// Also verify a Production Apple IAP with verified price lands in APP-APPLE-IAP.
	if err := st.UpsertSubscription(ctx, &store.Subscription{
		UserID:     target.ID,
		Provider:   "apple",
		Kind:       "subscription",
		PlanID:     "PLUS",
		ExternalID: "apple:Production:orig-prod-1",
		Status:     "active",
		Meta: map[string]any{
			"transactionId": "tx-prod-1",
			"productId":     "plus.svc.xconnect.plusgo.monthly",
			"environment":   "Production",
			"purchaseDate":  appleStart.Format(time.RFC3339Nano),
			"expiresAt":     appleEnd.Format(time.RFC3339Nano),
			"amountMinor":   int64(299),
			"currency":      "USD",
		},
	}); err != nil {
		t.Fatal(err)
	}
	recProd := opsGet(t, router, token, "/api/auth/admin/billing/reconciliation?stripeProfile=apple")
	if recProd.Code != http.StatusOK || !strings.Contains(recProd.Body.String(), `"APP-APPLE-IAP"`) || strings.Contains(recProd.Body.String(), `"APP-APPLE-SANDBOX"`) {
		t.Fatalf("expected apple filter to contain only APP-APPLE-IAP, got %d %s", recProd.Code, recProd.Body.String())
	}

	// 3. One-click reconcile clears the exception and grants active entitlements.
	reconcileRec := opsPost(t, router, token, "/api/auth/admin/billing/accounts/"+target.ID+"/reconcile-subscriptions", map[string]any{})
	if reconcileRec.Code != http.StatusOK {
		t.Fatalf("reconcile endpoint status=%d body=%s", reconcileRec.Code, reconcileRec.Body.String())
	}
	if cc := reconcileRec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("expected Cache-Control=no-store on reconcile, got %q", cc)
	}
	ledgerAfter := opsGet(t, router, token, "/api/auth/admin/billing/ledger")
	var afterBody struct {
		Items            []map[string]any `json:"items"`
		PendingApprovals []map[string]any `json:"pendingApprovals"`
		AppSubscriptions []map[string]any `json:"appSubscriptions"`
	}
	if err := json.Unmarshal(ledgerAfter.Body.Bytes(), &afterBody); err != nil {
		t.Fatal(err)
	}
	if len(afterBody.Items) != 0 || len(afterBody.PendingApprovals) != 0 {
		t.Fatalf("expected ledger exceptions cleared after reconcile, got items=%+v approvals=%+v", afterBody.Items, afterBody.PendingApprovals)
	}

	// 4. listUsers surfaces active Apple subscription metadata over expired Stripe.
	usersRec := opsGet(t, router, token, "/api/auth/admin/billing/accounts")
	if usersRec.Code != http.StatusOK {
		t.Fatalf("listUsers status=%d body=%s", usersRec.Code, usersRec.Body.String())
	}
	var users []map[string]any
	if err := json.Unmarshal(usersRec.Body.Bytes(), &users); err != nil {
		t.Fatal(err)
	}
	var found map[string]any
	for _, u := range users {
		if u["id"] == target.ID {
			found = u
			break
		}
	}
	if found == nil ||
		found["subscriptionActive"] != true ||
		found["subscriptionProvider"] != "apple" ||
		found["subscriptionPlanId"] != "PRO-MONTHLY-V2" ||
		found["subscriptionEnvironment"] != "Sandbox" ||
		found["subscriptionGranted"] != true ||
		found["subscriptionExpiresAt"] == nil {
		t.Fatalf("unexpected listUsers subscription summary: %+v", found)
	}

	// 5. adminGetBillingAccount exposes granted, environment, and currentPeriodEnd with active sub first.
	detailRec := opsGet(t, router, token, "/api/auth/admin/billing/accounts/"+target.ID)
	if detailRec.Code != http.StatusOK {
		t.Fatalf("adminGetBillingAccount status=%d body=%s", detailRec.Code, detailRec.Body.String())
	}
	var detail struct {
		Subscriptions []map[string]any `json:"subscriptions"`
	}
	if err := json.Unmarshal(detailRec.Body.Bytes(), &detail); err != nil {
		t.Fatal(err)
	}
	if len(detail.Subscriptions) < 2 || detail.Subscriptions[0]["provider"] != "apple" || detail.Subscriptions[0]["currentPeriodEnd"] == nil || detail.Subscriptions[0]["environment"] == "" {
		t.Fatalf("expected active apple sub first with period & env, got %+v", detail.Subscriptions)
	}
}
