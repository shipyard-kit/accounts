package api

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"account/internal/auth"
	"account/internal/store"
)

const testStripeWebhookSecret = "whsec_test_secret"

// billingEventRecorder is implemented by the memory store, standing in for
// the PGMQ billing_events queue in unit tests.
type billingEventRecorder interface {
	BillingEventsForTest() []store.BillingEvent
}

func billingEventTypes(t *testing.T, st store.Store) []string {
	t.Helper()
	recorder, ok := st.(billingEventRecorder)
	if !ok {
		t.Fatalf("store does not record billing events")
	}
	events := recorder.BillingEventsForTest()
	types := make([]string, 0, len(events))
	for _, event := range events {
		types = append(types, event.Type)
	}
	return types
}

func signStripePayloadAt(t *testing.T, payload []byte, timestamp time.Time) string {
	t.Helper()
	timestampValue := fmt.Sprintf("%d", timestamp.Unix())
	mac := hmac.New(sha256.New, []byte(testStripeWebhookSecret))
	_, _ = mac.Write([]byte(timestampValue + "." + string(payload)))
	return fmt.Sprintf("t=%s,v1=%s", timestampValue, hex.EncodeToString(mac.Sum(nil)))
}

func signStripePayload(t *testing.T, payload []byte) string {
	t.Helper()
	return signStripePayloadAt(t, payload, time.Now())
}

func newBillingWebhookHarness(t *testing.T) (*gin.Engine, store.Store, *store.User) {
	t.Helper()
	gin.SetMode(gin.TestMode)

	ctx := context.Background()
	st := store.NewMemoryStore()
	user := &store.User{
		Name:          "Billing User",
		Email:         "billing@example.com",
		EmailVerified: true,
		Role:          store.RoleUser,
		Level:         store.LevelUser,
		Active:        true,
	}
	if err := st.CreateUser(ctx, user); err != nil {
		t.Fatalf("create user: %v", err)
	}

	if err := st.UpsertBillingPlan(ctx, &store.BillingPlan{
		PlanID:             "PRO-M",
		StripePriceID:      "price_pro_month",
		DisplayName:        "Pro Monthly",
		Kind:               "subscription",
		IncludedQuotaBytes: 100 << 30,
		PackageName:        "pro",
		PriceMultipliers:   map[string]float64{"region": 1.5},
		Active:             true,
	}); err != nil {
		t.Fatalf("seed pro plan: %v", err)
	}
	if err := st.UpsertBillingPlan(ctx, &store.BillingPlan{
		PlanID:             store.BillingPlanFree,
		DisplayName:        "Free",
		Kind:               "subscription",
		PackageName:        "default",
		IncludedQuotaBytes: defaultFreeQuotaBytes,
		Active:             true,
	}); err != nil {
		t.Fatalf("seed free plan: %v", err)
	}

	router := gin.New()
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/subscriptions/sub_123" {
			var event stripeEvent
			_ = json.Unmarshal(subscriptionEventPayload("fixture", "customer.subscription.updated", user.ID, "price_pro_month", "active"), &event)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(event.Data.Object)
			return
		}
		if r.Method != http.MethodGet || r.URL.Path != "/invoices/in_settled" {
			http.Error(w, "unexpected Stripe request", 404)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"id":"in_settled","subscription":"sub_123","status":"paid"}`)
	}))
	t.Cleanup(provider.Close)
	RegisterRoutes(
		router,
		WithStore(st),
		WithStripeConfig(StripeConfig{SecretKey: "sk_test_x", WebhookSecret: testStripeWebhookSecret}),
		func(h *handler) { h.stripe.apiBaseURL = provider.URL; h.stripe.httpClient = provider.Client() },
	)
	return router, st, user
}

func postStripeEvent(t *testing.T, router *gin.Engine, payload []byte) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/billing/stripe/webhook", bytes.NewReader(payload))
	req.Header.Set("Stripe-Signature", signStripePayload(t, payload))
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	return rec
}

func subscriptionEventPayload(eventID, eventType, userID, priceID, status string) []byte {
	return []byte(fmt.Sprintf(`{
		"id": %q,
		"type": %q,
		"livemode": false,
		"data": {"object": {
			"id": "sub_123",
			"status": %q,
			"customer": "cus_123",
			"latest_invoice": "in_settled",
			"metadata": {"user_id": %q, "plan_id": "PRO-M"},
			"current_period_start": 1750000000,
			"current_period_end": 1752600000,
			"items": {"data": [{"price": {"id": %q}}]}
		}}
	}`, eventID, eventType, status, userID, priceID))
}

func TestStripeSubscriptionCreatedSyncsEntitlementsAndDedups(t *testing.T) {
	router, st, user := newBillingWebhookHarness(t)
	ctx := context.Background()

	// Live trial that must be superseded by the paid subscription.
	if err := st.UpsertSubscription(ctx, &store.Subscription{
		UserID: user.ID, Provider: "trial", Kind: "trial", PlanID: store.BillingPlanTrial7D,
		ExternalID: "trial-" + user.ID, Status: "active",
	}); err != nil {
		t.Fatalf("seed trial: %v", err)
	}

	payload := subscriptionEventPayload("evt_1", "customer.subscription.created", user.ID, "price_pro_month", "active")
	if rec := postStripeEvent(t, router, payload); rec.Code != http.StatusOK {
		t.Fatalf("webhook failed: %d %s", rec.Code, rec.Body.String())
	}

	profile, err := st.GetAccountBillingProfile(ctx, user.ID)
	if err != nil || profile == nil {
		t.Fatalf("expected billing profile, err=%v", err)
	}
	if profile.PackageName != "pro" || profile.IncludedQuotaBytes != 100<<30 {
		t.Fatalf("unexpected profile: %+v", profile)
	}
	if profile.RegionMultiplier != 1.5 || profile.LineMultiplier != 1.0 {
		t.Fatalf("unexpected multipliers: %+v", profile)
	}
	if profile.PricingRuleVersion != "plan:PRO-M" {
		t.Fatalf("unexpected pricing rule version %q", profile.PricingRuleVersion)
	}

	quota, err := st.GetAccountQuotaState(ctx, user.ID)
	if err != nil || quota == nil {
		t.Fatalf("expected quota state, err=%v", err)
	}
	if quota.RemainingIncludedQuota != 100<<30 || quota.Arrears || quota.SuspendState != "active" {
		t.Fatalf("unexpected quota state: %+v", quota)
	}
	expectedStart := time.Unix(1750000000, 0).UTC()
	expectedEnd := time.Unix(1752600000, 0).UTC()
	if quota.PeriodStart == nil || !quota.PeriodStart.Equal(expectedStart) {
		t.Fatalf("expected quota period start %v, got %v", expectedStart, quota.PeriodStart)
	}
	if quota.PeriodEnd == nil || !quota.PeriodEnd.Equal(expectedEnd) {
		t.Fatalf("expected quota period end %v, got %v", expectedEnd, quota.PeriodEnd)
	}

	subs, err := st.ListSubscriptionsByUser(ctx, user.ID)
	if err != nil {
		t.Fatalf("list subscriptions: %v", err)
	}
	trialSuperseded := false
	for _, sub := range subs {
		if sub.Kind == "trial" && sub.Status == "superseded" {
			trialSuperseded = true
		}
	}
	if !trialSuperseded {
		t.Fatalf("expected trial to be superseded, got %+v", subs)
	}

	// Replay the exact event: acknowledged as duplicate, no side effects.
	profile.PackageName = "tampered"
	if err := st.UpsertAccountBillingProfile(ctx, profile); err != nil {
		t.Fatalf("tamper profile: %v", err)
	}
	eventsBefore := billingEventTypes(t, st)
	foundActivated := false
	for _, typ := range eventsBefore {
		if typ == "subscription_activated" {
			foundActivated = true
		}
	}
	if !foundActivated {
		t.Fatalf("expected subscription_activated billing event, got %v", eventsBefore)
	}

	rec := postStripeEvent(t, router, payload)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"duplicate":true`) {
		t.Fatalf("expected duplicate ack, got %d %s", rec.Code, rec.Body.String())
	}
	if after := billingEventTypes(t, st); len(after) != len(eventsBefore) {
		t.Fatalf("replay published extra billing events: before=%v after=%v", eventsBefore, after)
	}
	after, err := st.GetAccountBillingProfile(ctx, user.ID)
	if err != nil {
		t.Fatalf("reload profile: %v", err)
	}
	if after.PackageName != "tampered" {
		t.Fatalf("replayed event mutated state: %+v", after)
	}
}

func TestSubscriptionPeriodFallsBackForInvalidStripeBounds(t *testing.T) {
	now := time.Now().UTC()
	start, end := naturalMonthPeriod(now)
	gotStart, gotEnd := subscriptionPeriod(&stripeSubscription{
		CurrentPeriodStart: 200,
		CurrentPeriodEnd:   100,
	})
	if !gotStart.Equal(start) || !gotEnd.Equal(end) {
		t.Fatalf("expected natural month fallback %v..%v, got %v..%v", start, end, gotStart, gotEnd)
	}
}

func TestStripeWebhookRejectsSignaturesOutsideTimestampTolerance(t *testing.T) {
	client := newStripeClient(StripeConfig{
		SecretKey:     "sk_test_x",
		WebhookSecret: testStripeWebhookSecret,
	})
	payload := []byte(`{"id":"evt_timestamp"}`)

	for _, timestamp := range []time.Time{
		time.Now().Add(-stripeWebhookTimestampTolerance - time.Second),
		time.Now().Add(stripeWebhookTimestampTolerance + time.Second),
	} {
		if client.verifyWebhook(payload, signStripePayloadAt(t, payload, timestamp)) {
			t.Fatalf("expected signature at %v to be rejected", timestamp)
		}
	}
}

func TestCheckoutCompletedWithoutCatalogMetadataDoesNotCreditBalance(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	user := &store.User{
		Name: "Reference User", Email: "reference@example.com", EmailVerified: true,
		Role: store.RoleUser, Level: store.LevelUser, Active: true,
	}
	if err := st.CreateUser(ctx, user); err != nil {
		t.Fatalf("create user: %v", err)
	}
	stripe := newStripeClient(StripeConfig{SecretKey: "sk_test_x", WebhookSecret: testStripeWebhookSecret})
	clientReferenceID, err := stripe.signedClientReferenceID(user.ID)
	if err != nil {
		t.Fatalf("sign client reference: %v", err)
	}
	h := &handler{store: st, stripe: stripe}
	event := stripeEvent{
		ID:   "evt_client_reference",
		Type: "checkout.session.completed",
		Data: struct {
			Object json.RawMessage `json:"object"`
		}{Object: json.RawMessage(fmt.Sprintf(`{
			"id":"cs_test_reference",
			"client_reference_id":%q,
			"payment_intent":"pi_reference",
			"payment_status":"paid",
			"amount_total":1234,
			"currency":"usd",
			"metadata":{}
		}`, clientReferenceID))},
	}

	if err := h.handleStripeEvent(ctx, event); err != nil {
		t.Fatalf("handle checkout event: %v", err)
	}
	quota, err := st.GetAccountQuotaState(ctx, user.ID)
	if !errors.Is(err, store.ErrUserNotFound) || quota != nil {
		t.Fatalf("metadata-free checkout must not credit a balance, err=%v state=%+v", err, quota)
	}
}

func TestResetQuotaForPlanStoresExplicitPeriodBounds(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	h := &handler{store: st}
	start := time.Date(2026, time.August, 1, 0, 0, 0, 0, time.FixedZone("CST", 8*60*60))
	end := start.AddDate(0, 1, 0)
	plan := &store.BillingPlan{PlanID: "PRO-M", IncludedQuotaBytes: 42, PackageName: "pro"}

	if err := h.resetQuotaForPlan(ctx, "user-1", plan, start, end); err != nil {
		t.Fatalf("reset quota: %v", err)
	}
	quota, err := st.GetAccountQuotaState(ctx, "user-1")
	if err != nil {
		t.Fatalf("load quota: %v", err)
	}
	if quota.PeriodStart == nil || !quota.PeriodStart.Equal(start.UTC()) {
		t.Fatalf("unexpected period start: %v", quota.PeriodStart)
	}
	if quota.PeriodEnd == nil || !quota.PeriodEnd.Equal(end.UTC()) {
		t.Fatalf("unexpected period end: %v", quota.PeriodEnd)
	}
}

func TestStripeSubscriptionDeletedPausesNonWhitelistAccount(t *testing.T) {
	router, st, user := newBillingWebhookHarness(t)
	ctx := context.Background()

	created := subscriptionEventPayload("evt_create", "customer.subscription.created", user.ID, "price_pro_month", "active")
	if rec := postStripeEvent(t, router, created); rec.Code != http.StatusOK {
		t.Fatalf("create webhook failed: %d %s", rec.Code, rec.Body.String())
	}

	deleted := subscriptionEventPayload("evt_delete", "customer.subscription.deleted", user.ID, "price_pro_month", "canceled")
	if rec := postStripeEvent(t, router, deleted); rec.Code != http.StatusOK {
		t.Fatalf("delete webhook failed: %d %s", rec.Code, rec.Body.String())
	}

	profile, err := st.GetAccountBillingProfile(ctx, user.ID)
	if err != nil {
		t.Fatalf("load profile: %v", err)
	}
	if profile.PackageName != "paused" || profile.IncludedQuotaBytes != 0 || profile.PricingRuleVersion != "plan:"+store.BillingPlanPaused {
		t.Fatalf("expected paused profile on subscription end, got %+v", profile)
	}
	quota, err := st.GetAccountQuotaState(ctx, user.ID)
	if err != nil {
		t.Fatalf("load quota: %v", err)
	}
	if quota.RemainingIncludedQuota != 0 || quota.ProxyAccessState != "paused" || quota.SuspendState == "suspended" {
		t.Fatalf("expected paused traffic with console login active, got %+v", quota)
	}
}

func TestMarkArrearsAndQuotaReset(t *testing.T) {
	gin.SetMode(gin.TestMode)
	ctx := context.Background()
	st := store.NewMemoryStore()
	h := &handler{store: st}

	if err := h.markAccountArrears(ctx, "user-1"); err != nil {
		t.Fatalf("mark arrears: %v", err)
	}
	quota, err := st.GetAccountQuotaState(ctx, "user-1")
	if err != nil || !quota.Arrears {
		t.Fatalf("expected arrears flag, err=%v state=%+v", err, quota)
	}

	plan := &store.BillingPlan{PlanID: "PRO-M", IncludedQuotaBytes: 42, PackageName: "pro"}
	if err := h.resetQuotaForPlan(ctx, "user-1", plan); err != nil {
		t.Fatalf("reset quota: %v", err)
	}
	quota, err = st.GetAccountQuotaState(ctx, "user-1")
	if err != nil {
		t.Fatalf("load quota: %v", err)
	}
	if quota.Arrears || quota.RemainingIncludedQuota != 42 || quota.ThrottleState != "normal" || quota.SuspendState != "active" {
		t.Fatalf("unexpected quota after reset: %+v", quota)
	}
}

func TestValidCheckoutPricePrefersCatalog(t *testing.T) {
	gin.SetMode(gin.TestMode)
	ctx := context.Background()
	st := store.NewMemoryStore()
	h := &handler{
		store:  st,
		stripe: newStripeClient(StripeConfig{SecretKey: "sk_test_x", AllowedPriceIDs: []string{"price_env_only"}}),
	}

	// Bootstrap mode: empty catalog falls back to the env allowlist.
	if !h.validCheckoutPrice(ctx, "price_env_only") {
		t.Fatalf("expected env allowlist fallback to accept price_env_only")
	}
	if h.validCheckoutPrice(ctx, "price_unknown") {
		t.Fatalf("expected env allowlist to reject unknown price")
	}

	if err := st.UpsertBillingPlan(ctx, &store.BillingPlan{
		PlanID: "PRO-M", StripePriceID: "price_catalog", Kind: "subscription", Active: true,
	}); err != nil {
		t.Fatalf("seed plan: %v", err)
	}
	if !h.validCheckoutPrice(ctx, "price_catalog") {
		t.Fatalf("expected catalog price to be purchasable")
	}
	// Catalog now authoritative: env-only price is no longer purchasable.
	if h.validCheckoutPrice(ctx, "price_env_only") {
		t.Fatalf("expected catalog to override env allowlist")
	}

	if err := st.UpsertBillingPlan(ctx, &store.BillingPlan{
		PlanID: "PRO-M", StripePriceID: "price_catalog", Kind: "subscription", Active: false,
	}); err != nil {
		t.Fatalf("deactivate plan: %v", err)
	}
	if h.validCheckoutPrice(ctx, "price_catalog") {
		t.Fatalf("expected inactive plan price to be rejected")
	}
}

func TestValidateCheckoutPlanBindsPriceAndModeToCatalog(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	h := &handler{
		store:  st,
		stripe: newStripeClient(StripeConfig{SecretKey: "sk_test_x", AllowedPriceIDs: []string{"price_legacy"}}),
	}
	if err := st.UpsertBillingPlan(ctx, &store.BillingPlan{
		PlanID: "CUSTOM-AI-CONSULT-2026", StripePriceID: "price_service", Kind: "service", PackageName: "custom", PriceAmount: 10000, PriceCurrency: "CNY", PriceUnit: "once", Active: true,
	}); err != nil {
		t.Fatalf("seed service plan: %v", err)
	}
	if err := st.UpsertBillingPlan(ctx, &store.BillingPlan{
		PlanID: "PRO-M", StripePriceID: "price_monthly", Kind: "subscription", PackageName: "pro", PriceUnit: "month", Active: true,
	}); err != nil {
		t.Fatalf("seed subscription plan: %v", err)
	}

	cases := []struct {
		name string
		req  stripeCheckoutRequest
		want bool
	}{
		{"one-time service payment", stripeCheckoutRequest{PlanID: "CUSTOM-AI-CONSULT-2026", StripePriceID: "price_service", Mode: "payment"}, true},
		{"subscription", stripeCheckoutRequest{PlanID: "PRO-M", StripePriceID: "price_monthly", Mode: "subscription"}, true},
		{"service cannot use subscription mode", stripeCheckoutRequest{PlanID: "CUSTOM-AI-CONSULT-2026", StripePriceID: "price_service", Mode: "subscription"}, false},
		{"subscription cannot use payment mode", stripeCheckoutRequest{PlanID: "PRO-M", StripePriceID: "price_monthly", Mode: "payment"}, false},
		{"plan price mismatch", stripeCheckoutRequest{PlanID: "PRO-M", StripePriceID: "price_service", Mode: "subscription"}, false},
		{"unknown plan rejected once catalog exists", stripeCheckoutRequest{PlanID: "unknown", StripePriceID: "price_legacy", Mode: "subscription"}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := h.validateCheckoutPlan(ctx, tc.req); got != tc.want {
				t.Fatalf("validateCheckoutPlan(%+v) = %v, want %v", tc.req, got, tc.want)
			}
		})
	}
}

func TestPublicAndAdminBillingPlanEndpoints(t *testing.T) {
	gin.SetMode(gin.TestMode)
	ctx := context.Background()
	st := store.NewMemoryStore()

	admin := &store.User{
		Name: "Admin", Email: "admin@example.com", EmailVerified: true,
		Role: store.RoleAdmin, Level: store.LevelAdmin, Active: true,
		Permissions: []string{permissionAdminSettingsRead, permissionAdminSettingsWrite},
	}
	if err := st.CreateUser(ctx, admin); err != nil {
		t.Fatalf("create admin: %v", err)
	}
	adminToken := "admin-session"
	if err := st.CreateSession(ctx, adminToken, admin.ID, time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("create session: %v", err)
	}

	router := gin.New()
	RegisterRoutes(router, WithStore(st))

	// Admin upsert.
	body := `{"displayName":"Pro Monthly","kind":"subscription","includedQuotaBytes":1024,"packageName":"pro","stripePriceId":"price_x","priceAmount":2000,"priceCurrency":"cny","priceUnit":"month","active":true,"sortOrder":5,"reason":"initial catalog publish"}`
	req := httptest.NewRequest(http.MethodPut, "/api/auth/admin/billing/plans/pro-m", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+adminToken)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("admin upsert failed: %d %s", rec.Code, rec.Body.String())
	}
	plan, err := st.GetBillingPlan(ctx, "PRO-M")
	if err != nil {
		t.Fatalf("load published plan: %v", err)
	}
	if plan.PriceAmount != 2000 || plan.PriceCurrency != "CNY" || plan.PriceUnit != "month" {
		t.Fatalf("published price was not normalized: %+v", plan)
	}

	// The existing operator UI does not submit price fields. A legacy plan edit
	// must preserve the published price instead of clearing it.
	legacyEdit := httptest.NewRequest(http.MethodPut, "/api/auth/admin/billing/plans/pro-m", strings.NewReader(`{"displayName":"Pro Monthly v2","kind":"subscription","includedQuotaBytes":1024,"packageName":"pro","stripePriceId":"price_x","active":true,"sortOrder":5,"reason":"rename only"}`))
	legacyEdit.Header.Set("Content-Type", "application/json")
	legacyEdit.Header.Set("Authorization", "Bearer "+adminToken)
	legacyRec := httptest.NewRecorder()
	router.ServeHTTP(legacyRec, legacyEdit)
	if legacyRec.Code != http.StatusOK {
		t.Fatalf("legacy plan edit failed: %d %s", legacyRec.Code, legacyRec.Body.String())
	}
	plan, err = st.GetBillingPlan(ctx, "PRO-M")
	if err != nil {
		t.Fatalf("reload published plan: %v", err)
	}
	if plan.PriceAmount != 2000 || plan.PriceCurrency != "CNY" || plan.PriceUnit != "month" {
		t.Fatalf("legacy plan edit cleared published price: %+v", plan)
	}

	// Inactive plan must not appear publicly.
	if err := st.UpsertBillingPlan(ctx, &store.BillingPlan{PlanID: "HIDDEN", Kind: "subscription", Active: false}); err != nil {
		t.Fatalf("seed hidden plan: %v", err)
	}

	pubReq := httptest.NewRequest(http.MethodGet, "/api/billing/plans", nil)
	pubRec := httptest.NewRecorder()
	router.ServeHTTP(pubRec, pubReq)
	if pubRec.Code != http.StatusOK {
		t.Fatalf("public listing failed: %d %s", pubRec.Code, pubRec.Body.String())
	}
	var pub struct {
		Plans []billingPlanPayload `json:"plans"`
	}
	if err := json.Unmarshal(pubRec.Body.Bytes(), &pub); err != nil {
		t.Fatalf("decode public plans: %v", err)
	}
	if len(pub.Plans) != 1 || pub.Plans[0].PlanID != "PRO-M" {
		t.Fatalf("unexpected public plans: %+v", pub.Plans)
	}
	if pub.Plans[0].PriceAmount != 2000 ||
		pub.Plans[0].PriceCurrency != "CNY" ||
		pub.Plans[0].PriceUnit != "month" {
		t.Fatalf("public plan omitted published price: %+v", pub.Plans[0])
	}

	// Invalid kind rejected.
	badReq := httptest.NewRequest(http.MethodPut, "/api/auth/admin/billing/plans/bad", strings.NewReader(`{"kind":"nonsense","reason":"test invalid kind"}`))
	badReq.Header.Set("Content-Type", "application/json")
	badReq.Header.Set("Authorization", "Bearer "+adminToken)
	badRec := httptest.NewRecorder()
	router.ServeHTTP(badRec, badReq)
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("expected invalid kind rejection, got %d", badRec.Code)
	}

	// Delete.
	delReq := httptest.NewRequest(http.MethodDelete, "/api/auth/admin/billing/plans/pro-m?reason=retiring%20legacy%20plan", nil)
	delReq.Header.Set("Authorization", "Bearer "+adminToken)
	delRec := httptest.NewRecorder()
	router.ServeHTTP(delRec, delReq)
	if delRec.Code != http.StatusOK {
		t.Fatalf("admin delete failed: %d %s", delRec.Code, delRec.Body.String())
	}

	// Price and packaging writes must carry a reason at the API boundary.
	missingReasonReq := httptest.NewRequest(http.MethodPut, "/api/auth/admin/billing/plans/no-reason", strings.NewReader(`{"kind":"subscription"}`))
	missingReasonReq.Header.Set("Content-Type", "application/json")
	missingReasonReq.Header.Set("Authorization", "Bearer "+adminToken)
	missingReasonRec := httptest.NewRecorder()
	router.ServeHTTP(missingReasonRec, missingReasonReq)
	if missingReasonRec.Code != http.StatusBadRequest {
		t.Fatalf("expected missing plan reason rejection, got %d", missingReasonRec.Code)
	}

	missingDeleteReasonReq := httptest.NewRequest(http.MethodDelete, "/api/auth/admin/billing/plans/no-reason", nil)
	missingDeleteReasonReq.Header.Set("Authorization", "Bearer "+adminToken)
	missingDeleteReasonRec := httptest.NewRecorder()
	router.ServeHTTP(missingDeleteReasonRec, missingDeleteReasonReq)
	if missingDeleteReasonRec.Code != http.StatusBadRequest {
		t.Fatalf("expected missing delete reason rejection, got %d", missingDeleteReasonRec.Code)
	}

	// Unauthenticated admin access rejected.
	anonReq := httptest.NewRequest(http.MethodGet, "/api/auth/admin/billing/plans", nil)
	anonRec := httptest.NewRecorder()
	router.ServeHTTP(anonRec, anonReq)
	if anonRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for anonymous admin listing, got %d", anonRec.Code)
	}
}

// TestOAuthProviderVerifiedEmailStartsFree asserts that verified OAuth signup
// does not silently provision a trial; the account starts on the FREE funnel
// and can explicitly choose a paid Pro plan later.
func TestOAuthProviderVerifiedEmailStartsFree(t *testing.T) {
	gin.SetMode(gin.TestMode)
	t.Setenv("XWORKMATE_SHARED_TENANT_DOMAIN", "console.svc.plus")
	ctx := context.Background()

	memStore := store.NewMemoryStore()
	if err := memStore.UpsertBillingPlan(ctx, &store.BillingPlan{
		PlanID: store.BillingPlanFree, DisplayName: "Free", Kind: "subscription",
		PackageName: "free", IncludedQuotaBytes: 3 * 1024 * 1024 * 1024, Active: true,
	}); err != nil {
		t.Fatalf("seed Free plan: %v", err)
	}

	router := gin.New()
	mail := &testEmailSender{}
	RegisterRoutes(
		router,
		WithStore(memStore),
		WithEmailSender(mail),
		WithOAuthProviders(map[string]auth.OAuthProvider{
			"github": &stubOAuthProvider{profile: &auth.OAuthUserProfile{
				ID:       "oauth-trial-1",
				Email:    "trial-oauth@example.com",
				Name:     "Trial User",
				Verified: true,
			}},
		}),
		WithOAuthFrontendURL("https://console.svc.plus"),
	)

	req := startOAuthCallbackRequest(t, router, "github", "test-code", nil, "")
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusTemporaryRedirect {
		t.Fatalf("oauth callback failed: %d %s", rec.Code, rec.Body.String())
	}

	location, err := url.Parse(rec.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	pending := postOAuthExchange(t, router, map[string]string{"exchange_code": location.Query().Get("exchange_code")}, "", 200)
	enrollment := pending["enrollmentToken"].(string)
	postOAuthExchange(t, router, map[string]string{"action": "send_email", "enrollment_token": enrollment}, "", 200)
	msg, found := mail.last()
	if !found {
		t.Fatal("expected verification email")
	}
	postOAuthExchange(t, router, map[string]string{"action": "confirm_email", "enrollment_token": enrollment, "code": extractVerificationCodeFromMessage(t, msg)}, "", 200)

	user, err := memStore.GetUserByEmail(ctx, "trial-oauth@example.com")
	if err != nil {
		t.Fatalf("load user: %v", err)
	}
	if !user.EmailVerified {
		t.Fatal("a provider-verified OAuth email must count as verified")
	}
	profile, err := memStore.GetAccountBillingProfile(ctx, user.ID)
	if err != nil || profile.PackageName != "trial" || profile.IncludedQuotaBytes != store.DefaultOneTimeTrialQuotaBytes || profile.PricingRuleVersion != "plan:"+store.BillingPlanTrialOnce5GB {
		t.Fatalf("new OAuth account must receive 5GiB one-time trial: profile=%+v err=%v", profile, err)
	}
	quota, err := memStore.GetAccountQuotaState(ctx, user.ID)
	if err != nil || quota.RemainingIncludedQuota != store.DefaultOneTimeTrialQuotaBytes || quota.PeriodEnd == nil || !quota.PeriodEnd.Equal(quota.PeriodStart.Add(store.SandboxTrialDuration)) {
		t.Fatalf("new OAuth account trial quota mismatch: quota=%+v err=%v", quota, err)
	}

	subs, err := memStore.ListSubscriptionsByUser(ctx, user.ID)
	if err != nil {
		t.Fatalf("list subscriptions: %v", err)
	}
	if len(subs) != 0 {
		t.Fatalf("expected no trial subscription at signup, got %+v", subs)
	}

	req = startOAuthCallbackRequest(t, router, "github", "test-code", nil, "")
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusTemporaryRedirect {
		t.Fatalf("second oauth callback failed: %d %s", rec.Code, rec.Body.String())
	}
	subs, err = memStore.ListSubscriptionsByUser(ctx, user.ID)
	if err != nil || len(subs) != 0 {
		t.Fatalf("repeat OAuth login must not create a trial, err=%v subscriptions=%+v", err, subs)
	}
	profileAfterLogin, err := memStore.GetAccountBillingProfile(ctx, user.ID)
	if err != nil || profileAfterLogin.IncludedQuotaBytes != store.DefaultOneTimeTrialQuotaBytes || profileAfterLogin.PackageName != "trial" {
		t.Fatalf("repeat OAuth login must preserve the existing 5GiB trial assignment, profile=%+v err=%v", profileAfterLogin, err)
	}
}
