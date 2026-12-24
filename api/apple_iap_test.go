package api

import (
	"account/internal/store"
	"context"
	"encoding/json"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestAppleRoutes(t *testing.T) {
	st := store.NewMemoryStore()
	u := seedActiveUser(t, st, "Apple", "apple@example.com", uuid.NewString())
	if err := st.CreateSession(context.Background(), "session", u.ID, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	r := gin.New()
	RegisterRoutes(r, WithStore(st))
	for _, tc := range []struct {
		method, path, token string
		code                int
	}{
		{"GET", "catalog", "", 401}, {"POST", "sync", "", 401}, {"GET", "catalog", "session", 200}, {"POST", "sync", "session", 400},
	} {
		req := httptest.NewRequest(tc.method, "/api/account/apple/"+tc.path, strings.NewReader(`{"signedTransactionInfo":"bad"}`))
		if tc.token != "" {
			req.Header.Set("Authorization", "Bearer "+tc.token)
		}
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		if w.Code != tc.code {
			t.Fatalf("%s %d %s", tc.path, w.Code, w.Body.String())
		}
		if w.Code == 200 {
			var out struct {
				AppAccountToken string
				Products        []struct{ ProductID, PlanID string }
			}
			if json.Unmarshal(w.Body.Bytes(), &out) != nil || out.AppAccountToken != u.ID || uuid.Validate(out.AppAccountToken) != nil || len(out.Products) != 3 {
				t.Fatal(w.Body.String())
			}
			for i, p := range out.Products {
				if p.PlanID != []string{"PLUS", "PLUS-MONTHLY-2026", "PRO-MONTHLY-V2"}[i] || p.ProductID != appleProducts[i].ProductID {
					t.Fatal(p)
				}
			}
		}
	}
}

func TestAppleEntitlement(t *testing.T) {
	for _, mode := range []string{"expire", "refund", "stripe"} {
		t.Run(mode, func(t *testing.T) {
			ctx := context.Background()
			st := store.NewMemoryStore()
			h := &handler{store: st}
			u := seedActiveUser(t, st, "Apple", "apple@example.com", uuid.NewString())
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			must(st.UpsertBillingPlan(ctx, &store.BillingPlan{PlanID: "PLUS", PackageName: "plus", IncludedQuotaBytes: 100, Active: true}))
			now := time.Now().UTC().Truncate(time.Millisecond)
			end := now.Add(24 * time.Hour)
			tx := appleTransaction{TransactionID: "1", OriginalTransactionID: "1", ProductID: appleProducts[0].ProductID, Environment: "Production", PurchaseDate: now.Add(-time.Minute).UnixMilli(), ExpiresDate: end.UnixMilli(), SignedDate: now.UnixMilli(), AppAccountToken: uuid.NewString()}
			if h.syncAppleTransaction(ctx, u, tx) != errAppleClaim {
				t.Fatal("account mismatch")
			}
			tx.AppAccountToken = u.ID
			if mode == "stripe" {
				must(st.UpsertSubscription(ctx, &store.Subscription{UserID: u.ID, Provider: "stripe", Kind: "subscription", ExternalID: "website", Status: "active", Meta: map[string]any{"expiresAt": now.Add(time.Hour).Format(time.RFC3339)}}))
				must(h.syncAppleTransaction(ctx, u, tx))
				if q, _ := st.GetAccountQuotaState(ctx, u.ID); q != nil && q.RemainingIncludedQuota == 100 {
					t.Fatal("overrode website")
				}
				must(h.reconcileSubscriptionAccessAt(ctx, u, now.Add(2*time.Hour)))
			} else {
				must(h.syncAppleTransaction(ctx, u, tx))
			}
			q, err := st.GetAccountQuotaState(ctx, u.ID)
			must(err)
			if q == nil || q.RemainingIncludedQuota != 100 || q.PeriodStart.UnixMilli() != tx.PurchaseDate || !q.PeriodEnd.Equal(end) {
				t.Fatalf("grant %+v", q)
			}
			if mode == "stripe" {
				return
			}
			q.RemainingIncludedQuota = 9
			must(st.UpsertAccountQuotaState(ctx, q))
			must(h.syncAppleTransaction(ctx, u, tx))
			tx.SignedDate++
			must(h.syncAppleTransaction(ctx, u, tx))
			q, err = st.GetAccountQuotaState(ctx, u.ID)
			must(err)
			if q.RemainingIncludedQuota != 9 {
				t.Fatal("refilled on replay")
			}
			if mode == "refund" {
				old := tx
				tx.SignedDate++
				tx.RevocationDate = tx.SignedDate
				must(h.syncAppleTransaction(ctx, u, tx))
				must(h.syncAppleTransaction(ctx, u, old))
			} else {
				old := tx
				tx.TransactionID = "2"
				tx.PurchaseDate = now.UnixMilli()
				tx.SignedDate++
				tx.ExpiresDate = end.Add(24 * time.Hour).UnixMilli()
				must(h.syncAppleTransaction(ctx, u, tx))
				old.SignedDate += 2
				old.RevocationDate = old.SignedDate
				must(h.syncAppleTransaction(ctx, u, old))
				q, err = st.GetAccountQuotaState(ctx, u.ID)
				must(err)
				if q.RemainingIncludedQuota != 100 || q.PeriodEnd.UnixMilli() != tx.ExpiresDate {
					t.Fatal("renewal lost")
				}
				must(h.reconcileSubscriptionAccessAt(ctx, u, time.UnixMilli(tx.ExpiresDate)))
			}
			rows, err := st.ListSubscriptionsByUser(ctx, u.ID)
			must(err)
			if len(rows) != 1 || rows[0].Status == "active" || rows[0].Meta["granted"] == true {
				t.Fatal(rows)
			}
			q, err = st.GetAccountQuotaState(ctx, u.ID)
			must(err)
			if q.ProxyAccessState == "active" {
				t.Fatalf("still active %+v", q)
			}
		})
	}
}

func TestAppleExactPeriodAndStripeProtection(t *testing.T) {
	for _, env := range []string{"Sandbox", "Production"} {
		t.Run(env, func(t *testing.T) {
			ctx := context.Background()
			st := store.NewMemoryStore()
			h := &handler{store: st}
			u := seedActiveUser(t, st, "Periods", "period@example.com", uuid.NewString())
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			start := time.Date(2028, 1, 31, 23, 55, 0, 123000000, time.UTC)
			end := time.Date(2028, 2, 29, 23, 55, 0, 123000000, time.UTC)
			if env == "Sandbox" {
				end = start.Add(5 * time.Minute)
			}
			plan := &store.BillingPlan{PlanID: "PLUS", PackageName: "plus", IncludedQuotaBytes: 100, Active: true}
			must(st.UpsertBillingPlan(ctx, plan))
			s := &store.Subscription{UserID: u.ID, Provider: "apple", Kind: "subscription", ExternalID: "apple:" + env + ":1", PlanID: "PLUS", Status: "active", Meta: map[string]any{"purchaseDate": start.Format(time.RFC3339Nano), "expiresAt": end.Format(time.RFC3339Nano)}}
			must(st.UpsertSubscription(ctx, s))
			must(h.reconcileSubscriptionAccessAt(ctx, u, start))
			q, err := st.GetAccountQuotaState(ctx, u.ID)
			must(err)
			wantEnd := end
			wantQuota := plan.IncludedQuotaBytes
			if env == "Sandbox" {
				wantEnd = start.Add(store.SandboxTrialDuration)
				wantQuota = store.SandboxTrialQuotaBytes
			}
			if !q.PeriodStart.Equal(start) || !q.PeriodEnd.Equal(wantEnd) || q.RemainingIncludedQuota != wantQuota {
				t.Fatalf("wrong period/quota %+v", q)
			}
			web := &store.BillingPlan{PlanID: "PRO-MONTHLY-V2", PackageName: "pro", IncludedQuotaBytes: 500, Active: true}
			must(h.applyPlanEntitlements(ctx, u.ID, web))
			must(h.resetQuotaForPlan(ctx, u.ID, web, start, end.Add(time.Hour)))
			must(st.UpsertSubscription(ctx, &store.Subscription{UserID: u.ID, Provider: "stripe", Kind: "subscription", ExternalID: "sub_web", PlanID: web.PlanID, Status: "active", Meta: map[string]any{"expiresAt": wantEnd.Add(time.Hour).Format(time.RFC3339Nano)}}))
			must(h.reconcileSubscriptionAccessAt(ctx, u, wantEnd))
			q, err = st.GetAccountQuotaState(ctx, u.ID)
			must(err)
			rows, err := st.ListSubscriptionsByUser(ctx, u.ID)
			must(err)
			for _, row := range rows {
				if row.Provider == "apple" && row.Status != "expired" {
					t.Fatal(row.Status)
				}
			}
			profile, err := st.GetAccountBillingProfile(ctx, u.ID)
			must(err)
			if profile.PackageName != "pro" || q.RemainingIncludedQuota != 500 || q.ProxyAccessState != "active" {
				t.Fatalf("Stripe downgraded %+v", q)
			}
		})
	}
}

func TestAppleIAPAllowsUnverifiedEmail(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	u := &store.User{
		Name:          "unverified-iap",
		Email:         "unverified-iap@example.com",
		EmailVerified: false,
		Active:        true,
		Level:         store.LevelUser,
		Role:          store.RoleUser,
		Groups:        []string{"User"},
		ProxyUUID:     uuid.NewString(),
	}
	if err := st.CreateUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateSession(ctx, "unv-session", u.ID, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	r := gin.New()
	RegisterRoutes(r, WithStore(st))

	catReq := httptest.NewRequest("GET", "/api/account/apple/catalog", nil)
	catReq.Header.Set("Authorization", "Bearer unv-session")
	catRec := httptest.NewRecorder()
	r.ServeHTTP(catRec, catReq)
	if catRec.Code != 200 {
		t.Fatalf("expected 200 catalog for unverified user, got %d %s", catRec.Code, catRec.Body.String())
	}
	var out struct {
		AppAccountToken string
		Products        []struct{ ProductID, PlanID string }
	}
	if json.Unmarshal(catRec.Body.Bytes(), &out) != nil || out.AppAccountToken != u.ID || len(out.Products) != 3 {
		t.Fatalf("unexpected catalog body: %s", catRec.Body.String())
	}

	h := &handler{store: st}
	if err := st.UpsertBillingPlan(ctx, &store.BillingPlan{PlanID: "PLUS", PackageName: "plus", IncludedQuotaBytes: 100, Active: true}); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Millisecond)
	end := now.Add(24 * time.Hour)
	tx := appleTransaction{
		TransactionID:         "unv-tx-1",
		OriginalTransactionID: "unv-tx-1",
		ProductID:             appleProducts[0].ProductID,
		Environment:           "Sandbox",
		PurchaseDate:          now.Add(-time.Minute).UnixMilli(),
		ExpiresDate:           end.UnixMilli(),
		SignedDate:            now.UnixMilli(),
		AppAccountToken:       u.ID,
	}
	if err := h.syncAppleTransaction(ctx, u, tx); err != nil {
		t.Fatalf("syncAppleTransaction failed for unverified user: %v", err)
	}
	q, err := st.GetAccountQuotaState(ctx, u.ID)
	if err != nil || q == nil || q.RemainingIncludedQuota != store.SandboxTrialQuotaBytes || q.ProxyAccessState != "active" {
		t.Fatalf("unexpected quota state for unverified Apple IAP Sandbox trial user: %+v err=%v", q, err)
	}
}

func TestAppleNotificationInvalidatesAgentUsersCache(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	s := newTestAppleSigner(t, now)
	st := store.NewMemoryStore()
	u := seedActiveUser(t, st, "AppleCache", "apple-cache@example.com", uuid.NewString())
	if err := st.UpsertBillingPlan(ctx, &store.BillingPlan{PlanID: "PLUS", PackageName: "plus", IncludedQuotaBytes: 100, Active: true}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateSession(ctx, "cache-session", u.ID, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	h := &handler{
		store:           st,
		agentUsersCache: map[string]cachedAgentUsersEntry{"node-1": {expiresAt: now.Add(time.Minute)}},
	}

	// Rejected /api/account/apple/sync must not clear cached entries.
	r := gin.New()
	r.POST("/api/account/apple/sync", h.appleSync)
	badReq := httptest.NewRequest("POST", "/api/account/apple/sync", strings.NewReader(`{"signedTransactionInfo":"bad"}`))
	badReq.Header.Set("Authorization", "Bearer cache-session")
	badReq.Header.Set("Content-Type", "application/json")
	badRec := httptest.NewRecorder()
	r.ServeHTTP(badRec, badReq)
	if badRec.Code != 400 {
		t.Fatalf("expected 400 for invalid sync JWS, got %d %s", badRec.Code, badRec.Body.String())
	}
	if len(h.agentUsersCache) != 1 {
		t.Fatalf("expected cache preserved on failed appleSync, got %d entries", len(h.agentUsersCache))
	}

	// Successful Apple server notification must invalidate agentUsersCache.
	txRaw, err := json.Marshal(map[string]any{
		"bundleId":              "plus.svc.xconnect",
		"environment":           "Production",
		"transactionId":         "tx-cache-1",
		"originalTransactionId": "tx-cache-1",
		"productId":             appleProducts[0].ProductID,
		"appAccountToken":       u.ID,
		"purchaseDate":          now.Add(-time.Minute).UnixMilli(),
		"expiresDate":           now.Add(24 * time.Hour).UnixMilli(),
		"signedDate":            now.UnixMilli(),
	})
	if err != nil {
		t.Fatal(err)
	}
	txJWS := s.signPayload(t, "ES256", txRaw)
	notifRaw, err := json.Marshal(map[string]any{
		"notificationType": "DID_RENEW",
		"data": map[string]any{
			"bundleId":              "plus.svc.xconnect",
			"environment":           "Production",
			"appAppleId":            appleAppID,
			"signedTransactionInfo": txJWS,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	notifBody, err := json.Marshal(map[string]string{"signedPayload": s.signPayload(t, "ES256", notifRaw)})
	if err != nil {
		t.Fatal(err)
	}

	t.Setenv("APPLE_IAP_ENVIRONMENT", "Production,Sandbox")
	notifRouter := gin.New()
	notifRouter.POST("/api/billing/apple/notifications", func(c *gin.Context) {
		h.handleAppleNotification(c, s.pin, now)
	})
	notifReq := httptest.NewRequest("POST", "/api/billing/apple/notifications", strings.NewReader(string(notifBody)))
	notifReq.Header.Set("Content-Type", "application/json")
	notifRec := httptest.NewRecorder()
	notifRouter.ServeHTTP(notifRec, notifReq)
	if notifRec.Code != 204 {
		t.Fatalf("expected 204 for valid notification, got %d", notifRec.Code)
	}
	if len(h.agentUsersCache) != 0 {
		t.Fatalf("expected agentUsersCache invalidated after Apple notification sync, got %d entries", len(h.agentUsersCache))
	}
}

func TestSubscriptionReadsAndChangesInvalidateCache(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	st := store.NewMemoryStore()
	u := seedActiveUser(t, st, "CrossEnv", "cross-env@example.com", uuid.NewString())
	if err := st.CreateSession(ctx, "cross-session", u.ID, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	plus := &store.BillingPlan{PlanID: "PLUS", PackageName: "plus", IncludedQuotaBytes: 100, Active: true}
	pro := &store.BillingPlan{PlanID: "PRO-MONTHLY-V2", PackageName: "pro", IncludedQuotaBytes: 500, Active: true}
	if err := st.UpsertBillingPlan(ctx, plus); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertBillingPlan(ctx, pro); err != nil {
		t.Fatal(err)
	}
	appleSub := &store.Subscription{
		UserID:     u.ID,
		Provider:   "apple",
		Kind:       "subscription",
		ExternalID: "apple:Production:orig-1",
		PlanID:     "PLUS",
		Status:     "active",
		Meta: map[string]any{
			"purchaseDate": now.Add(-time.Minute).Format(time.RFC3339Nano),
			"expiresAt":    now.Add(24 * time.Hour).Format(time.RFC3339Nano),
		},
	}
	if err := st.UpsertSubscription(ctx, appleSub); err != nil {
		t.Fatal(err)
	}

	h := &handler{
		store:           st,
		agentUsersCache: map[string]cachedAgentUsersEntry{"node-1": {expiresAt: now.Add(time.Minute)}},
	}
	r := gin.New()
	r.GET("/api/auth/subscriptions", h.listSubscriptions)
	r.POST("/api/auth/subscriptions/refresh", h.refreshSubscriptionState)

	// GET /api/auth/subscriptions returns no-store + Apple IAP record for other environments.
	listReq := httptest.NewRequest("GET", "/api/auth/subscriptions", nil)
	listReq.Header.Set("Authorization", "Bearer cross-session")
	listRec := httptest.NewRecorder()
	r.ServeHTTP(listRec, listReq)
	if listRec.Code != 200 {
		t.Fatalf("GET /api/auth/subscriptions status=%d body=%s", listRec.Code, listRec.Body.String())
	}
	if cc := listRec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("expected Cache-Control=no-store on listSubscriptions, got %q", cc)
	}
	var listed struct {
		Subscriptions []struct {
			Provider string `json:"provider"`
			PlanID   string `json:"planId"`
			Status   string `json:"status"`
		} `json:"subscriptions"`
	}
	if err := json.Unmarshal(listRec.Body.Bytes(), &listed); err != nil || len(listed.Subscriptions) != 1 || listed.Subscriptions[0].Provider != "apple" || listed.Subscriptions[0].Status != "active" {
		t.Fatalf("unexpected subscriptions payload: %s err=%v", listRec.Body.String(), err)
	}

	// POST /api/auth/subscriptions/refresh reconciles Apple grant, sets no-store, and clears cache.
	h.agentUsersCache = map[string]cachedAgentUsersEntry{"node-1": {expiresAt: now.Add(time.Minute)}}
	refReq := httptest.NewRequest("POST", "/api/auth/subscriptions/refresh", nil)
	refReq.Header.Set("Authorization", "Bearer cross-session")
	refRec := httptest.NewRecorder()
	r.ServeHTTP(refRec, refReq)
	if refRec.Code != 200 {
		t.Fatalf("POST /api/auth/subscriptions/refresh status=%d body=%s", refRec.Code, refRec.Body.String())
	}
	if cc := refRec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("expected Cache-Control=no-store on refreshSubscriptionState, got %q", cc)
	}
	if len(h.agentUsersCache) != 0 {
		t.Fatalf("expected agentUsersCache invalidated on refreshSubscriptionState, got %d", len(h.agentUsersCache))
	}

	// applyChannelGrant overlap path must invalidate agentUsersCache.
	if err := h.applyPlanEntitlements(ctx, u.ID, plus); err != nil {
		t.Fatal(err)
	}
	start := now.Add(-time.Minute)
	end := now.Add(24 * time.Hour)
	if err := h.resetQuotaForPlan(ctx, u.ID, plus, start, end); err != nil {
		t.Fatal(err)
	}
	h.agentUsersCache = map[string]cachedAgentUsersEntry{"node-1": {expiresAt: now.Add(time.Minute)}}
	if err := h.applyChannelGrant(ctx, u.ID, channelGrant{plan: pro, start: start, end: end.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if len(h.agentUsersCache) != 0 {
		t.Fatalf("expected agentUsersCache invalidated on applyChannelGrant overlap, got %d", len(h.agentUsersCache))
	}

	// pauseTrafficOrFallbackWhitelist must invalidate agentUsersCache.
	h.agentUsersCache = map[string]cachedAgentUsersEntry{"node-1": {expiresAt: now.Add(time.Minute)}}
	if err := h.pauseTrafficOrFallbackWhitelist(ctx, u.ID); err != nil {
		t.Fatal(err)
	}
	if len(h.agentUsersCache) != 0 {
		t.Fatalf("expected agentUsersCache invalidated on pauseTrafficOrFallbackWhitelist, got %d", len(h.agentUsersCache))
	}
}

func TestAppleIAPGrantedDespiteActiveManualValidity(t *testing.T) {
	const gib = int64(1 << 30)
	must := func(t *testing.T, err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}

	setupPlans := func(t *testing.T, ctx context.Context, st store.Store) {
		t.Helper()
		must(t, st.UpsertBillingPlan(ctx, &store.BillingPlan{
			PlanID:             "PLUS",
			PackageName:        "plus",
			IncludedQuotaBytes: 30 * gib,
			Active:             true,
		}))
		must(t, st.UpsertBillingPlan(ctx, &store.BillingPlan{
			PlanID:              "PRO-MONTHLY-V2",
			PackageName:         "pro",
			IncludedQuotaBytes:  60 * gib,
			HighSpeedQuotaBytes: 30 * gib,
			Active:              true,
		}))
	}

	seedManualUser := func(t *testing.T, ctx context.Context, st store.Store, email string, now time.Time) *store.User {
		t.Helper()
		u := seedActiveUser(t, st, "ManualGrant", email, uuid.NewString())
		validFrom := now.Add(-90 * 24 * time.Hour)
		validUntil := now.Add(240 * 24 * time.Hour)
		u.SubscriptionValidFrom = &validFrom
		u.SubscriptionValidUntil = &validUntil
		u.Groups = []string{"User", store.SubscriptionListedGroup, "segment:subscribed", "segment:yearly", "subscription:source-plan:plus"}
		must(t, st.UpdateUser(ctx, u))
		return u
	}

	t.Run("with_expired_stripe_and_paused_plus_overlap", func(t *testing.T) {
		ctx := context.Background()
		now := time.Now().UTC().Truncate(time.Second)
		st := store.NewMemoryStore()
		setupPlans(t, ctx, st)
		u := seedManualUser(t, ctx, st, "manual-stripe-apple@example.com", now)

		must(t, st.UpsertAccountBillingProfile(ctx, &store.AccountBillingProfile{
			AccountUUID:         u.ID,
			PackageName:         "plus",
			IncludedQuotaBytes:  30 * gib,
			HighSpeedQuotaBytes: 0,
			PricingRuleVersion:  "plan:PLUS",
		}))
		pStart := now.Add(-13 * 24 * time.Hour)
		pEnd := now.Add(9 * 24 * time.Hour)
		must(t, st.UpsertAccountQuotaState(ctx, &store.AccountQuotaState{
			AccountUUID:             u.ID,
			RemainingIncludedQuota:  0,
			RemainingHighSpeedQuota: 0,
			ThrottleState:           "normal",
			SuspendState:            "active",
			ProxyAccessState:        "paused",
			PeriodStart:             &pStart,
			PeriodEnd:               &pEnd,
			EffectiveAt:             now.Add(-time.Hour),
		}))
		must(t, st.UpsertSubscription(ctx, &store.Subscription{
			UserID:     u.ID,
			Provider:   "stripe",
			Kind:       "subscription",
			ExternalID: "sub_expired_stripe",
			PlanID:     "PRO-MONTHLY-V2",
			Status:     "active",
			Meta: map[string]any{
				"startsAt":  now.Add(-60 * 24 * time.Hour).Format(time.RFC3339Nano),
				"expiresAt": now.Add(-30 * 24 * time.Hour).Format(time.RFC3339Nano),
			},
		}))
		appleStart := now.Add(-time.Hour)
		appleEnd := now.Add(23 * time.Hour)
		must(t, st.UpsertSubscription(ctx, &store.Subscription{
			UserID:     u.ID,
			Provider:   "apple",
			Kind:       "subscription",
			ExternalID: "apple:Production:orig-manual-1",
			PlanID:     "PRO-MONTHLY-V2",
			Status:     "active",
			Meta: map[string]any{
				"purchaseDate": appleStart.Format(time.RFC3339Nano),
				"expiresAt":    appleEnd.Format(time.RFC3339Nano),
			},
		}))

		h := &handler{
			store:           st,
			agentUsersCache: map[string]cachedAgentUsersEntry{"node-1": {expiresAt: now.Add(time.Minute)}},
		}
		must(t, h.reconcileSubscriptionAccessAt(ctx, u, now))

		profile, err := st.GetAccountBillingProfile(ctx, u.ID)
		must(t, err)
		if profile.PricingRuleVersion != "plan:PRO-MONTHLY-V2" || profile.PackageName != "pro" {
			t.Fatalf("expected plan:PRO-MONTHLY-V2/pro, got %+v", profile)
		}
		q, err := st.GetAccountQuotaState(ctx, u.ID)
		must(t, err)
		if q.ProxyAccessState != "active" || q.RemainingIncludedQuota != 30*gib || q.RemainingHighSpeedQuota != 30*gib {
			t.Fatalf("expected active 30GiB+30GiB HS after overlap grant, got %+v", q)
		}
		if len(h.agentUsersCache) != 0 {
			t.Fatalf("expected agentUsersCache invalidated, got %d entries", len(h.agentUsersCache))
		}
		subs, err := st.ListSubscriptionsByUser(ctx, u.ID)
		must(t, err)
		var granted bool
		for _, s := range subs {
			if s.Provider == "apple" && s.Meta["granted"] == true {
				granted = true
			}
		}
		if !granted {
			t.Fatalf("expected apple subscription marked granted=true, got %+v", subs)
		}

		// Re-running reconcile must remain idempotent and preserve consumed quota.
		q.RemainingIncludedQuota = 10 * gib
		must(t, st.UpsertAccountQuotaState(ctx, q))
		must(t, h.reconcileSubscriptionAccessAt(ctx, u, now.Add(time.Minute)))
		q, err = st.GetAccountQuotaState(ctx, u.ID)
		must(t, err)
		if q.RemainingIncludedQuota != 10*gib {
			t.Fatalf("expected idempotent reconcile to preserve quota, got %d", q.RemainingIncludedQuota)
		}
	})

	t.Run("without_stripe_grants_apple_and_preserves_manual_on_expiry", func(t *testing.T) {
		ctx := context.Background()
		now := time.Now().UTC().Truncate(time.Second)
		st := store.NewMemoryStore()
		setupPlans(t, ctx, st)
		u := seedManualUser(t, ctx, st, "manual-apple-only@example.com", now)

		appleStart := now.Add(-time.Hour)
		appleEnd := now.Add(23 * time.Hour)
		must(t, st.UpsertSubscription(ctx, &store.Subscription{
			UserID:     u.ID,
			Provider:   "apple",
			Kind:       "subscription",
			ExternalID: "apple:Production:orig-manual-2",
			PlanID:     "PRO-MONTHLY-V2",
			Status:     "active",
			Meta: map[string]any{
				"purchaseDate": appleStart.Format(time.RFC3339Nano),
				"expiresAt":    appleEnd.Format(time.RFC3339Nano),
			},
		}))

		h := &handler{
			store:           st,
			agentUsersCache: map[string]cachedAgentUsersEntry{"node-1": {expiresAt: now.Add(time.Minute)}},
		}
		must(t, h.reconcileSubscriptionAccessAt(ctx, u, now))

		q, err := st.GetAccountQuotaState(ctx, u.ID)
		must(t, err)
		if q.ProxyAccessState != "active" || q.RemainingIncludedQuota != 60*gib || q.RemainingHighSpeedQuota != 30*gib {
			t.Fatalf("expected active 60GiB+30GiB HS grant, got %+v", q)
		}
		if len(h.agentUsersCache) != 0 {
			t.Fatalf("expected agentUsersCache invalidated, got %d entries", len(h.agentUsersCache))
		}

		// After Apple expires, manual validity must keep access active instead of pausing.
		must(t, h.reconcileSubscriptionAccessAt(ctx, u, appleEnd.Add(time.Minute)))
		subs, err := st.ListSubscriptionsByUser(ctx, u.ID)
		must(t, err)
		if len(subs) != 1 || subs[0].Status != "expired" {
			t.Fatalf("expected apple sub marked expired, got %+v", subs)
		}
		q, err = st.GetAccountQuotaState(ctx, u.ID)
		must(t, err)
		if q.ProxyAccessState != "active" {
			t.Fatalf("expected manual validity to prevent pause after apple expiry, got %+v", q)
		}
	})
}
