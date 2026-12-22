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
			if !q.PeriodStart.Equal(start) || !q.PeriodEnd.Equal(end) {
				t.Fatalf("wrong period %+v", q)
			}
			web := &store.BillingPlan{PlanID: "PRO-MONTHLY-V2", PackageName: "pro", IncludedQuotaBytes: 500, Active: true}
			must(h.applyPlanEntitlements(ctx, u.ID, web))
			must(h.resetQuotaForPlan(ctx, u.ID, web, start, end.Add(time.Hour)))
			must(st.UpsertSubscription(ctx, &store.Subscription{UserID: u.ID, Provider: "stripe", Kind: "subscription", ExternalID: "sub_web", PlanID: web.PlanID, Status: "active", Meta: map[string]any{"expiresAt": end.Add(time.Hour).Format(time.RFC3339Nano)}}))
			must(h.reconcileSubscriptionAccessAt(ctx, u, end))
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
	if err != nil || q == nil || q.RemainingIncludedQuota != 100 || q.ProxyAccessState != "active" {
		t.Fatalf("unexpected quota state for unverified Apple IAP user: %+v err=%v", q, err)
	}
}
