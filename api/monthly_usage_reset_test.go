package api

import (
	"account/internal/store"
	"bytes"
	"context"
	"encoding/json"
	"net/http/httptest"
	"testing"
	"time"
)

func TestResetMonthlyUsageRoleEmailAndFinancialState(t *testing.T) {
	for _, role := range []string{store.RoleRoot, store.RoleAdmin, store.RoleOperator, store.RoleUser} {
		t.Run(role, func(t *testing.T) {
			router, st, _, target := opsHarness(t)
			ctx := context.Background()
			actor := &store.User{Name: "actor-" + role, Email: role + "@example.invalid", Role: role, Active: true}
			if err := st.CreateUser(ctx, actor); err != nil {
				t.Fatal(err)
			}
			if err := st.CreateSession(ctx, "reset-"+role, actor.ID, time.Now().Add(time.Hour)); err != nil {
				t.Fatal(err)
			}
			_ = st.UpsertAccountBillingProfile(ctx, &store.AccountBillingProfile{AccountUUID: target.ID, IncludedQuotaBytes: 100})
			_ = st.UpsertAccountQuotaState(ctx, &store.AccountQuotaState{AccountUUID: target.ID, RemainingIncludedQuota: 4, CurrentBalance: -2, Arrears: true, SuspendState: "suspended", ProxyAccessState: "paused"})
			call := func(email, reason string) *httptest.ResponseRecorder {
				b, _ := json.Marshal(map[string]string{"email": email, "reason": reason})
				req := httptest.NewRequest("POST", "/api/auth/admin/billing/accounts/"+target.ID+"/reset-monthly-usage", bytes.NewReader(b))
				req.Header.Set("Authorization", "Bearer reset-"+role)
				req.Header.Set("Content-Type", "application/json")
				w := httptest.NewRecorder()
				router.ServeHTTP(w, req)
				return w
			}
			if role == store.RoleUser {
				if w := call(target.Email, "test"); w.Code != 403 {
					t.Fatalf("ordinary user: %d", w.Code)
				}
				return
			}
			if w := call("wrong@example.invalid", "test"); w.Code != 409 {
				t.Fatalf("email mismatch: %d %s", w.Code, w.Body.String())
			}
			if w := call(target.Email, ""); w.Code != 400 {
				t.Fatalf("missing reason: %d", w.Code)
			}
			if w := call(target.Email, "support correction"); w.Code != 200 {
				t.Fatalf("reset failed: %d %s", w.Code, w.Body.String())
			}
			q, _ := st.GetAccountQuotaState(ctx, target.ID)
			if q.RemainingIncludedQuota != 100 || q.CurrentBalance != -2 || !q.Arrears || q.SuspendState != "suspended" || q.ProxyAccessState != "paused" {
				t.Fatalf("unexpected state: %+v", q)
			}
		})
	}
}

func TestResetMonthlyUsageRestoresProxyAuthorization(t *testing.T) {
	for _, tc := range []struct {
		name                               string
		remaining                          int64
		quotaPause, operatorPause, blocked bool
	}{
		{name: "quota exhausted with a positive shadow bucket", quotaPause: true},
		{name: "manual pause while quota exhausted", quotaPause: true, operatorPause: true, blocked: true},
		{name: "legacy exhausted pause remains unknown", blocked: true},
		{name: "paused with quota remaining", remaining: 10, blocked: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			router, st, token, target := opsHarness(t)
			ctx := context.Background()
			if err := st.UpsertAccountBillingProfile(ctx, &store.AccountBillingProfile{
				AccountUUID: target.ID, PackageName: "plus", IncludedQuotaBytes: 100, HighSpeedQuotaBytes: 50,
			}); err != nil {
				t.Fatal(err)
			}
			if err := st.UpsertAccountQuotaState(ctx, &store.AccountQuotaState{
				AccountUUID: target.ID, RemainingIncludedQuota: tc.remaining, RemainingHighSpeedQuota: 50, QuotaExhaustedPause: tc.quotaPause,
				SuspendState: "active", ProxyAccessState: "paused",
			}); err != nil {
				t.Fatal(err)
			}
			if tc.operatorPause {
				if err := st.SetOperatorProxyPause(ctx, target.ID, true, &store.AuditLog{Action: "admin.user.proxy.pause", Details: map[string]any{"target_uuid": target.ID}}); err != nil {
					t.Fatal(err)
				}
			}
			w := opsPost(t, router, token, "/api/auth/admin/billing/accounts/"+target.ID+"/reset-monthly-usage",
				map[string]string{"email": target.Email, "reason": "support correction"})
			if w.Code != 200 {
				t.Fatalf("reset: %d %s", w.Code, w.Body.String())
			}
			blocked, err := st.ListProxyBlockedAccountUUIDs(ctx)
			if err != nil || blocked[target.ID] != tc.blocked {
				t.Fatalf("proxy blocked = %v, want %v, err = %v", blocked[target.ID], tc.blocked, err)
			}
		})
	}
}

func TestQuotaPauseRejectsOperatorResumeAndRecoversOnQuotaAdjust(t *testing.T) {
	router, st, token, target := opsHarness(t)
	ctx := context.Background()
	if err := st.UpsertAccountBillingProfile(ctx, &store.AccountBillingProfile{
		AccountUUID: target.ID, PackageName: "plus", IncludedQuotaBytes: 100,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertAccountQuotaState(ctx, &store.AccountQuotaState{
		AccountUUID: target.ID, RemainingIncludedQuota: 0, QuotaExhaustedPause: true,
		SuspendState: "active", ProxyAccessState: "paused",
	}); err != nil {
		t.Fatal(err)
	}

	// Resuming a quota-only pause must return 409 rather than a silent 200 no-op.
	if w := opsPost(t, router, token, "/api/auth/admin/users/"+target.ID+"/resume", map[string]string{"reason": "attempt resume"}); w.Code != 409 {
		t.Fatalf("expected 409 quota_exhausted on resume, got %d %s", w.Code, w.Body.String())
	}

	// Adjusting quota above 0 lifts the quota pause when not operator-paused.
	if w := opsPost(t, router, token, "/api/auth/admin/billing/accounts/"+target.ID+"/quota", map[string]any{"remainingIncludedQuota": 50, "reason": "top-up"}); w.Code != 200 {
		t.Fatalf("adjust quota: %d %s", w.Code, w.Body.String())
	}
	state, err := st.GetAccountQuotaState(ctx, target.ID)
	if err != nil || state.ProxyPaused() || state.QuotaExhaustedPause {
		t.Fatalf("expected active proxy after quota top-up, got %+v err=%v", state, err)
	}

	// When both operator pause and quota exhaustion exist, quota top-up clears quota pause while retaining operator pause.
	state.RemainingIncludedQuota = 0
	state.ProxyAccessState = "paused"
	state.QuotaExhaustedPause = true
	if err := st.UpsertAccountQuotaState(ctx, state); err != nil {
		t.Fatal(err)
	}
	if err := st.SetOperatorProxyPause(ctx, target.ID, true, &store.AuditLog{Action: "admin.user.proxy.pause", Details: map[string]any{"target_uuid": target.ID}}); err != nil {
		t.Fatal(err)
	}
	if w := opsPost(t, router, token, "/api/auth/admin/billing/accounts/"+target.ID+"/quota", map[string]any{"remainingIncludedQuota": 50, "reason": "top-up with manual pause"}); w.Code != 200 {
		t.Fatalf("adjust quota under manual pause: %d %s", w.Code, w.Body.String())
	}
	state, _ = st.GetAccountQuotaState(ctx, target.ID)
	if !state.ProxyPaused() || !state.OperatorPaused || state.QuotaExhaustedPause {
		t.Fatalf("expected operator pause retained and quota pause cleared, got %+v", state)
	}
}
