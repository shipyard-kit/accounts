package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"account/internal/store"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

func setupSandboxTrialEnv(t *testing.T) (context.Context, store.Store, *handler, *store.User, time.Time) {
	t.Helper()
	ctx := context.Background()
	st := store.NewMemoryStore()
	h := &handler{store: st}
	u := seedActiveUser(t, st, "SandboxUser", "sandbox-"+uuid.NewString()[:8]+"@example.invalid", uuid.NewString())
	if err := st.UpsertBillingPlan(ctx, &store.BillingPlan{
		PlanID:              store.BillingPlanProMonthlyV2,
		PackageName:         "pro",
		IncludedQuotaBytes:  60 * (1 << 30),
		HighSpeedQuotaBytes: 30 * (1 << 30),
		Active:              true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertBillingPlan(ctx, &store.BillingPlan{
		PlanID:             store.BillingPlanPlus,
		PackageName:        "plus",
		IncludedQuotaBytes: 30 * (1 << 30),
		Active:             true,
	}); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	return ctx, st, h, u, now
}

func makeAppleTx(u *store.User, env, txID, origTxID, productID string, purchase, expires, signed time.Time) appleTransaction {
	return appleTransaction{
		TransactionID:         txID,
		OriginalTransactionID: origTxID,
		ProductID:             productID,
		Environment:           env,
		PurchaseDate:          purchase.UnixMilli(),
		ExpiresDate:           expires.UnixMilli(),
		SignedDate:            signed.UnixMilli(),
		AppAccountToken:       u.ID,
	}
}

func TestAppleSandboxTrialLifecycleAndLimits(t *testing.T) {
	const (
		gb = int64(1_000_000_000)
	)

	t.Run("day3_1GB_and_day6_4GB_remain_active", func(t *testing.T) {
		ctx, st, h, u, now := setupSandboxTrialEnv(t)
		tx := makeAppleTx(u, "Sandbox", "tx-1", "orig-1", appleProducts[2].ProductID, now.Add(-time.Minute), now.Add(5*time.Minute), now)
		if err := h.syncAppleTransaction(ctx, u, tx); err != nil {
			t.Fatal(err)
		}
		trial, err := st.GetSandboxTrial(ctx, u.ID)
		if err != nil {
			t.Fatal(err)
		}
		if trial.QuotaBytes != 5*gb || trial.Status != store.SandboxTrialStatusActive {
			t.Fatalf("unexpected initial trial: %+v", trial)
		}
		if !trial.ExpiresAt.Equal(trial.StartedAt.Add(3 * 24 * time.Hour)) {
			t.Fatalf("expected 3d expiry, got started=%v expires=%v", trial.StartedAt, trial.ExpiresAt)
		}

		// Day 1, 1GB used -> active
		day1 := trial.StartedAt.Add(1 * 24 * time.Hour)
		updated, allowed, err := st.ConsumeSandboxTrialQuota(ctx, u.ID, 1*gb, day1)
		if err != nil || !allowed || !store.CheckSandboxTrial(updated, day1) {
			t.Fatalf("expected day1 1GB active, got trial=%+v allowed=%v err=%v", updated, allowed, err)
		}

		// Day 2, total 4GB used -> active
		day2 := trial.StartedAt.Add(2 * 24 * time.Hour)
		updated, allowed, err = st.ConsumeSandboxTrialQuota(ctx, u.ID, 3*gb, day2)
		if err != nil || !allowed || !store.CheckSandboxTrial(updated, day2) || updated.UsedBytes != 4*gb {
			t.Fatalf("expected day2 4GB active, got trial=%+v allowed=%v err=%v", updated, allowed, err)
		}
	})

	t.Run("quota_5GB_immediately_expires_and_revokes_pro", func(t *testing.T) {
		ctx, st, h, u, now := setupSandboxTrialEnv(t)
		tx := makeAppleTx(u, "Sandbox", "tx-q1", "orig-q1", appleProducts[2].ProductID, now.Add(-time.Minute), now.Add(30*24*time.Hour), now)
		if err := h.syncAppleTransaction(ctx, u, tx); err != nil {
			t.Fatal(err)
		}
		trial, allowed, err := st.ConsumeSandboxTrialQuota(ctx, u.ID, 5*gb, now.Add(time.Hour))
		if err != nil || allowed {
			t.Fatalf("expected 5GB exact hit to deny further access, allowed=%v err=%v", allowed, err)
		}
		if trial.Status != store.SandboxTrialStatusExpired || trial.EndReason != store.SandboxTrialEndReasonQuota || trial.UsedBytes != 5*gb {
			t.Fatalf("unexpected expired trial: %+v", trial)
		}
		if err := h.reconcileSubscriptionAccessAt(ctx, u, now.Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		q, err := st.GetAccountQuotaState(ctx, u.ID)
		if err != nil || q.ProxyAccessState != "paused" {
			t.Fatalf("expected paused after 5GB hit, got q=%+v err=%v", q, err)
		}
		subs, err := st.ListSubscriptionsByUser(ctx, u.ID)
		if err != nil || len(subs) != 1 || subs[0].Status != "expired" || subs[0].Meta["granted"] == true {
			t.Fatalf("expected sandbox sub expired and ungranted, got %+v err=%v", subs, err)
		}
	})

	t.Run("day3_with_4_9GB_immediately_expires_time_limit", func(t *testing.T) {
		ctx, st, h, u, now := setupSandboxTrialEnv(t)
		tx := makeAppleTx(u, "Sandbox", "tx-t1", "orig-t1", appleProducts[2].ProductID, now.Add(-time.Minute), now.Add(30*24*time.Hour), now)
		if err := h.syncAppleTransaction(ctx, u, tx); err != nil {
			t.Fatal(err)
		}
		trial, err := st.GetSandboxTrial(ctx, u.ID)
		if err != nil {
			t.Fatal(err)
		}
		_, allowed, err := st.ConsumeSandboxTrialQuota(ctx, u.ID, 4_900_000_000, trial.StartedAt.Add(2*24*time.Hour))
		if err != nil || !allowed {
			t.Fatalf("expected 4.9GB active before day3, allowed=%v err=%v", allowed, err)
		}
		day3 := trial.StartedAt.Add(3 * 24 * time.Hour)
		if err := h.reconcileSubscriptionAccessAt(ctx, u, day3); err != nil {
			t.Fatal(err)
		}
		trial, err = st.GetSandboxTrial(ctx, u.ID)
		if err != nil || trial.Status != store.SandboxTrialStatusExpired || trial.EndReason != store.SandboxTrialEndReasonTime {
			t.Fatalf("expected expired time_limit at day3, got %+v err=%v", trial, err)
		}
		q, err := st.GetAccountQuotaState(ctx, u.ID)
		if err != nil || q.ProxyAccessState != "paused" {
			t.Fatalf("expected paused at day3, got %+v err=%v", q, err)
		}
	})

	t.Run("renewal_restore_account_switch_device_reinstall_never_reset_trial", func(t *testing.T) {
		ctx, st, h, u, now := setupSandboxTrialEnv(t)
		origTx := makeAppleTx(u, "Sandbox", "tx-1", "orig-account-A", appleProducts[2].ProductID, now.Add(-time.Minute), now.Add(5*time.Minute), now)
		if err := h.syncAppleTransaction(ctx, u, origTx); err != nil {
			t.Fatal(err)
		}
		initial, err := st.GetSandboxTrial(ctx, u.ID)
		if err != nil {
			t.Fatal(err)
		}
		// Consume 2GB.
		if _, allowed, err := st.ConsumeSandboxTrialQuota(ctx, u.ID, 2*gb, now.Add(time.Hour)); err != nil || !allowed {
			t.Fatalf("consume 2GB failed: allowed=%v err=%v", allowed, err)
		}
		// Auto-renewal with new transaction ID and extended Apple expiry.
		renewTx := makeAppleTx(u, "Sandbox", "tx-2", "orig-account-A", appleProducts[2].ProductID, now.Add(2*time.Hour), now.Add(30*24*time.Hour), now.Add(2*time.Hour))
		if err := h.syncAppleTransaction(ctx, u, renewTx); err != nil {
			t.Fatal(err)
		}
		afterRenew, _ := st.GetSandboxTrial(ctx, u.ID)
		if !afterRenew.StartedAt.Equal(initial.StartedAt) || !afterRenew.ExpiresAt.Equal(initial.ExpiresAt) || afterRenew.UsedBytes != 2*gb {
			t.Fatalf("renewal altered trial: before=%+v after=%+v", initial, afterRenew)
		}
		q, _ := st.GetAccountQuotaState(ctx, u.ID)
		if q.RemainingIncludedQuota != 3*gb || !q.PeriodEnd.Equal(initial.ExpiresAt) {
			t.Fatalf("renewal refilled or extended quota state: %+v", q)
		}

		// Expire the trial (quota exceeded).
		if _, _, err := st.ConsumeSandboxTrialQuota(ctx, u.ID, 3*gb, now.Add(3*time.Hour)); err != nil {
			t.Fatal(err)
		}

		// Switch Apple Sandbox account (different originalTransactionId) / restore purchase / reinstall.
		switchedTx := makeAppleTx(u, "Sandbox", "tx-3", "orig-account-B", appleProducts[2].ProductID, now.Add(4*time.Hour), now.Add(60*24*time.Hour), now.Add(4*time.Hour))
		if err := h.syncAppleTransaction(ctx, u, switchedTx); err != nil {
			t.Fatal(err)
		}
		afterSwitch, _ := st.GetSandboxTrial(ctx, u.ID)
		if afterSwitch.Status != store.SandboxTrialStatusExpired || afterSwitch.OriginalTransactionID != "orig-account-A" || afterSwitch.UsedBytes != 5*gb {
			t.Fatalf("switched Apple Sandbox account reset trial: %+v", afterSwitch)
		}
		active, err := h.isAppleSubscriptionActive(ctx, &store.Subscription{
			UserID: u.ID, Provider: "apple", ExternalID: "apple:Sandbox:orig-account-B", Status: "active",
			Meta: map[string]any{"environment": "Sandbox", "purchaseDate": now.Format(time.RFC3339Nano), "expiresAt": now.Add(60 * 24 * time.Hour).Format(time.RFC3339Nano)},
		}, now.Add(4*time.Hour))
		if err != nil || active {
			t.Fatalf("expired Sandbox trial must reject PRO even when Apple receipt is Active, active=%v err=%v", active, err)
		}
		q, _ = st.GetAccountQuotaState(ctx, u.ID)
		if q.ProxyAccessState != "paused" {
			t.Fatalf("expected paused after expired Sandbox restore/switch, got %+v", q)
		}
	})

	t.Run("concurrent_multi_key_quota_cannot_breach_5GB", func(t *testing.T) {
		ctx, st, h, u, now := setupSandboxTrialEnv(t)
		tx := makeAppleTx(u, "Sandbox", "tx-c1", "orig-c1", appleProducts[2].ProductID, now.Add(-time.Minute), now.Add(24*time.Hour), now)
		if err := h.syncAppleTransaction(ctx, u, tx); err != nil {
			t.Fatal(err)
		}
		const workers = 20
		const chunk = int64(500_000_000) // 0.5 GB each -> 10GB attempted across 20 concurrent requests
		var wg sync.WaitGroup
		var mu sync.Mutex
		allowedCount := 0
		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				_, allowed, err := st.ConsumeSandboxTrialQuota(ctx, u.ID, chunk, now.Add(time.Minute))
				if err != nil {
					t.Errorf("unexpected error: %v", err)
					return
				}
				if allowed {
					mu.Lock()
					allowedCount++
					mu.Unlock()
				}
			}()
		}
		wg.Wait()
		trial, err := st.GetSandboxTrial(ctx, u.ID)
		if err != nil {
			t.Fatal(err)
		}
		if trial.UsedBytes != 5*gb || trial.Status != store.SandboxTrialStatusExpired || trial.EndReason != store.SandboxTrialEndReasonQuota {
			t.Fatalf("expected exact 5GB cap and expired status, got %+v", trial)
		}
		// Exactly 9 chunks strictly under 5GB are allowed; the 10th hits 5GB and expires the trial.
		if allowedCount != 9 {
			t.Fatalf("expected 9 allowed chunks before hitting 5GB limit, got %d", allowedCount)
		}
	})

	t.Run("production_outranks_sandbox_and_never_downgraded", func(t *testing.T) {
		ctx, st, h, u, now := setupSandboxTrialEnv(t)
		// Grant full Production PLUS first.
		prodTx := makeAppleTx(u, "Production", "tx-prod-1", "orig-prod-1", appleProducts[0].ProductID, now.Add(-time.Hour), now.Add(30*24*time.Hour), now)
		if err := h.syncAppleTransaction(ctx, u, prodTx); err != nil {
			t.Fatal(err)
		}
		// Sync a higher-tier PRO Sandbox transaction AND expire it; Production PLUS must remain untouched.
		sbTx := makeAppleTx(u, "Sandbox", "tx-sb-1", "orig-sb-1", appleProducts[2].ProductID, now.Add(-time.Minute), now.Add(24*time.Hour), now)
		if err := h.syncAppleTransaction(ctx, u, sbTx); err != nil {
			t.Fatal(err)
		}
		p, _ := st.GetAccountBillingProfile(ctx, u.ID)
		q, _ := st.GetAccountQuotaState(ctx, u.ID)
		if p.PricingRuleVersion != "plan:PLUS" || q.RemainingIncludedQuota != 30*(1<<30) || q.ProxyAccessState != "active" {
			t.Fatalf("Sandbox overwrote Production PLUS: profile=%+v quota=%+v", p, q)
		}
		if _, err := st.ExpireSandboxTrial(ctx, u.ID, store.SandboxTrialEndReasonTime, now.Add(8*24*time.Hour)); err != nil {
			t.Fatal(err)
		}
		if err := h.reconcileSubscriptionAccessAt(ctx, u, now.Add(8*24*time.Hour)); err != nil {
			t.Fatal(err)
		}
		p, _ = st.GetAccountBillingProfile(ctx, u.ID)
		q, _ = st.GetAccountQuotaState(ctx, u.ID)
		if p.PricingRuleVersion != "plan:PLUS" || q.ProxyAccessState != "active" {
			t.Fatalf("expired Sandbox downgraded Production PLUS: profile=%+v quota=%+v", p, q)
		}
	})

	t.Run("historical_sandbox_user_lazy_compat_backfill", func(t *testing.T) {
		ctx, st, h, u, now := setupSandboxTrialEnv(t)
		start := now.Add(-8 * 24 * time.Hour)
		if err := st.UpsertSubscription(ctx, &store.Subscription{
			UserID: u.ID, Provider: "apple", Kind: "subscription", ExternalID: "apple:Sandbox:legacy-1",
			PlanID: store.BillingPlanProMonthlyV2, Status: "active",
			Meta: map[string]any{
				"environment":  "Sandbox",
				"purchaseDate": start.Format(time.RFC3339Nano),
				"expiresAt":    now.Add(24 * time.Hour).Format(time.RFC3339Nano),
			},
		}); err != nil {
			t.Fatal(err)
		}
		if err := h.reconcileSubscriptionAccessAt(ctx, u, now); err != nil {
			t.Fatal(err)
		}
		trial, err := st.GetSandboxTrial(ctx, u.ID)
		if err != nil {
			t.Fatal(err)
		}
		if trial.Status != store.SandboxTrialStatusExpired || trial.EndReason != store.SandboxTrialEndReasonTime {
			t.Fatalf("expected legacy 8-day-old Sandbox sub backfilled as expired/time_limit, got %+v", trial)
		}
	})

	t.Run("usage_summary_exposes_sandbox_trial_payload", func(t *testing.T) {
		ctx, st, _, u, now := setupSandboxTrialEnv(t)
		h := &handler{store: st}
		tx := makeAppleTx(u, "Sandbox", "tx-sum-1", "orig-sum-1", appleProducts[2].ProductID, now.Add(-time.Minute), now.Add(24*time.Hour), now)
		if err := h.syncAppleTransaction(ctx, u, tx); err != nil {
			t.Fatal(err)
		}
		if _, _, err := st.ConsumeSandboxTrialQuota(ctx, u.ID, 1_500_000_000, now.Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		if err := st.CreateSession(ctx, "sum-sess", u.ID, now.Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		r := gin.New()
		RegisterRoutes(r, WithStore(st))
		req := httptest.NewRequest(http.MethodGet, "/api/account/usage/summary", nil)
		req.Header.Set("Authorization", "Bearer sum-sess")
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("usage/summary status=%d body=%s", rec.Code, rec.Body.String())
		}
		var body struct {
			SandboxTrial *struct {
				Status     string `json:"status"`
				QuotaBytes int64  `json:"quotaBytes"`
				UsedBytes  int64  `json:"usedBytes"`
				ExpiresAt  string `json:"expiresAt"`
			} `json:"sandboxTrial"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		if body.SandboxTrial == nil || body.SandboxTrial.Status != "active" || body.SandboxTrial.QuotaBytes != 5_000_000_000 || body.SandboxTrial.UsedBytes != 1_500_000_000 || body.SandboxTrial.ExpiresAt == "" {
			t.Fatalf("unexpected sandboxTrial payload: %s", rec.Body.String())
		}
	})

	t.Run("onboarding_one_time_trial_expires_at_day3", func(t *testing.T) {
		ctx, st, h, u, _ := setupSandboxTrialEnv(t)
		u.Groups = []string{"User", store.OneTimeTrialQuotaGroup}
		if err := st.UpdateUser(ctx, u); err != nil {
			t.Fatal(err)
		}
		if err := h.provisionOnboardingEntitlement(ctx, u.ID); err != nil {
			t.Fatal(err)
		}
		q, err := st.GetAccountQuotaState(ctx, u.ID)
		if err != nil || q == nil || q.PeriodStart == nil || q.PeriodEnd == nil {
			t.Fatalf("expected onboarding trial period set, got %+v err=%v", q, err)
		}
		if !q.PeriodEnd.Equal(q.PeriodStart.Add(3 * 24 * time.Hour)) {
			t.Fatalf("expected 3d periodEnd, got start=%v end=%v", q.PeriodStart, q.PeriodEnd)
		}
		if err := h.reconcileSubscriptionAccessAt(ctx, u, q.PeriodEnd.UTC()); err != nil {
			t.Fatal(err)
		}
		q, err = st.GetAccountQuotaState(ctx, u.ID)
		if err != nil || q.ProxyAccessState != "paused" {
			t.Fatalf("expected onboarding trial paused at day3, got %+v err=%v", q, err)
		}
	})
}
