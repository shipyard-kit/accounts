package api

import (
	"context"
	"testing"
	"time"

	"account/internal/store"
)

func TestFreeAndTrialEnforcementThreeDaysOrFiveGB(t *testing.T) {
	const gb int64 = 1_000_000_000

	t.Run("legacy_free_periodEnd_nil_created_ge_3d_pauses_and_clears_cache", func(t *testing.T) {
		ctx := context.Background()
		st := store.NewMemoryStore()
		now := time.Now().UTC().Truncate(time.Second)
		u := &store.User{
			Name:          "legacy-free-old",
			Email:         "legacy-free-old@example.invalid",
			PasswordHash:  "hashed",
			EmailVerified: true,
			Role:          store.RoleUser,
			Level:         store.LevelUser,
			Active:        true,
			ProxyUUID:     "proxy-legacy-free-old",
			Groups:        []string{"User", store.MonthlyFreeQuotaLimitGroup},
			CreatedAt:     now.Add(-3 * 24 * time.Hour),
		}
		if err := st.CreateUser(ctx, u); err != nil {
			t.Fatal(err)
		}
		if err := st.UpsertAccountBillingProfile(ctx, &store.AccountBillingProfile{
			AccountUUID:         u.ID,
			PackageName:         "free",
			IncludedQuotaBytes:  5 * gb,
			HighSpeedQuotaBytes: 1 * gb,
			PricingRuleVersion:  "plan:" + store.BillingPlanFree,
		}); err != nil {
			t.Fatal(err)
		}
		if err := st.UpsertAccountQuotaState(ctx, &store.AccountQuotaState{
			AccountUUID:             u.ID,
			RemainingIncludedQuota:  3 * gb,
			RemainingHighSpeedQuota: 500_000_000,
			ThrottleState:           "normal",
			SuspendState:            "active",
			ProxyAccessState:        "active",
			PeriodStart:             nil,
			PeriodEnd:               nil,
			EffectiveAt:             now.Add(-24 * time.Hour),
		}); err != nil {
			t.Fatal(err)
		}
		h := &handler{
			store:           st,
			agentUsersCache: map[string]cachedAgentUsersEntry{"node-1": {expiresAt: now.Add(time.Minute)}},
		}

		if err := h.reconcileSubscriptionAccessAt(ctx, u, now); err != nil {
			t.Fatal(err)
		}
		profile, err := st.GetAccountBillingProfile(ctx, u.ID)
		if err != nil {
			t.Fatal(err)
		}
		quota, err := st.GetAccountQuotaState(ctx, u.ID)
		if err != nil {
			t.Fatal(err)
		}
		if profile.PackageName != "paused" || profile.IncludedQuotaBytes != 0 {
			t.Fatalf("expected paused profile with 0 included quota, got %+v", profile)
		}
		if quota.RemainingIncludedQuota != 0 || quota.RemainingHighSpeedQuota != 0 || quota.ProxyAccessState != "paused" {
			t.Fatalf("expected zeroed paused quota state, got %+v", quota)
		}
		if len(h.agentUsersCache) != 0 {
			t.Fatalf("expected agentUsersCache invalidated, got %d entries", len(h.agentUsersCache))
		}
	})

	t.Run("legacy_free_periodEnd_nil_created_under_3d_stays_active", func(t *testing.T) {
		ctx := context.Background()
		st := store.NewMemoryStore()
		now := time.Now().UTC().Truncate(time.Second)
		u := &store.User{
			Name:          "legacy-free-new",
			Email:         "legacy-free-new@example.invalid",
			PasswordHash:  "hashed",
			EmailVerified: true,
			Role:          store.RoleUser,
			Level:         store.LevelUser,
			Active:        true,
			ProxyUUID:     "proxy-legacy-free-new",
			Groups:        []string{"User", store.MonthlyFreeQuotaLimitGroup},
			CreatedAt:     now.Add(-2*24*time.Hour - 23*time.Hour),
		}
		if err := st.CreateUser(ctx, u); err != nil {
			t.Fatal(err)
		}
		if err := st.UpsertAccountBillingProfile(ctx, &store.AccountBillingProfile{
			AccountUUID:        u.ID,
			PackageName:        "free",
			IncludedQuotaBytes: 5 * gb,
			PricingRuleVersion: "plan:" + store.BillingPlanFree,
		}); err != nil {
			t.Fatal(err)
		}
		if err := st.UpsertAccountQuotaState(ctx, &store.AccountQuotaState{
			AccountUUID:            u.ID,
			RemainingIncludedQuota: 2 * gb,
			ThrottleState:          "normal",
			SuspendState:           "active",
			ProxyAccessState:       "active",
			EffectiveAt:            now,
		}); err != nil {
			t.Fatal(err)
		}
		h := &handler{store: st}
		if err := h.reconcileSubscriptionAccessAt(ctx, u, now); err != nil {
			t.Fatal(err)
		}
		profile, _ := st.GetAccountBillingProfile(ctx, u.ID)
		quota, _ := st.GetAccountQuotaState(ctx, u.ID)
		if profile.PackageName != "free" || quota.ProxyAccessState != "active" || quota.RemainingIncludedQuota != 2*gb {
			t.Fatalf("expected active free user under 3d, profile=%+v quota=%+v", profile, quota)
		}
	})

	t.Run("trial_and_free_periodStart_fallback_and_exhausted_quota_pause", func(t *testing.T) {
		cases := []struct {
			name        string
			groups      []string
			pkg         string
			rule        string
			createdAt   time.Time
			periodStart *time.Time
			remaining   int64
		}{
			{
				name:      "one_time_trial_exhausted_before_3d",
				groups:    []string{"User", store.OneTimeTrialQuotaGroup},
				pkg:       "trial",
				rule:      "plan:" + store.BillingPlanTrialOnce5GB,
				createdAt: time.Now().UTC().Add(-time.Hour),
				remaining: 0,
			},
			{
				name:      "profile_free_exhausted_before_3d",
				groups:    []string{"User"},
				pkg:       "free",
				rule:      "plan:" + store.BillingPlanFree,
				createdAt: time.Now().UTC().Add(-time.Hour),
				remaining: 0,
			},
			{
				name:   "profile_trial_periodStart_ge_3d",
				groups: []string{"User"},
				pkg:    "trial",
				rule:   "plan:" + store.BillingPlanTrialOnce5GB,
				createdAt: time.Now().UTC().Add(-time.Hour),
				periodStart: func() *time.Time {
					ts := time.Now().UTC().Add(-3 * 24 * time.Hour)
					return &ts
				}(),
				remaining: 2 * gb,
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				ctx := context.Background()
				st := store.NewMemoryStore()
				now := time.Now().UTC()
				u := &store.User{
					Name:          tc.name,
					Email:         tc.name + "@example.invalid",
					PasswordHash:  "hashed",
					EmailVerified: true,
					Role:          store.RoleUser,
					Level:         store.LevelUser,
					Active:        true,
					ProxyUUID:     "proxy-" + tc.name,
					Groups:        tc.groups,
					CreatedAt:     tc.createdAt,
				}
				if err := st.CreateUser(ctx, u); err != nil {
					t.Fatal(err)
				}
				if err := st.UpsertAccountBillingProfile(ctx, &store.AccountBillingProfile{
					AccountUUID:         u.ID,
					PackageName:         tc.pkg,
					IncludedQuotaBytes:  5 * gb,
					HighSpeedQuotaBytes: 1 * gb,
					PricingRuleVersion:  tc.rule,
				}); err != nil {
					t.Fatal(err)
				}
				if err := st.UpsertAccountQuotaState(ctx, &store.AccountQuotaState{
					AccountUUID:             u.ID,
					RemainingIncludedQuota:  tc.remaining,
					RemainingHighSpeedQuota: 500_000_000,
					ThrottleState:           "normal",
					SuspendState:            "active",
					ProxyAccessState:        "active",
					PeriodStart:             tc.periodStart,
					PeriodEnd:               nil,
					EffectiveAt:             now,
				}); err != nil {
					t.Fatal(err)
				}
				h := &handler{
					store:           st,
					agentUsersCache: map[string]cachedAgentUsersEntry{"node-1": {expiresAt: now.Add(time.Minute)}},
				}
				if err := h.reconcileSubscriptionAccessAt(ctx, u, now); err != nil {
					t.Fatal(err)
				}
				profile, _ := st.GetAccountBillingProfile(ctx, u.ID)
				quota, _ := st.GetAccountQuotaState(ctx, u.ID)
				if profile.PackageName != "paused" || quota.ProxyAccessState != "paused" || quota.RemainingIncludedQuota != 0 || quota.RemainingHighSpeedQuota != 0 {
					t.Fatalf("%s: expected zeroed & paused, profile=%+v quota=%+v", tc.name, profile, quota)
				}
				if len(h.agentUsersCache) != 0 {
					t.Fatalf("%s: expected agentUsersCache invalidated", tc.name)
				}
			})
		}
	})

	t.Run("whitelist_free_not_paused_after_3d_or_nil_periodEnd", func(t *testing.T) {
		ctx := context.Background()
		st := store.NewMemoryStore()
		now := time.Now().UTC().Truncate(time.Second)
		if err := st.UpsertBillingPlan(ctx, &store.BillingPlan{
			PlanID:             store.BillingPlanWhitelistFree,
			DisplayName:        "Whitelist Free",
			Kind:               "whitelist_group",
			PackageName:        "whitelist",
			IncludedQuotaBytes: 5 * gb,
			Active:             true,
		}); err != nil {
			t.Fatal(err)
		}
		u := &store.User{
			Name:          "whitelist-user",
			Email:         "whitelist@example.invalid",
			PasswordHash:  "hashed",
			EmailVerified: true,
			Role:          store.RoleUser,
			Level:         store.LevelUser,
			Active:        true,
			ProxyUUID:     "proxy-whitelist",
			Groups:        []string{"User", store.WhitelistFreeQuotaGroup, store.MonthlyFreeQuotaLimitGroup},
			CreatedAt:     now.Add(-30 * 24 * time.Hour),
		}
		if err := st.CreateUser(ctx, u); err != nil {
			t.Fatal(err)
		}
		if err := st.UpsertAccountBillingProfile(ctx, &store.AccountBillingProfile{
			AccountUUID:        u.ID,
			PackageName:        "whitelist",
			IncludedQuotaBytes: 5 * gb,
			PricingRuleVersion: "plan:" + store.BillingPlanWhitelistFree,
		}); err != nil {
			t.Fatal(err)
		}
		if err := st.UpsertAccountQuotaState(ctx, &store.AccountQuotaState{
			AccountUUID:            u.ID,
			RemainingIncludedQuota: 3 * gb,
			ThrottleState:          "normal",
			SuspendState:           "active",
			ProxyAccessState:       "active",
			PeriodStart:            nil,
			PeriodEnd:              nil,
			EffectiveAt:            now,
		}); err != nil {
			t.Fatal(err)
		}
		h := &handler{store: st}
		if err := h.reconcileSubscriptionAccessAt(ctx, u, now); err != nil {
			t.Fatal(err)
		}
		profile, _ := st.GetAccountBillingProfile(ctx, u.ID)
		quota, _ := st.GetAccountQuotaState(ctx, u.ID)
		if profile.PackageName == "paused" || quota.ProxyAccessState != "active" || quota.RemainingIncludedQuota <= 0 {
			t.Fatalf("whitelist user must NOT be paused, profile=%+v quota=%+v", profile, quota)
		}
	})

	t.Run("root_and_review_and_manual_validity_not_paused", func(t *testing.T) {
		ctx := context.Background()
		now := time.Now().UTC().Truncate(time.Second)
		validUntil := now.Add(7 * 24 * time.Hour)
		cases := []struct {
			name   string
			email  string
			role   string
			groups []string
			until  *time.Time
		}{
			{name: "root", email: "root@example.invalid", role: store.RoleRoot, groups: []string{store.MonthlyFreeQuotaLimitGroup}},
			{name: "review", email: store.ReviewEmail, role: store.RoleUser, groups: []string{store.ReviewGroup, store.MonthlyFreeQuotaLimitGroup}, until: &validUntil},
			{name: "manual_validity", email: "manual_validity@example.invalid", role: store.RoleUser, groups: []string{store.MonthlyFreeQuotaLimitGroup}, until: &validUntil},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				st := store.NewMemoryStore()
				u := &store.User{
					Name:                   tc.name,
					Email:                  tc.email,
					PasswordHash:           "hashed",
					EmailVerified:          true,
					Role:                   tc.role,
					Level:                  store.LevelUser,
					Active:                 true,
					ProxyUUID:              "proxy-" + tc.name,
					Groups:                 tc.groups,
					CreatedAt:              now.Add(-30 * 24 * time.Hour),
					SubscriptionValidUntil: tc.until,
				}
				if err := st.CreateUser(ctx, u); err != nil {
					t.Fatal(err)
				}
				if err := st.UpsertAccountBillingProfile(ctx, &store.AccountBillingProfile{
					AccountUUID:        u.ID,
					PackageName:        "free",
					IncludedQuotaBytes: 5 * gb,
					PricingRuleVersion: "plan:" + store.BillingPlanFree,
				}); err != nil {
					t.Fatal(err)
				}
				if err := st.UpsertAccountQuotaState(ctx, &store.AccountQuotaState{
					AccountUUID:            u.ID,
					RemainingIncludedQuota: 3 * gb,
					ThrottleState:          "normal",
					SuspendState:           "active",
					ProxyAccessState:       "active",
					EffectiveAt:            now,
				}); err != nil {
					t.Fatal(err)
				}
				h := &handler{store: st}
				if err := h.reconcileSubscriptionAccessAt(ctx, u, now); err != nil {
					t.Fatal(err)
				}
				profile, _ := st.GetAccountBillingProfile(ctx, u.ID)
				quota, _ := st.GetAccountQuotaState(ctx, u.ID)
				if profile.PackageName == "paused" || quota.ProxyAccessState != "active" || quota.RemainingIncludedQuota != 3*gb {
					t.Fatalf("%s must NOT be paused, profile=%+v quota=%+v", tc.name, profile, quota)
				}
			})
		}
	})

	t.Run("subscribing_via_stripe_or_apple_prod_restores_active_and_paid_quota", func(t *testing.T) {
		for _, provider := range []string{"stripe", "apple"} {
			t.Run(provider, func(t *testing.T) {
				ctx := context.Background()
				st := store.NewMemoryStore()
				now := time.Now().UTC().Truncate(time.Second)
				paidPlan := &store.BillingPlan{
					PlanID:              "PRO-M",
					PackageName:         "pro",
					IncludedQuotaBytes:  20 << 30,
					HighSpeedQuotaBytes: 10 << 30,
					Active:              true,
				}
				if err := st.UpsertBillingPlan(ctx, paidPlan); err != nil {
					t.Fatal(err)
				}
				u := &store.User{
					Name:          "resub-" + provider,
					Email:         "resub-" + provider + "@example.invalid",
					PasswordHash:  "hashed",
					EmailVerified: true,
					Role:          store.RoleUser,
					Level:         store.LevelUser,
					Active:        true,
					ProxyUUID:     "proxy-resub-" + provider,
					Groups:        []string{"User", store.MonthlyFreeQuotaLimitGroup},
					CreatedAt:     now.Add(-10 * 24 * time.Hour),
				}
				if err := st.CreateUser(ctx, u); err != nil {
					t.Fatal(err)
				}
				if err := st.UpsertAccountBillingProfile(ctx, &store.AccountBillingProfile{
					AccountUUID:        u.ID,
					PackageName:        "free",
					IncludedQuotaBytes: 5 * gb,
					PricingRuleVersion: "plan:" + store.BillingPlanFree,
				}); err != nil {
					t.Fatal(err)
				}
				if err := st.UpsertAccountQuotaState(ctx, &store.AccountQuotaState{
					AccountUUID:            u.ID,
					RemainingIncludedQuota: 3 * gb,
					ThrottleState:          "normal",
					SuspendState:           "active",
					ProxyAccessState:       "active",
					EffectiveAt:            now,
				}); err != nil {
					t.Fatal(err)
				}
				h := &handler{store: st}
				if err := h.reconcileSubscriptionAccessAt(ctx, u, now); err != nil {
					t.Fatal(err)
				}
				pausedQuota, _ := st.GetAccountQuotaState(ctx, u.ID)
				if pausedQuota.ProxyAccessState != "paused" || pausedQuota.RemainingIncludedQuota != 0 {
					t.Fatalf("expected paused before subscribing, got %+v", pausedQuota)
				}

				start := now.Add(-time.Minute)
				end := now.Add(30 * 24 * time.Hour)
				if provider == "stripe" {
					sub := &stripeSubscription{
						ID:                 "sub-restore-" + provider,
						Status:             "active",
						Metadata:           map[string]string{"user_id": u.ID, "plan_id": paidPlan.PlanID},
						CurrentPeriodStart: start.Unix(),
						CurrentPeriodEnd:   end.Unix(),
					}
					if err := h.syncSubscriptionEntitlements(ctx, sub, false); err != nil {
						t.Fatal(err)
					}
				} else {
					appleSub := &store.Subscription{
						UserID:     u.ID,
						Provider:   "apple",
						Kind:       "subscription",
						PlanID:     paidPlan.PlanID,
						ExternalID: "apple:production:orig-restore",
						Status:     "active",
						Meta: map[string]any{
							"environment":  "Production",
							"purchaseDate": start.Format(time.RFC3339),
							"expiresAt":    end.Format(time.RFC3339),
						},
					}
					if err := st.UpsertSubscription(ctx, appleSub); err != nil {
						t.Fatal(err)
					}
					if err := h.reconcileSubscriptionAccessAt(ctx, u, now); err != nil {
						t.Fatal(err)
					}
				}

				restoredProfile, _ := st.GetAccountBillingProfile(ctx, u.ID)
				restoredQuota, _ := st.GetAccountQuotaState(ctx, u.ID)
				if restoredProfile.PackageName != "pro" || restoredQuota.ProxyAccessState != "active" || restoredQuota.RemainingIncludedQuota != 20<<30 || restoredQuota.RemainingHighSpeedQuota != 10<<30 {
					t.Fatalf("%s: expected active paid restoration, profile=%+v quota=%+v", provider, restoredProfile, restoredQuota)
				}
			})
		}
	})
}
