package api

import (
	"context"
	"errors"
	"strings"
	"time"

	"account/internal/store"
)

const sandboxTrialPricingRulePrefix = "sandbox_trial:"

func isSandboxTrialPricingRule(version string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(version)), sandboxTrialPricingRulePrefix)
}

func isAppleSandboxSubscription(s *store.Subscription) bool {
	if s == nil || !strings.EqualFold(strings.TrimSpace(s.Provider), "apple") {
		return false
	}
	if env, ok := s.Meta["environment"].(string); ok && strings.EqualFold(strings.TrimSpace(env), "Sandbox") {
		return true
	}
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(s.ExternalID)), "apple:sandbox:")
}

func isAppleProductionSubscription(s *store.Subscription) bool {
	if s == nil || !strings.EqualFold(strings.TrimSpace(s.Provider), "apple") {
		return false
	}
	if env, ok := s.Meta["environment"].(string); ok && strings.EqualFold(strings.TrimSpace(env), "Production") {
		return true
	}
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(s.ExternalID)), "apple:production:")
}

func appleProductionActive(s *store.Subscription, now time.Time) bool {
	return s != nil && s.Provider == "apple" && s.Status == "active" &&
		!now.Before(subscriptionMetaTime(s.Meta, "purchaseDate")) &&
		now.Before(subscriptionMetaTime(s.Meta, "expiresAt"))
}

// isAppleSubscriptionActive evaluates Apple IAP entitlement with strict
// Sandbox vs Production isolation:
//   - Production: governed by Apple's signed purchaseDate/expiresAt.
//   - Sandbox: governed exclusively by the account-level sandbox_trials record
//     (3 days OR 5,000,000,000 bytes, whichever comes first).
func (h *handler) isAppleSubscriptionActive(ctx context.Context, s *store.Subscription, now time.Time) (bool, error) {
	if s == nil || !strings.EqualFold(strings.TrimSpace(s.Provider), "apple") {
		return false, nil
	}
	if isAppleSandboxSubscription(s) {
		if strings.EqualFold(strings.TrimSpace(s.Status), "revoked") {
			return false, nil
		}
		_, active, err := h.isSandboxTrialActiveForUser(ctx, s.UserID, nil, now)
		return active, err
	}
	return appleProductionActive(s, now), nil
}

func (h *handler) hasActiveProductionOrStripeSub(ctx context.Context, subs []store.Subscription, now time.Time) bool {
	for i := range subs {
		s := &subs[i]
		if isAppleProductionSubscription(s) && appleProductionActive(s, now) {
			return true
		}
		if !strings.EqualFold(strings.TrimSpace(s.Provider), "stripe") || !strings.EqualFold(strings.TrimSpace(s.Kind), "subscription") {
			continue
		}
		if s.Meta["replaced_by_subscription_id"] != nil {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(s.Status)) {
		case "active", "trialing", "canceling", "cancelled", "canceled":
			end, err := h.subscriptionEffectivePeriodEnd(ctx, s)
			if err != nil {
				end = subscriptionMetaTime(s.Meta, "expiresAt")
			}
			if end.IsZero() && (strings.EqualFold(s.Status, "active") || strings.EqualFold(s.Status, "trialing")) {
				return true
			}
			if !end.IsZero() && now.Before(end) {
				return true
			}
		case "past_due":
			end, err := h.subscriptionEffectivePeriodEnd(ctx, s)
			if err == nil && !end.IsZero() && now.Before(end) {
				return true
			}
		}
	}
	return false
}

func (h *handler) syncSandboxTrialUsageFromQuota(ctx context.Context, trial *store.SandboxTrial, now time.Time) (*store.SandboxTrial, error) {
	if trial == nil || trial.Status != store.SandboxTrialStatusActive {
		return trial, nil
	}
	profile, err := h.store.GetAccountBillingProfile(ctx, trial.UserID)
	if err != nil {
		if errors.Is(err, store.ErrUserNotFound) {
			return trial, nil
		}
		return trial, err
	}
	if profile == nil || !isSandboxTrialPricingRule(profile.PricingRuleVersion) {
		return trial, nil
	}
	quota, err := h.store.GetAccountQuotaState(ctx, trial.UserID)
	if err != nil {
		if errors.Is(err, store.ErrUserNotFound) {
			return trial, nil
		}
		return trial, err
	}
	if quota == nil {
		return trial, nil
	}
	if quota.PeriodStart != nil && !quota.PeriodStart.UTC().Equal(trial.StartedAt.UTC()) {
		return trial, nil
	}
	derivedUsed := max(int64(0), trial.QuotaBytes-max(int64(0), quota.RemainingIncludedQuota))
	if derivedUsed <= trial.UsedBytes {
		return trial, nil
	}
	delta := derivedUsed - trial.UsedBytes
	updated, _, err := h.store.ConsumeSandboxTrialQuota(ctx, trial.UserID, delta, now)
	if err != nil {
		return trial, err
	}
	return updated, nil
}

func (h *handler) earliestLegacySandboxSub(subs []store.Subscription) (start time.Time, origTxID string, found bool) {
	for i := range subs {
		s := &subs[i]
		if !isAppleSandboxSubscription(s) {
			continue
		}
		candidate := subscriptionMetaTime(s.Meta, "purchaseDate")
		if candidate.IsZero() {
			candidate = s.CreatedAt.UTC()
		}
		if !found || (!candidate.IsZero() && (start.IsZero() || candidate.Before(start))) {
			start = candidate
			if v, ok := s.Meta["originalTransactionId"].(string); ok && strings.TrimSpace(v) != "" {
				origTxID = strings.TrimSpace(v)
			} else if parts := strings.SplitN(s.ExternalID, ":", 3); len(parts) == 3 {
				origTxID = strings.TrimSpace(parts[2])
			}
			found = true
		}
	}
	return start, origTxID, found
}

func (h *handler) legacySandboxUsedBytes(ctx context.Context, userID string, start, now time.Time) (int64, error) {
	if start.IsZero() {
		return 0, nil
	}
	buckets, err := h.store.ListTrafficMinuteBucketsByAccount(ctx, userID, start, now.Add(time.Minute))
	if err != nil {
		return 0, err
	}
	var used int64
	for _, b := range buckets {
		if b.TotalBytes > 0 {
			used += b.TotalBytes
		}
	}
	return used, nil
}

// ensureSandboxTrialForSync guarantees at most one Sandbox trial per business
// account. Renewals, restores, Apple Sandbox account switches, device switches,
// and reinstalls never modify started_at, expires_at, quota_bytes, or used_bytes.
func (h *handler) ensureSandboxTrialForSync(ctx context.Context, userID, origTxID string, firstStart time.Time, revoked bool, now time.Time) (*store.SandboxTrial, error) {
	nowUTC := now.UTC()
	if firstStart.IsZero() {
		firstStart = nowUTC
	}
	trial, _, err := h.store.CreateSandboxTrialOnce(ctx, &store.SandboxTrial{
		UserID:                userID,
		Status:                store.SandboxTrialStatusActive,
		StartedAt:             firstStart.UTC(),
		ExpiresAt:             firstStart.UTC().Add(store.SandboxTrialDuration),
		QuotaBytes:            store.SandboxTrialQuotaBytes,
		UsedBytes:             0,
		OriginalTransactionID: strings.TrimSpace(origTxID),
		CreatedAt:             nowUTC,
		UpdatedAt:             nowUTC,
	})
	if err != nil {
		return nil, err
	}
	if revoked {
		return h.store.ExpireSandboxTrial(ctx, userID, store.SandboxTrialEndReasonRevoked, nowUTC)
	}
	trial, err = h.syncSandboxTrialUsageFromQuota(ctx, trial, nowUTC)
	if err != nil {
		return nil, err
	}
	if reason := trial.EvaluateEndReason(nowUTC); reason != "" && trial.Status == store.SandboxTrialStatusActive {
		return h.store.ExpireSandboxTrial(ctx, userID, reason, nowUTC)
	}
	return trial, nil
}

// isSandboxTrialActiveForUser loads (or lazily initializes for historical
// Sandbox subscribers) the account's single Sandbox trial and enforces both
// the 7-day duration cap and the 5GB decimal traffic cap.
func (h *handler) isSandboxTrialActiveForUser(ctx context.Context, userID string, subs []store.Subscription, now time.Time) (*store.SandboxTrial, bool, error) {
	nowUTC := now.UTC()
	trial, err := h.store.GetSandboxTrial(ctx, userID)
	if errors.Is(err, store.ErrSandboxTrialNotFound) {
		if subs == nil {
			subs, err = h.store.ListSubscriptionsByUser(ctx, userID)
			if err != nil {
				return nil, false, err
			}
		}
		start, origTxID, found := h.earliestLegacySandboxSub(subs)
		if !found {
			return nil, false, nil
		}
		if start.IsZero() {
			start = nowUTC
		}
		used, usageErr := h.legacySandboxUsedBytes(ctx, userID, start, nowUTC)
		if usageErr != nil {
			return nil, false, usageErr
		}
		trial, _, err = h.store.CreateSandboxTrialOnce(ctx, &store.SandboxTrial{
			UserID:                userID,
			Status:                store.SandboxTrialStatusActive,
			StartedAt:             start.UTC(),
			ExpiresAt:             start.UTC().Add(store.SandboxTrialDuration),
			QuotaBytes:            store.SandboxTrialQuotaBytes,
			UsedBytes:             used,
			OriginalTransactionID: origTxID,
			CreatedAt:             start.UTC(),
			UpdatedAt:             nowUTC,
		})
		if err != nil {
			return nil, false, err
		}
	} else if err != nil {
		return nil, false, err
	}
	trial, err = h.syncSandboxTrialUsageFromQuota(ctx, trial, nowUTC)
	if err != nil {
		return nil, false, err
	}
	if reason := trial.EvaluateEndReason(nowUTC); reason != "" && trial.Status == store.SandboxTrialStatusActive {
		trial, err = h.store.ExpireSandboxTrial(ctx, userID, reason, nowUTC)
		if err != nil {
			return nil, false, err
		}
	}
	return trial, store.CheckSandboxTrial(trial, nowUTC), nil
}

func (h *handler) grantAppleSandboxTrial(ctx context.Context, s *store.Subscription, now time.Time) error {
	trial, active, err := h.isSandboxTrialActiveForUser(ctx, s.UserID, nil, now)
	if err != nil {
		return err
	}
	if !active || trial == nil {
		return nil
	}
	plan, err := h.resolveBillingPlan(ctx, "", s.PlanID)
	if err != nil {
		return err
	}
	sandboxPlan := *plan
	sandboxPlan.IncludedQuotaBytes = trial.QuotaBytes
	sandboxPlan.HighSpeedQuotaBytes = 0

	profile := &store.AccountBillingProfile{
		AccountUUID:         s.UserID,
		PackageName:         strings.TrimSpace(plan.PackageName),
		IncludedQuotaBytes:  trial.QuotaBytes,
		HighSpeedQuotaBytes: 0,
		RegionMultiplier:    plan.Multiplier("region"),
		LineMultiplier:      plan.Multiplier("line"),
		PeakMultiplier:      plan.Multiplier("peak"),
		OffPeakMultiplier:   plan.Multiplier("offpeak"),
		PricingRuleVersion:  sandboxTrialPricingRulePrefix + plan.PlanID,
	}
	if profile.PackageName == "" {
		profile.PackageName = "default"
	}
	if existing, getErr := h.store.GetAccountBillingProfile(ctx, s.UserID); getErr == nil && existing != nil {
		profile.BasePricePerByte = existing.BasePricePerByte
	} else if getErr != nil && !errors.Is(getErr, store.ErrUserNotFound) {
		return getErr
	}
	if err = h.store.UpsertAccountBillingProfile(ctx, profile); err != nil {
		return err
	}
	if err = h.restoreQuotaGroupForPlan(ctx, s.UserID, &sandboxPlan); err != nil {
		return err
	}
	remaining := trial.QuotaBytes - trial.UsedBytes
	if remaining < 0 {
		remaining = 0
	}
	q, err := h.store.GetAccountQuotaState(ctx, s.UserID)
	if err != nil && !errors.Is(err, store.ErrUserNotFound) {
		return err
	}
	if q == nil {
		q = &store.AccountQuotaState{
			AccountUUID: s.UserID,
		}
	}
	start := trial.StartedAt.UTC()
	end := trial.ExpiresAt.UTC()
	q.RemainingIncludedQuota = remaining
	q.RemainingHighSpeedQuota = 0
	q.PeriodStart = &start
	q.PeriodEnd = &end
	q.Arrears = false
	q.ArrearsSince = nil
	q.ThrottleState = "normal"
	q.SuspendState = "active"
	if !q.OperatorPaused {
		q.ProxyAccessState = "active"
	}
	q.QuotaExhaustedPause = false
	q.EffectiveAt = now.UTC()
	if err = h.store.UpsertAccountQuotaState(ctx, q); err != nil {
		return err
	}
	if err = h.supersedeActiveTrials(ctx, s.UserID); err != nil {
		return err
	}
	s.Meta["granted"] = true
	if err = h.store.UpsertSubscription(ctx, s); err != nil {
		return err
	}
	h.invalidateAgentUsersCache()
	return nil
}
