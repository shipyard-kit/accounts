package api

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"account/internal/store"
)

type subscriptionValidityRequest struct {
	ValidFrom  *string `json:"validFrom"`
	ValidUntil *string `json:"validUntil"`
}

func parseSubscriptionDate(value *string) (*time.Time, error) {
	if value == nil || strings.TrimSpace(*value) == "" {
		return nil, nil
	}
	parsed, err := time.Parse("2006-01-02", strings.TrimSpace(*value))
	if err != nil {
		return nil, errors.New("date must use YYYY-MM-DD")
	}
	parsed = parsed.UTC()
	return &parsed, nil
}

func subscriptionDateString(value *time.Time) any {
	if value == nil {
		return nil
	}
	return value.UTC().Format("2006-01-02")
}

// subscriptionValidityExpired treats the configured end date as inclusive.
// Manual validity expires at the following midnight UTC without a payment grace.
func subscriptionValidityExpired(user *store.User, now time.Time) bool {
	if user == nil || user.SubscriptionValidUntil == nil {
		return false
	}
	end := user.SubscriptionValidUntil.UTC()
	expiresAt := time.Date(end.Year(), end.Month(), end.Day()+1, 0, 0, 0, 0, time.UTC)
	return !now.UTC().Before(expiresAt)
}

// A local validity grant remains authoritative through its inclusive end date,
// but it cannot extend an active Stripe subscription.
func subscriptionValidityActive(user *store.User, now time.Time) bool {
	if user == nil || user.SubscriptionValidUntil == nil {
		return false
	}
	if user.SubscriptionValidFrom != nil && now.UTC().Before(user.SubscriptionValidFrom.UTC()) {
		return false
	}
	end := user.SubscriptionValidUntil.UTC()
	expiresAt := time.Date(end.Year(), end.Month(), end.Day()+1, 0, 0, 0, 0, time.UTC)
	return now.UTC().Before(expiresAt)
}

// ensureExpiredSubscriptionDowngrade is deliberately lazy and event-driven:
// every config sync and agent refresh evaluates the expiry, so no Xray or
// Caddy restart is needed. It only replaces the quota group and never deletes
// or disables the user record.
func (h *handler) ensureExpiredSubscriptionDowngrade(ctx context.Context, user *store.User) error {
	return h.reconcileSubscriptionAccessAt(ctx, user, time.Now().UTC())
}

const (
	subscriptionSweepPageSize = 100
	subscriptionSweepMaxUsers = 500
	subscriptionSweepInterval = time.Minute
	subscriptionSweepTimeout  = 2 * time.Minute
)

// ReconcileSubscriptionAccessBatch advances one bounded keyset batch. The
// cursor is the last successfully reconciled user ID; callers can persist it
// in memory and wrap to the beginning when the returned page is short.
func ReconcileSubscriptionAccessBatch(ctx context.Context, st store.Store, now time.Time, afterID string, maxUsers int) (string, int, error) {
	if maxUsers <= 0 || maxUsers > subscriptionSweepMaxUsers {
		return afterID, 0, errors.New("subscription sweep batch limit is out of range")
	}
	h := &handler{store: st}
	processed := 0
	cursor := afterID
	for processed < maxUsers {
		limit := subscriptionSweepPageSize
		if remaining := maxUsers - processed; limit > remaining {
			limit = remaining
		}
		users, err := st.ListUsersPage(ctx, cursor, limit)
		if err != nil {
			return cursor, processed, err
		}
		if len(users) == 0 {
			return "", processed, nil
		}
		for i := range users {
			user := &users[i]
			if err := h.reconcileSubscriptionAccessAt(ctx, user, now); err != nil {
				return cursor, processed, err
			}
			cursor = user.ID
			processed++
		}
		if len(users) < limit {
			return "", processed, nil
		}
	}
	return cursor, processed, nil
}

// StartSubscriptionAccessReconciler sweeps every account in bounded batches,
// independently of agent/client traffic. The cursor is intentionally
// process-local; restart begins a fresh pass and reconciliation is idempotent.
func StartSubscriptionAccessReconciler(ctx context.Context, st store.Store, logger *slog.Logger) {
	go func() {
		cursor := ""
		run := func() {
			batchCtx, cancel := context.WithTimeout(ctx, subscriptionSweepTimeout)
			defer cancel()
			next, count, err := ReconcileSubscriptionAccessBatch(batchCtx, st, time.Now().UTC(), cursor, subscriptionSweepMaxUsers)
			if err != nil {
				logger.Warn("subscription access reconciliation failed", "after_user_id", cursor, "err", err)
				return
			}
			cursor = next
			if count > 0 {
				logger.Info("subscription access reconciliation processed accounts", "accounts", count)
			}
		}
		run()
		ticker := time.NewTicker(subscriptionSweepInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				run()
			}
		}
	}()
}

func (h *handler) reconcileSubscriptionAccessAt(ctx context.Context, user *store.User, now time.Time) error {
	if user == nil {
		return nil
	}
	if store.HasReviewAccessAt(user, now) {
		return nil
	}
	subs, err := h.store.ListSubscriptionsByUser(ctx, user.ID)
	if err != nil {
		return err
	}
	for _, sub := range subs {
		if sub.Provider == "apple" {
			return h.store.WithAppleTx(ctx, user.ID, func(ctx context.Context) error { return h.reconcileAccessLocked(ctx, user, now) })
		}
	}
	return h.reconcileAccessRows(ctx, user, now, subs)
}

func (h *handler) reconcileAccessLocked(ctx context.Context, user *store.User, now time.Time) error {
	user, err := h.store.GetUserByID(ctx, user.ID)
	if err != nil {
		return err
	}
	if store.HasReviewAccessAt(user, now) {
		return nil
	}
	subs, err := h.store.ListSubscriptionsByUser(ctx, user.ID)
	if err != nil {
		return err
	}
	// Persist expiry even when an active website grant short-circuits access checks.
	hasActiveApple := false
	for i := range subs {
		s := &subs[i]
		if s.Provider != "apple" {
			continue
		}
		if isAppleSandboxSubscription(s) {
			trial, active, trialErr := h.isSandboxTrialActiveForUser(ctx, user.ID, subs, now)
			if trialErr != nil {
				return trialErr
			}
			if !active {
				if s.Status == "active" {
					if trial != nil && trial.Status == store.SandboxTrialStatusRevoked {
						s.Status = "revoked"
					} else {
						s.Status = "expired"
					}
					if err := h.store.UpsertSubscription(ctx, s); err != nil {
						return err
					}
				}
			} else if !strings.EqualFold(s.Status, "revoked") {
				hasActiveApple = true
			}
			continue
		}
		if s.Status == "active" && !now.Before(subscriptionMetaTime(s.Meta, "expiresAt")) {
			s.Status = "expired"
			if err := h.store.UpsertSubscription(ctx, s); err != nil {
				return err
			}
		} else if appleProductionActive(s, now) {
			hasActiveApple = true
		}
	}
	if hasActiveApple || !subscriptionValidityActive(user, now) {
		if handled, err := h.projectChannels(ctx, user.ID, subs, now); handled || err != nil {
			return err
		}
	}
	return h.reconcileAccessRows(ctx, user, now, subs)
}

func isNonSubscribedFreeOrTrialCandidate(user *store.User, profile *store.AccountBillingProfile, now time.Time) bool {
	if user == nil || store.IsRootRole(user.Role) || store.IsWhitelistFreeMember(user) {
		return false
	}
	if store.HasReviewAccessAt(user, now) || store.HasSubscriptionUnlimitedOverride(user, now) {
		return false
	}
	if store.MonthlyQuotaGroup(user) == store.MonthlyUnlimitedBetaQuotaGroup {
		return false
	}
	pkg := ""
	ruleUpper := ""
	if profile != nil {
		pkg = strings.ToLower(strings.TrimSpace(profile.PackageName))
		ruleUpper = strings.ToUpper(strings.TrimSpace(profile.PricingRuleVersion))
	}
	if hasMediaPassthroughEntitlement(user, pkg) || isCustomDedicatedUser(user, pkg) {
		return false
	}
	if profile != nil {
		if pkg == "whitelist" || ruleUpper == "PLAN:"+store.BillingPlanWhitelistFree {
			return false
		}
		if pkg == "free" || pkg == "trial" ||
			ruleUpper == "PLAN:"+store.BillingPlanFree ||
			ruleUpper == "PLAN:"+store.BillingPlanTrialOnce5GB {
			return true
		}
	}
	if store.IsOneTimeTrialMember(user) {
		return true
	}
	return store.MonthlyQuotaGroup(user) == store.MonthlyFreeQuotaLimitGroup
}

func (h *handler) reconcileAccessRows(ctx context.Context, user *store.User, now time.Time, subscriptions []store.Subscription) error {
	if err := h.ensureFreeQuotaPeriod(ctx, user, now); err != nil {
		return err
	}
	now = now.UTC()
	shouldDowngrade := subscriptionValidityExpired(user, now)
	quota, quotaErr := h.store.GetAccountQuotaState(ctx, user.ID)
	if quotaErr != nil && !errors.Is(quotaErr, store.ErrUserNotFound) {
		return quotaErr
	}
	profile, profileErr := h.store.GetAccountBillingProfile(ctx, user.ID)
	if profileErr != nil && !errors.Is(profileErr, store.ErrUserNotFound) {
		return profileErr
	}
	if !h.isRootAccount(user) && isNonSubscribedFreeOrTrialCandidate(user, profile, now) {
		if quota == nil || quota.RemainingIncludedQuota <= 0 {
			shouldDowngrade = true
		} else {
			var effectiveEnd time.Time
			if quota.PeriodEnd != nil {
				effectiveEnd = quota.PeriodEnd.UTC()
			} else if quota.PeriodStart != nil {
				effectiveEnd = quota.PeriodStart.UTC().Add(store.SandboxTrialDuration)
			} else if !user.CreatedAt.IsZero() {
				effectiveEnd = user.CreatedAt.UTC().Add(store.SandboxTrialDuration)
			}
			if !effectiveEnd.IsZero() && !now.Before(effectiveEnd) {
				shouldDowngrade = true
			}
		}
	}
	paymentGraceExpired := quota != nil && quota.Arrears && quota.ArrearsSince != nil && !now.Before(quota.ArrearsSince.Add(subscriptionGracePeriod()))
	if paymentGraceExpired {
		shouldDowngrade = true
	}
	var currentProd *store.Subscription
	var currentSandbox *store.Subscription
	var ended []*store.Subscription
	hasActiveStripe := false
	for i := range subscriptions {
		sub := &subscriptions[i]
		if sub.Provider == "apple" {
			if isAppleSandboxSubscription(sub) {
				if !strings.EqualFold(sub.Status, "revoked") {
					_, active, err := h.isSandboxTrialActiveForUser(ctx, user.ID, subscriptions, now)
					if err != nil {
						return err
					}
					if active {
						if currentSandbox == nil {
							currentSandbox = sub
						}
						continue
					}
				}
				if sub.Meta["granted"] == true {
					ended = append(ended, sub)
					shouldDowngrade = true
				}
				continue
			}
			if appleProductionActive(sub, now) {
				if currentProd == nil || subscriptionMetaTime(sub.Meta, "expiresAt").After(subscriptionMetaTime(currentProd.Meta, "expiresAt")) {
					currentProd = sub
				}
			} else if sub.Meta["granted"] == true {
				ended = append(ended, sub)
				shouldDowngrade = true
			}
			continue
		}
		if !strings.EqualFold(strings.TrimSpace(sub.Provider), "stripe") || !strings.EqualFold(strings.TrimSpace(sub.Kind), "subscription") {
			continue
		}
		status := strings.ToLower(strings.TrimSpace(sub.Status))
		periodEnd, endErr := h.subscriptionEffectivePeriodEnd(ctx, sub)
		if endErr != nil {
			return endErr
		}
		if status == "active" || status == "trialing" {
			if periodEnd.IsZero() {
				if !missingStripePeriodRetryExpired(sub, now) {
					return nil
				}
				shouldDowngrade = true
				continue
			}
			if now.Before(periodEnd) {
				return nil
			}
			if quota != nil && quota.Arrears && quota.ArrearsSince != nil && !paymentGraceExpired {
				return nil
			}
			shouldDowngrade = true
		}
		if status == "past_due" {
			if !periodEnd.IsZero() && now.Before(periodEnd) {
				return nil
			}
			if quota == nil || !quota.Arrears || quota.ArrearsSince == nil || !paymentGraceExpired {
				return nil // An untracked dunning start must not revoke access.
			}
			shouldDowngrade = true
		}
		if status == "canceling" || status == "cancelled" || status == "canceled" {
			if periodEnd.IsZero() && sub.CancelledAt != nil {
				periodEnd = sub.CancelledAt.UTC()
			}
			if periodEnd.IsZero() {
				if !missingStripePeriodRetryExpired(sub, now) {
					return nil
				}
				shouldDowngrade = true
				continue
			}
			if !periodEnd.IsZero() {
				if now.Before(periodEnd) {
					return nil
				}

				shouldDowngrade = true
			}
		}
	}
	// An active paid Apple IAP subscription must be granted even when the user
	// also carries a manual subscription_valid_until grant. Manual validity
	// still prevents downgrading expired records when no Apple grant applies.
	if quota != nil && quota.ProxyAccessState != "paused" && profile != nil && isSandboxTrialPricingRule(profile.PricingRuleVersion) {
		if currentSandbox == nil && currentProd == nil {
			shouldDowngrade = true
		}
	}
	// Priority: active Production Apple > active Stripe > active Sandbox trial > manual validity > downgrade.
	_ = hasActiveStripe
	if currentProd != nil {
		return h.grantAppleAt(ctx, currentProd, now)
	}
	if currentSandbox != nil {
		return h.grantAppleAt(ctx, currentSandbox, now)
	}
	// A current manual validity grant outranks an expired Stripe record. The
	// billing profile and quota rows are projections; they never establish
	// entitlement on their own.
	if subscriptionValidityActive(user, now) {
		return nil
	}
	if !shouldDowngrade {
		return nil
	}

	if err := h.clearPendingCancelIfNoCancelingSub(ctx, user.ID); err != nil {
		return err
	}
	if err := h.pauseTrafficOrFallbackWhitelist(ctx, user.ID); err != nil {
		return err
	}
	for _, sub := range ended {
		sub.Meta["granted"] = false
		if err := h.store.UpsertSubscription(ctx, sub); err != nil {
			return err
		}
	}
	return nil
}

func subscriptionMetaTime(meta map[string]any, key string) time.Time {
	value, ok := meta[key].(string)
	if !ok {
		return time.Time{}
	}
	parsed, err := time.Parse(time.RFC3339, strings.TrimSpace(value))
	if err != nil {
		return time.Time{}
	}
	return parsed.UTC()
}

func missingStripePeriodRetryExpired(sub *store.Subscription, now time.Time) bool {
	if sub == nil {
		return true
	}
	firstObserved := sub.CreatedAt
	if firstObserved.IsZero() {
		firstObserved = sub.UpdatedAt
	}
	return !firstObserved.IsZero() && !now.UTC().Before(firstObserved.UTC().Add(missingStripePeriodRetryWindow))
}

func (h *handler) updateSubscriptionValidity(c *gin.Context) {
	if _, ok := h.requireAdminPermission(c, permissionAdminUsersRoleWrite); !ok {
		return
	}

	userID := strings.TrimSpace(c.Param("userId"))
	if userID == "" {
		respondError(c, http.StatusBadRequest, "userId_required", "userId is required")
		return
	}

	var req subscriptionValidityRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		respondError(c, http.StatusBadRequest, "invalid_request", "invalid request payload")
		return
	}
	validFrom, err := parseSubscriptionDate(req.ValidFrom)
	if err != nil {
		respondError(c, http.StatusBadRequest, "invalid_date", err.Error())
		return
	}
	validUntil, err := parseSubscriptionDate(req.ValidUntil)
	if err != nil {
		respondError(c, http.StatusBadRequest, "invalid_date", err.Error())
		return
	}
	if validFrom != nil && validUntil != nil && validUntil.Before(*validFrom) {
		respondError(c, http.StatusBadRequest, "invalid_date_range", "validUntil must be on or after validFrom")
		return
	}

	user, err := h.store.GetUserByID(c.Request.Context(), userID)
	if err != nil {
		if errors.Is(err, store.ErrUserNotFound) {
			respondError(c, http.StatusNotFound, "user_not_found", "user not found")
			return
		}
		respondError(c, http.StatusInternalServerError, "user_lookup_failed", "failed to fetch user")
		return
	}
	if h.isRootAccount(user) {
		respondError(c, http.StatusForbidden, "root_protected", "root account subscription validity cannot be modified")
		return
	}

	user.SubscriptionValidFrom = validFrom
	user.SubscriptionValidUntil = validUntil
	if err := h.store.UpdateUser(c.Request.Context(), user); err != nil {
		respondError(c, http.StatusInternalServerError, "update_failed", "failed to update subscription validity")
		return
	}
	if err := h.ensureExpiredSubscriptionDowngradeWithContext(c, user); err != nil {
		respondError(c, http.StatusInternalServerError, "downgrade_failed", "failed to apply expired subscription downgrade")
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"message": "subscription validity updated",
		"user":    sanitizeUser(user, nil),
		"subscriptionValidity": gin.H{
			"validFrom":  subscriptionDateString(user.SubscriptionValidFrom),
			"validUntil": subscriptionDateString(user.SubscriptionValidUntil),
		},
	})
}

func (h *handler) ensureExpiredSubscriptionDowngradeWithContext(c *gin.Context, user *store.User) error {
	return h.ensureExpiredSubscriptionDowngrade(c.Request.Context(), user)
}

func (h *handler) subscriptionEffectivePeriodEnd(ctx context.Context, sub *store.Subscription) (time.Time, error) {
	if sub == nil {
		return time.Time{}, nil
	}
	base := subscriptionMetaTime(sub.Meta, "expiresAt")
	extended, err := h.store.ReferralExtensionEnd(ctx, sub.ID)
	if err != nil {
		return time.Time{}, err
	}
	if !extended.IsZero() {
		// For XConnect subscriptions the verified paid invoice periods, plus
		// applied extension ledger, are authoritative. Stripe's current
		// subscription snapshot can include a renewal that later failed payment.
		return extended.UTC(), nil
	}
	return base, nil
}
