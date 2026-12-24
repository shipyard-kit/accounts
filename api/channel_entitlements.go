package api

import (
	"context"
	"errors"
	"strings"
	"time"

	"account/internal/store"
)

// Both paid Stripe callbacks run after invoice verification. Keep remote calls
// outside the lock, then reread local receipts before changing either bucket.
func (h *handler) projectStripe(ctx context.Context, id string, apply func(context.Context) error) error {
	return h.store.WithAppleTx(ctx, id, func(ctx context.Context) error {
		rows, err := h.store.ListSubscriptionsByUser(ctx, id)
		if err != nil {
			return err
		}
		if handled, err := h.projectChannels(ctx, id, rows, time.Now().UTC()); handled || err != nil {
			return err
		}
		return apply(ctx)
	})
}

type channelGrant struct {
	sub        *store.Subscription
	plan       *store.BillingPlan
	start, end time.Time
	isSandbox  bool
}

func (g channelGrant) priorityRank() int {
	if g.isSandbox {
		return 1
	}
	return 2
}

func (g channelGrant) outranks(old channelGrant) bool {
	if old.plan == nil {
		return true
	}
	if a, b := g.priorityRank(), old.priorityRank(); a != b {
		return a > b
	}
	if a, b := planTierRank(g.plan), planTierRank(old.plan); a != b {
		return a > b
	}
	if g.sub.Provider != old.sub.Provider {
		return g.sub.Provider == "stripe"
	}
	if !g.end.Equal(old.end) {
		return g.end.After(old.end)
	}
	return g.sub.ExternalID < old.sub.ExternalID
}

// Leave Stripe-only dunning and Apple-only renewals to their native paths.
// A previously selected Apple receipt must also participate on expiry so
// an unexpired Stripe grant is restored instead of merely preventing a pause.
func (h *handler) projectChannels(ctx context.Context, id string, rows []store.Subscription, now time.Time) (bool, error) {
	var apple, web bool
	for i := range rows {
		s := &rows[i]
		if s.Provider == "apple" {
			active, err := h.isAppleSubscriptionActive(ctx, s, now)
			if err != nil {
				return false, err
			}
			if active || s.Meta["granted"] == true {
				apple = true
			}
		}
		if s.Provider == "stripe" && s.Kind == "subscription" {
			web = true
		}
	}
	if !apple || !web {
		return false, nil
	}
	var best channelGrant
	for i := range rows {
		s := &rows[i]
		g := channelGrant{sub: s}
		switch s.Provider {
		case "apple":
			if isAppleSandboxSubscription(s) {
				trial, active, err := h.isSandboxTrialActiveForUser(ctx, id, rows, now)
				if err != nil {
					return false, err
				}
				if !active || trial == nil {
					continue
				}
				g.isSandbox = true
				g.start = trial.StartedAt.UTC()
				g.end = trial.ExpiresAt.UTC()
			} else {
				if !appleProductionActive(s, now) {
					continue
				}
				g.start = subscriptionMetaTime(s.Meta, "purchaseDate")
				g.end = subscriptionMetaTime(s.Meta, "expiresAt")
			}
		case "stripe":
			if s.Kind != "subscription" || s.Meta["replaced_by_subscription_id"] != nil {
				continue
			}
			switch strings.ToLower(s.Status) {
			case "active", "canceling", "cancelled", "canceled", "past_due":
			default:
				continue
			}
			var err error
			if strings.EqualFold(s.Status, "past_due") {
				// An unpaid provider renewal cannot extend the verified paid tail.
				g.end, err = h.store.ReferralExtensionEnd(ctx, s.ID)
			} else {
				g.end, err = h.subscriptionEffectivePeriodEnd(ctx, s)
			}
			if err != nil {
				return false, err
			}
			g.start = subscriptionMetaTime(s.Meta, "startsAt")
			if !now.Before(g.end) || now.Before(g.start) {
				continue
			}
			// Legacy records without a plan cannot safely be repriced.
			if s.PlanID == "" {
				return true, nil
			}
		default:
			continue
		}
		plan, err := h.store.GetBillingPlan(ctx, s.PlanID)
		if errors.Is(err, store.ErrBillingPlanNotFound) && s.Provider == "stripe" {
			// An archived website SKU can still have an existing paid projection.
			p, e := h.store.GetAccountBillingProfile(ctx, id)
			if e == nil && p != nil && p.PricingRuleVersion == "plan:"+s.PlanID {
				plan = &store.BillingPlan{PlanID: s.PlanID, PackageName: p.PackageName, IncludedQuotaBytes: p.IncludedQuotaBytes, HighSpeedQuotaBytes: p.HighSpeedQuotaBytes}
				err = nil
			} else if e != nil {
				return false, e
			}
		}
		if err != nil {
			return false, err
		}
		g.plan = plan
		if s.Provider == "stripe" && strings.EqualFold(plan.PriceUnit, "year") {
			g.start, g.end = naturalMonthPeriod(now)
		}
		if g.outranks(best) {
			best = g
		}
	}
	if best.plan == nil {
		return false, nil
	}
	if best.isSandbox {
		if err := h.grantAppleSandboxTrial(ctx, best.sub, now); err != nil {
			return true, err
		}
	} else if err := h.applyChannelGrant(ctx, id, best); err != nil {
		return true, err
	}
	for i := range rows {
		s := &rows[i]
		if s.Provider != "apple" {
			continue
		}
		selected := s == best.sub
		if (s.Meta["granted"] == true) == selected {
			continue
		}
		s.Meta["granted"] = selected
		if err := h.store.UpsertSubscription(ctx, s); err != nil {
			return true, err
		}
	}
	return true, nil
}

func (h *handler) applyChannelGrant(ctx context.Context, id string, g channelGrant) error {
	p, err := h.store.GetAccountBillingProfile(ctx, id)
	if err != nil && !errors.Is(err, store.ErrUserNotFound) {
		return err
	}
	q, err := h.store.GetAccountQuotaState(ctx, id)
	if err != nil && !errors.Is(err, store.ErrUserNotFound) {
		return err
	}
	if g.start.IsZero() {
		if q != nil && q.PeriodStart != nil && q.PeriodStart.Before(g.end) {
			g.start = *q.PeriodStart
		} else {
			return errors.New("missing paid subscription period start")
		}
	}
	overlap := p != nil && !isBaselineNonPaidRule(p.PricingRuleVersion) && q != nil && q.PeriodStart != nil && q.PeriodEnd != nil && g.start.Before(*q.PeriodEnd) && q.PeriodStart.Before(g.end)
	if overlap && p.PricingRuleVersion == "plan:"+g.plan.PlanID && q.PeriodEnd.Equal(g.end) && !q.Arrears {
		return nil
	}
	if err := h.applyPlanEntitlements(ctx, id, g.plan); err != nil {
		return err
	}
	if err := h.restoreQuotaGroupForPlan(ctx, id, g.plan); err != nil {
		return err
	}
	if overlap {
		// The two buckets are independent. Switching provider is not a renewal.
		remaining := func(target, previous, left int64) int64 { return max(0, target-max(0, previous-left)) }
		q.RemainingIncludedQuota = remaining(g.plan.IncludedQuotaBytes, p.IncludedQuotaBytes, q.RemainingIncludedQuota)
		q.RemainingHighSpeedQuota = remaining(g.plan.HighSpeedQuotaBytes, p.HighSpeedQuotaBytes, q.RemainingHighSpeedQuota)
		q.PeriodStart, q.PeriodEnd = &g.start, &g.end
		q.Arrears, q.ArrearsSince = false, nil
		q.ThrottleState, q.SuspendState = "normal", "active"
		if !q.OperatorPaused {
			q.ProxyAccessState = "active"
		}
		q.EffectiveAt = time.Now().UTC()
		if err := h.store.UpsertAccountQuotaState(ctx, q); err != nil {
			return err
		}
		h.invalidateAgentUsersCache()
	} else if err := h.resetQuotaForPlan(ctx, id, g.plan, g.start, g.end); err != nil {
		return err
	}
	return h.supersedeActiveTrials(ctx, id)
}
