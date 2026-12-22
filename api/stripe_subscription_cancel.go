package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"account/internal/store"
)

var (
	errSubscriptionAlreadyEnded        = errors.New("subscription has already ended")
	errSubscriptionNotResumable        = errors.New("subscription is not eligible to be resumed")
	errSubscriptionOwnershipMismatch   = errors.New("subscription ownership mismatch")
	errSubscriptionRefundReviewPending = errors.New("refund review is pending")
)

func subscriptionCancelCycle(sub *store.Subscription) int {
	if sub == nil || sub.Meta == nil {
		return 0
	}
	raw := strings.TrimSpace(subscriptionMetaString(sub.Meta, "resumeCount"))
	if raw == "" {
		return 0
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 0 {
		return 0
	}
	return n
}

func cancelOperationKey(sub *store.Subscription) string {
	cycle := subscriptionCancelCycle(sub)
	if cycle == 0 {
		return "subscription-cancel:" + sub.ID
	}
	return fmt.Sprintf("subscription-cancel:%s:r%d", sub.ID, cycle)
}

func resumeOperationKey(sub *store.Subscription) string {
	nextCycle := subscriptionCancelCycle(sub) + 1
	return fmt.Sprintf("subscription-resume:%s:r%d", sub.ID, nextCycle)
}

func hasLiveCancelingStripeSubscription(subs []store.Subscription, now time.Time) bool {
	for i := range subs {
		sub := &subs[i]
		if !strings.EqualFold(strings.TrimSpace(sub.Provider), "stripe") || !strings.EqualFold(strings.TrimSpace(sub.Kind), "subscription") {
			continue
		}
		if !strings.EqualFold(strings.TrimSpace(sub.Status), "canceling") {
			continue
		}
		end := subscriptionMetaTime(sub.Meta, "expiresAt")
		if end.IsZero() || now.Before(end) {
			return true
		}
	}
	return false
}

// clearPendingCancelIfNoCancelingSub clears a pending FREE/PAUSED cancellation
// marker once no live canceling Stripe subscription remains for the user, so
// the user can re-subscribe or resume normal plan changes.
func (h *handler) clearPendingCancelIfNoCancelingSub(ctx context.Context, userID string) error {
	if h == nil || h.store == nil || strings.TrimSpace(userID) == "" {
		return nil
	}
	lifecycle, err := h.store.GetSubscriptionLifecycle(ctx, userID)
	if err != nil {
		return err
	}
	if lifecycle == nil || lifecycle.OperationID != "" {
		return nil
	}
	pending := strings.ToUpper(strings.TrimSpace(lifecycle.PendingPlanID))
	if pending != store.BillingPlanFree && pending != store.BillingPlanPaused {
		return nil
	}
	subs, err := h.store.ListSubscriptionsByUser(ctx, userID)
	if err != nil {
		return err
	}
	if hasLiveCancelingStripeSubscription(subs, time.Now().UTC()) {
		return nil
	}
	if err := h.store.ClearPendingSubscriptionChange(ctx, userID); err != nil {
		slog.Warn("failed to clear stale pending subscription cancellation", "userID", userID, "err", err)
		return err
	}
	return nil
}

// reconcilePendingLifecycleOperation self-heals a wedged cancel/resume
// operation by checking Stripe's authoritative subscription state, and clears
// stale pending-cancellation markers after a subscription has ended or resumed.
func (h *handler) reconcilePendingLifecycleOperation(ctx context.Context, userID string) {
	if h == nil || h.store == nil || strings.TrimSpace(userID) == "" {
		return
	}
	lifecycle, err := h.store.GetSubscriptionLifecycle(ctx, userID)
	if err != nil || lifecycle == nil {
		return
	}
	if lifecycle.OperationID != "" {
		op, opErr := h.store.GetFinanceOperationByID(ctx, lifecycle.OperationID)
		if opErr == nil && op != nil && op.Status == store.FinanceOperationInProgress &&
			(op.OperationType == "subscription_cancel" || op.OperationType == "subscription_resume") {
			h.reconcileInProgressCancelOrResume(ctx, userID, op)
		}
	}
	h.clearPendingCancelIfNoCancelingSub(ctx, userID)
}

func (h *handler) reconcileInProgressCancelOrResume(ctx context.Context, userID string, op *store.FinanceOperation) {
	var req struct {
		SubscriptionID string `json:"subscriptionId"`
		ExternalID     string `json:"externalId"`
	}
	if json.Unmarshal(op.Request, &req) != nil || strings.TrimSpace(req.ExternalID) == "" {
		if time.Since(op.CreatedAt) > 30*time.Second {
			_ = h.store.FinishSubscriptionAction(ctx, userID, op.ID, "", json.RawMessage(`{"outcome":"invalid_request_released"}`), false, "", nil)
		}
		return
	}
	subs, err := h.store.ListSubscriptionsByUser(ctx, userID)
	if err != nil {
		return
	}
	var sub *store.Subscription
	for i := range subs {
		if strings.TrimSpace(subs[i].ExternalID) == strings.TrimSpace(req.ExternalID) {
			sub = &subs[i]
			break
		}
	}
	if sub == nil {
		if time.Since(op.CreatedAt) > 30*time.Second {
			_ = h.store.FinishSubscriptionAction(ctx, userID, op.ID, "", json.RawMessage(`{"outcome":"subscription_missing_released"}`), false, "", nil)
		}
		return
	}

	remote, _, resolvedProfile, fetchErr := h.fetchStripeSubscriptionForLocal(ctx, sub)
	if fetchErr != nil {
		if isStripeNotFoundError(fetchErr) && time.Since(op.CreatedAt) > 30*time.Second {
			_ = h.store.FinishSubscriptionAction(ctx, userID, op.ID, "", json.RawMessage(`{"outcome":"provider_not_found_released"}`), false, "", nil)
		}
		return
	}
	if !stripeSubscriptionOwnedByLocal(remote, sub) {
		if time.Since(op.CreatedAt) > 30*time.Second {
			_ = h.store.FinishSubscriptionAction(ctx, userID, op.ID, "", json.RawMessage(`{"outcome":"ownership_mismatch_released"}`), false, "", nil)
		}
		return
	}

	now := time.Now().UTC()
	if strings.EqualFold(remote.Status, "canceled") || strings.EqualFold(remote.Status, "incomplete_expired") {
		h.markLocalSubscriptionCancelled(ctx, sub, resolvedProfile, now)
		if op.OperationType == "subscription_cancel" {
			receipt, _ := json.Marshal(map[string]any{"outcome": "already_cancelled"})
			_ = h.store.FinishSubscriptionAction(ctx, userID, op.ID, sub.ExternalID, receipt, true, "", nil)
		} else {
			receipt, _ := json.Marshal(map[string]any{"outcome": "already_cancelled"})
			_ = h.store.FinishSubscriptionAction(ctx, userID, op.ID, "", receipt, false, "", nil)
		}
		return
	}

	_, end := subscriptionPeriod(remote)
	switch op.OperationType {
	case "subscription_cancel":
		if remote.CancelAtPeriodEnd && end.After(now) {
			h.applyLocalCancelingState(ctx, sub, resolvedProfile, end)
			effective := end.UTC()
			receipt, _ := json.Marshal(map[string]any{"outcome": "cancel_scheduled", "effectiveAt": effective})
			_ = h.store.FinishSubscriptionAction(ctx, userID, op.ID, sub.ExternalID, receipt, true, store.BillingPlanFree, &effective)
		} else if !remote.CancelAtPeriodEnd && time.Since(op.CreatedAt) > 30*time.Second {
			receipt, _ := json.Marshal(map[string]any{"outcome": "not_submitted"})
			_ = h.store.FinishSubscriptionAction(ctx, userID, op.ID, "", receipt, false, "", nil)
		}
	case "subscription_resume":
		if !remote.CancelAtPeriodEnd && (strings.EqualFold(remote.Status, "active") || strings.EqualFold(remote.Status, "trialing")) {
			h.applyLocalResumedState(ctx, sub, resolvedProfile, remote.Status, end, subscriptionCancelCycle(sub)+1)
			receipt, _ := json.Marshal(map[string]any{"outcome": "resumed"})
			_ = h.store.FinishSubscriptionAction(ctx, userID, op.ID, sub.ExternalID, receipt, true, "", nil)
		} else if remote.CancelAtPeriodEnd && time.Since(op.CreatedAt) > 30*time.Second {
			receipt, _ := json.Marshal(map[string]any{"outcome": "not_submitted"})
			_ = h.store.FinishSubscriptionAction(ctx, userID, op.ID, "", receipt, false, "", nil)
		}
	}
}

func (h *handler) markLocalSubscriptionCancelled(ctx context.Context, sub *store.Subscription, resolvedProfile string, now time.Time) {
	sub.Status = "cancelled"
	if sub.CancelledAt == nil {
		cancelledAt := now.UTC()
		sub.CancelledAt = &cancelledAt
	}
	if sub.Meta == nil {
		sub.Meta = make(map[string]any)
	}
	sub.Meta["cancelAtPeriodEnd"] = "false"
	if resolvedProfile != "" {
		sub.Meta["stripe_profile"] = resolvedProfile
	}
	if err := h.store.UpsertSubscription(ctx, sub); err != nil {
		slog.Warn("failed to persist cancelled subscription state", "userID", sub.UserID, "externalID", sub.ExternalID, "err", err)
	}
	if user, err := h.store.GetUserByID(ctx, sub.UserID); err == nil && user != nil {
		_ = h.reconcileSubscriptionAccessAt(ctx, user, now)
	}
	h.invalidateAgentUsersCache()
}

func (h *handler) applyLocalCancelingState(ctx context.Context, sub *store.Subscription, resolvedProfile string, end time.Time) error {
	sub.Status = "canceling"
	if sub.Meta == nil {
		sub.Meta = make(map[string]any)
	}
	sub.Meta["cancelAtPeriodEnd"] = "true"
	if !end.IsZero() {
		sub.Meta["expiresAt"] = end.UTC().Format(time.RFC3339)
	}
	if resolvedProfile != "" {
		sub.Meta["stripe_profile"] = resolvedProfile
	}
	if err := h.store.UpsertSubscription(ctx, sub); err != nil {
		return err
	}
	h.invalidateAgentUsersCache()
	return nil
}

func (h *handler) applyLocalResumedState(ctx context.Context, sub *store.Subscription, resolvedProfile, remoteStatus string, end time.Time, resumeCount int) error {
	status := strings.ToLower(strings.TrimSpace(remoteStatus))
	if status != "trialing" {
		status = "active"
	}
	sub.Status = status
	sub.CancelledAt = nil
	if sub.Meta == nil {
		sub.Meta = make(map[string]any)
	}
	sub.Meta["cancelAtPeriodEnd"] = "false"
	if resumeCount > 0 {
		sub.Meta["resumeCount"] = strconv.Itoa(resumeCount)
	}
	if !end.IsZero() {
		sub.Meta["expiresAt"] = end.UTC().Format(time.RFC3339)
	}
	if resolvedProfile != "" {
		sub.Meta["stripe_profile"] = resolvedProfile
	}
	if err := h.store.UpsertSubscription(ctx, sub); err != nil {
		return err
	}
	h.invalidateAgentUsersCache()
	return nil
}

func isStripeClientValidationError(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "invalid_request_error") ||
		strings.Contains(msg, "resource_missing") ||
		strings.Contains(msg, "a canceled subscription can only update")
}

// Cancellation is separate from change cooldown. An ambiguous provider result
// stays reserved; retries query before replay and never wedge pre-submit checks.
func (h *handler) cancelStripeSubscription(ctx context.Context, sub *store.Subscription) error {
	h.reconcilePendingLifecycleOperation(ctx, sub.UserID)

	key := cancelOperationKey(sub)
	if existing, err := h.store.GetFinanceOperation(ctx, key); err == nil && existing != nil {
		if existing.Status == store.FinanceOperationSucceeded &&
			(strings.EqualFold(sub.Status, "canceling") || strings.EqualFold(sub.Status, "cancelled")) {
			return nil
		}
		if existing.Status == store.FinanceOperationFailed {
			key = fmt.Sprintf("%s:a%d", key, time.Now().UTC().UnixNano())
		}
	}

	remote, client, resolvedProfile, err := h.fetchStripeSubscriptionForLocal(ctx, sub)
	if err != nil {
		return err
	}
	if !stripeSubscriptionOwnedByLocal(remote, sub) {
		return errSubscriptionOwnershipMismatch
	}
	now := time.Now().UTC()
	if strings.EqualFold(remote.Status, "canceled") || strings.EqualFold(remote.Status, "incomplete_expired") {
		h.markLocalSubscriptionCancelled(ctx, sub, resolvedProfile, now)
		h.clearPendingCancelIfNoCancelingSub(ctx, sub.UserID)
		return nil
	}

	raw, _ := json.Marshal(map[string]string{"subscriptionId": sub.ID, "externalId": sub.ExternalID})
	op, err := h.store.ReserveSubscriptionAction(ctx, sub.UserID, key, "cancel", raw)
	if err != nil {
		return err
	}
	if op.Status == store.FinanceOperationSucceeded {
		if remote.CancelAtPeriodEnd {
			_, end := subscriptionPeriod(remote)
			_ = h.applyLocalCancelingState(ctx, sub, resolvedProfile, end)
		}
		return nil
	}
	if op.Status == store.FinanceOperationFailed {
		return errors.New("cancellation requires audited investigation")
	}

	releasePreSubmit := func() {
		_ = h.store.FinishSubscriptionAction(context.WithoutCancel(ctx), sub.UserID, op.ID, "", json.RawMessage(`{"outcome":"not_submitted"}`), false, "", nil)
	}

	if customerIDFromAny(remote.Schedule) != "" {
		scheduleID := customerIDFromAny(remote.Schedule)
		var schedule renewalSchedule
		if err = client.doJSON(ctx, http.MethodGet, "/subscription_schedules/"+url.PathEscape(scheduleID), &schedule); err != nil {
			releasePreSubmit()
			return err
		}
		if schedule.Subscription != remote.ID || schedule.Metadata["portal_renewal_user"] != sub.UserID || schedule.Metadata["portal_renewal_key"] == "" {
			releasePreSubmit()
			return errors.New("schedule ownership requires investigation before cancellation")
		}
		var released renewalSchedule
		if err = client.doForm(ctx, http.MethodPost, "/subscription_schedules/"+url.PathEscape(scheduleID)+"/release", url.Values{"preserve_cancel_date": {"true"}}, &released, key+":release"); err != nil {
			if isStripeClientValidationError(err) {
				releasePreSubmit()
			}
			return err
		}
		if released.Status != "released" || released.ReleasedSubscription != sub.ExternalID {
			return errors.New("schedule release not confirmed")
		}
		remote, err = client.fetchSubscription(ctx, sub.ExternalID)
		if err != nil {
			return err
		}
		if !stripeSubscriptionOwnedByLocal(remote, sub) || customerIDFromAny(remote.Schedule) != "" {
			return errors.New("subscription release ownership mismatch")
		}
	}

	if !remote.CancelAtPeriodEnd {
		var idempotencyKey []string
		if age := time.Since(op.CreatedAt); age >= 0 && age <= 20*time.Minute {
			idempotencyKey = []string{key}
		}
		if err = client.doForm(ctx, http.MethodPost, "/subscriptions/"+url.PathEscape(sub.ExternalID), url.Values{"cancel_at_period_end": {"true"}}, &remote, idempotencyKey...); err != nil {
			if isStripeClientValidationError(err) {
				if latest, fetchErr := client.fetchSubscription(ctx, sub.ExternalID); fetchErr == nil && latest != nil &&
					(strings.EqualFold(latest.Status, "canceled") || strings.EqualFold(latest.Status, "incomplete_expired")) {
					h.markLocalSubscriptionCancelled(ctx, sub, resolvedProfile, time.Now().UTC())
					receipt, _ := json.Marshal(map[string]any{"outcome": "already_cancelled"})
					return h.store.FinishSubscriptionAction(context.WithoutCancel(ctx), sub.UserID, op.ID, sub.ExternalID, receipt, true, "", nil)
				}
				releasePreSubmit()
			}
			return err
		}
	}

	_, end := subscriptionPeriod(remote)
	if strings.EqualFold(remote.Status, "canceled") || strings.EqualFold(remote.Status, "incomplete_expired") {
		h.markLocalSubscriptionCancelled(ctx, sub, resolvedProfile, time.Now().UTC())
		receipt, _ := json.Marshal(map[string]any{"outcome": "already_cancelled"})
		return h.store.FinishSubscriptionAction(context.WithoutCancel(ctx), sub.UserID, op.ID, sub.ExternalID, receipt, true, "", nil)
	}
	if remote.ID != sub.ExternalID || !remote.CancelAtPeriodEnd || !end.After(time.Now().UTC()) {
		if !remote.CancelAtPeriodEnd {
			releasePreSubmit()
		}
		return errors.New("cancellation has not been confirmed for a valid paid term")
	}
	if err = h.applyLocalCancelingState(ctx, sub, resolvedProfile, end); err != nil {
		return err
	}
	effective := end.UTC()
	receipt, _ := json.Marshal(map[string]any{"outcome": "cancel_scheduled", "effectiveAt": effective})
	return h.store.FinishSubscriptionAction(context.WithoutCancel(ctx), sub.UserID, op.ID, sub.ExternalID, receipt, true, store.BillingPlanFree, &effective)
}

// resumeStripeSubscription clears cancel_at_period_end on an active/trialing
// Stripe subscription so automatic renewal continues without interruption.
func (h *handler) resumeStripeSubscription(ctx context.Context, sub *store.Subscription) error {
	h.reconcilePendingLifecycleOperation(ctx, sub.UserID)

	remote, client, resolvedProfile, err := h.fetchStripeSubscriptionForLocal(ctx, sub)
	if err != nil {
		return err
	}
	if !stripeSubscriptionOwnedByLocal(remote, sub) {
		return errSubscriptionOwnershipMismatch
	}
	now := time.Now().UTC()
	if strings.EqualFold(remote.Status, "canceled") || strings.EqualFold(remote.Status, "incomplete_expired") {
		h.markLocalSubscriptionCancelled(ctx, sub, resolvedProfile, now)
		h.clearPendingCancelIfNoCancelingSub(ctx, sub.UserID)
		return errSubscriptionAlreadyEnded
	}
	if !strings.EqualFold(remote.Status, "active") && !strings.EqualFold(remote.Status, "trialing") {
		return errSubscriptionNotResumable
	}

	_, end := subscriptionPeriod(remote)
	if !remote.CancelAtPeriodEnd {
		cycle := subscriptionCancelCycle(sub)
		if strings.EqualFold(sub.Status, "canceling") {
			cycle++
		}
		if err = h.applyLocalResumedState(ctx, sub, resolvedProfile, remote.Status, end, cycle); err != nil {
			return err
		}
		h.clearPendingCancelIfNoCancelingSub(ctx, sub.UserID)
		return nil
	}

	lifecycle, err := h.store.GetSubscriptionLifecycle(ctx, sub.UserID)
	if err != nil {
		return err
	}
	if lifecycle != nil && lifecycle.RefundReviewPending {
		return errSubscriptionRefundReviewPending
	}

	nextCycle := subscriptionCancelCycle(sub) + 1
	key := resumeOperationKey(sub)
	if existing, err := h.store.GetFinanceOperation(ctx, key); err == nil && existing != nil && existing.Status == store.FinanceOperationFailed {
		key = fmt.Sprintf("%s:a%d", key, time.Now().UTC().UnixNano())
	}

	raw, _ := json.Marshal(map[string]string{"subscriptionId": sub.ID, "externalId": sub.ExternalID})
	op, err := h.store.ReserveSubscriptionAction(ctx, sub.UserID, key, "resume", raw)
	if err != nil {
		return err
	}
	if op.Status == store.FinanceOperationSucceeded {
		if !remote.CancelAtPeriodEnd {
			_ = h.applyLocalResumedState(ctx, sub, resolvedProfile, remote.Status, end, nextCycle)
		}
		return nil
	}
	if op.Status == store.FinanceOperationFailed {
		return errors.New("subscription resume requires audited investigation")
	}

	releasePreSubmit := func() {
		_ = h.store.FinishSubscriptionAction(context.WithoutCancel(ctx), sub.UserID, op.ID, "", json.RawMessage(`{"outcome":"not_submitted"}`), false, "", nil)
	}

	var idempotencyKey []string
	if age := time.Since(op.CreatedAt); age >= 0 && age <= 20*time.Minute {
		idempotencyKey = []string{key}
	}
	if err = client.doForm(ctx, http.MethodPost, "/subscriptions/"+url.PathEscape(sub.ExternalID), url.Values{"cancel_at_period_end": {"false"}}, &remote, idempotencyKey...); err != nil {
		if isStripeClientValidationError(err) {
			if latest, fetchErr := client.fetchSubscription(ctx, sub.ExternalID); fetchErr == nil && latest != nil &&
				(strings.EqualFold(latest.Status, "canceled") || strings.EqualFold(latest.Status, "incomplete_expired")) {
				h.markLocalSubscriptionCancelled(ctx, sub, resolvedProfile, time.Now().UTC())
				releasePreSubmit()
				h.clearPendingCancelIfNoCancelingSub(ctx, sub.UserID)
				return errSubscriptionAlreadyEnded
			}
			releasePreSubmit()
		}
		return err
	}

	if remote.ID != sub.ExternalID || remote.CancelAtPeriodEnd ||
		(!strings.EqualFold(remote.Status, "active") && !strings.EqualFold(remote.Status, "trialing")) {
		if remote.CancelAtPeriodEnd {
			releasePreSubmit()
		}
		return errors.New("subscription resume has not been confirmed by Stripe")
	}

	_, end = subscriptionPeriod(remote)
	if err = h.applyLocalResumedState(ctx, sub, resolvedProfile, remote.Status, end, nextCycle); err != nil {
		return err
	}
	receipt, _ := json.Marshal(map[string]any{"outcome": "resumed", "expiresAt": end.UTC()})
	if err = h.store.FinishSubscriptionAction(context.WithoutCancel(ctx), sub.UserID, op.ID, sub.ExternalID, receipt, true, "", nil); err != nil {
		return err
	}
	if syncErr := h.syncSubscriptionEntitlementsWithClient(ctx, client, remote, false); syncErr != nil {
		slog.Warn("failed to sync entitlements after subscription resume", "userID", sub.UserID, "externalID", sub.ExternalID, "err", syncErr)
	}
	h.publishBillingEvent(ctx, &store.BillingEvent{
		Type:       "subscription_resumed",
		UserID:     sub.UserID,
		PlanID:     sub.PlanID,
		PriceID:    subscriptionPriceID(remote),
		ExternalID: sub.ExternalID,
	})
	return nil
}
