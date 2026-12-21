package api

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"account/internal/store"
	"github.com/gin-gonic/gin"
)

// A quote is user-bound and short-lived. Its proration timestamp is reused
// both when checking the preview and updating Stripe's existing item.
type subscriptionQuote struct {
	UserID                string `json:"userId"`
	PlanID                string `json:"planId"`
	PriceID               string `json:"priceId"`
	Action                string `json:"action"`
	StripeProfile         string `json:"stripeProfile,omitempty"`
	SubscriptionID        string `json:"subscriptionId,omitempty"`
	ItemID                string `json:"itemId,omitempty"`
	FromPriceID           string `json:"fromPriceId,omitempty"`
	ReplaceSubscriptionID string `json:"replaceSubscriptionId,omitempty"`
	ReplaceStripeProfile  string `json:"replaceStripeProfile,omitempty"`
	ProrationDate         int64  `json:"prorationDate"`
	ExpiresAt             int64  `json:"expiresAt"`
	AmountDue             int64  `json:"amountDue"`
	Currency              string `json:"currency"`
	RenewalAmount         int64  `json:"renewalAmount"`
	RenewalAt             int64  `json:"renewalAt"`
	RenewalInterval       string `json:"renewalInterval,omitempty"`
	PeriodStart           int64  `json:"periodStart,omitempty"`
	StateVersion          int64  `json:"stateVersion"`
}

// Retain the exact submitted inputs for an explicitly requested idempotent
// retry. In particular, account edits must not change customer_email on replay.
type subscriptionPurchaseRequest struct {
	subscriptionQuote
	SourcePath    string `json:"sourcePath"`
	CheckoutEmail string `json:"checkoutEmail"`
	QuoteProof    string `json:"quoteProof"`
}

func (c *stripeClient) signSubscriptionQuote(q subscriptionQuote) string {
	raw, _ := json.Marshal(q)
	payload := base64.RawURLEncoding.EncodeToString(raw)
	mac := hmac.New(sha256.New, []byte(c.secretKey))
	mac.Write([]byte("subscription-quote:v1:" + payload))
	return payload + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}
func (c *stripeClient) readSubscriptionQuote(token, userID string) (subscriptionQuote, error) {
	var q subscriptionQuote
	parts := strings.Split(token, ".")
	if len(parts) != 2 || len(token) > 8192 {
		return q, errors.New("invalid quote")
	}
	mac := hmac.New(sha256.New, []byte(c.secretKey))
	mac.Write([]byte("subscription-quote:v1:" + parts[0]))
	signature, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || !hmac.Equal(signature, mac.Sum(nil)) {
		return q, errors.New("invalid quote")
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return q, err
	}
	if err = json.Unmarshal(raw, &q); err != nil {
		return q, err
	}
	if q.UserID != userID || q.ExpiresAt <= time.Now().Unix() || q.ProrationDate > time.Now().Unix()+5 {
		return q, errors.New("quote expired or belongs to another account")
	}
	return q, nil
}

func (h *handler) readSubscriptionQuoteAcrossProfiles(token, userID string) (subscriptionQuote, *stripeClient, error) {
	var unverified subscriptionQuote
	parts := strings.Split(token, ".")
	profileHint := ""
	if len(parts) == 2 && len(token) <= 8192 {
		if raw, err := base64.RawURLEncoding.DecodeString(parts[0]); err == nil {
			_ = json.Unmarshal(raw, &unverified)
			if validStripeProfile(unverified.StripeProfile) {
				profileHint = normalizeStripeProfile(unverified.StripeProfile)
			}
		}
	}
	client, _ := h.stripeClientForProfile(profileHint)
	if client == nil || !client.enabled() {
		return unverified, client, errors.New("Stripe unavailable")
	}
	q, err := client.readSubscriptionQuote(token, userID)
	return q, client, err
}
func hasPendingUpdate(sub *stripeSubscription) bool {
	return len(sub.PendingUpdate) > 0 && string(sub.PendingUpdate) != "null"
}

func (h *handler) currentPurchaseSubscription(ctx context.Context, userID string) (*store.Subscription, error) {
	subs, err := h.store.ListSubscriptionsByUser(ctx, userID)
	if err != nil {
		return nil, err
	}
	var active *store.Subscription
	for i := range subs {
		s := &subs[i]
		if s.Kind != "subscription" {
			continue
		}
		switch strings.ToUpper(strings.TrimSpace(s.PlanID)) {
		case store.BillingPlanFree, store.BillingPlanTrialOnce5GB, store.BillingPlanWhitelistFree, store.BillingPlanPaused:
			continue
		}
		switch s.Status {
		case "canceled", "cancelled", "incomplete_expired", "expired", "refunded":
			continue
		}
		if s.Status != "active" || s.Provider != "stripe" || !strings.HasPrefix(s.ExternalID, "sub_") || active != nil {
			return nil, errors.New("subscription requires reconciliation before another purchase")
		}
		active = s
	}
	return active, nil
}

// activeOrCancelingStripeSubscription returns the single live Stripe subscription
// for read/portal/status paths, including subscriptions scheduled to cancel at
// period end, without relaxing currentPurchaseSubscription's active-only rule
// for same-period upgrades or renewal scheduling.
func (h *handler) activeOrCancelingStripeSubscription(ctx context.Context, userID string) (*store.Subscription, error) {
	subs, err := h.store.ListSubscriptionsByUser(ctx, userID)
	if err != nil {
		return nil, err
	}
	var live *store.Subscription
	for i := range subs {
		s := &subs[i]
		if s.Kind != "subscription" {
			continue
		}
		switch strings.ToUpper(strings.TrimSpace(s.PlanID)) {
		case store.BillingPlanFree, store.BillingPlanTrialOnce5GB, store.BillingPlanWhitelistFree, store.BillingPlanPaused:
			continue
		}
		switch s.Status {
		case "canceled", "cancelled", "incomplete_expired", "expired", "refunded":
			continue
		}
		if (s.Status != "active" && s.Status != "canceling" && s.Status != "trialing") || s.Provider != "stripe" || !strings.HasPrefix(s.ExternalID, "sub_") || live != nil {
			return nil, errors.New("subscription requires reconciliation before another purchase")
		}
		live = s
	}
	return live, nil
}

func canUpgradeSubscriptionPlan(oldPlan, newPlan *store.BillingPlan) bool {
	if oldPlan == nil || newPlan == nil {
		return false
	}
	if !strings.EqualFold(oldPlan.Kind, "subscription") || !strings.EqualFold(newPlan.Kind, "subscription") {
		return false
	}
	if !strings.EqualFold(oldPlan.PriceCurrency, newPlan.PriceCurrency) {
		return false
	}
	if newPlan.PriceAmount <= oldPlan.PriceAmount {
		return false
	}
	oldRank := planTierRank(oldPlan)
	newRank := planTierRank(newPlan)
	if newRank > oldRank {
		return strings.EqualFold(oldPlan.PriceUnit, newPlan.PriceUnit) || (strings.EqualFold(oldPlan.PriceUnit, "month") && strings.EqualFold(newPlan.PriceUnit, "year"))
	}
	if newRank == oldRank && strings.EqualFold(oldPlan.PriceUnit, "month") && strings.EqualFold(newPlan.PriceUnit, "year") {
		return newPlan.IncludedQuotaBytes >= oldPlan.IncludedQuotaBytes
	}
	return false
}

func planSupportsProductSlug(plan *store.BillingPlan, slug string) bool {
	slug = strings.TrimSpace(slug)
	if slug == "" {
		return false
	}
	if plan != nil && plan.Features != nil {
		if raw, ok := plan.Features["product_slug"].(string); ok && strings.TrimSpace(raw) != "" {
			return strings.EqualFold(strings.TrimSpace(raw), slug)
		}
		if rawList, ok := plan.Features["product_slugs"].([]any); ok && len(rawList) > 0 {
			for _, item := range rawList {
				if s, ok := item.(string); ok && strings.EqualFold(strings.TrimSpace(s), slug) {
					return true
				}
			}
			return false
		}
	}
	return strings.EqualFold(slug, "xconnect")
}

func (h *handler) buildSubscriptionQuote(ctx context.Context, userID string, plan *store.BillingPlan, at int64) (subscriptionQuote, error) {
	q := subscriptionQuote{UserID: userID, PlanID: plan.PlanID, PriceID: plan.StripePriceID, Action: "subscribe", ProrationDate: at, ExpiresAt: at + 600}
	lifecycle, err := h.store.GetSubscriptionLifecycle(ctx, userID)
	if err != nil {
		return q, err
	}
	q.StateVersion = lifecycle.Version
	if !plan.Active || plan.Kind != "subscription" || plan.PriceAmount <= 0 || plan.StripePriceID == "" || normalizePlanFamily(plan) == "" {
		return q, errors.New("plan unavailable")
	}
	client, targetProfile := h.stripeClientForPlan(plan)
	if client == nil || !client.enabled() {
		return q, errors.New("Stripe unavailable")
	}
	q.StripeProfile = targetProfile
	current, err := h.currentPurchaseSubscription(ctx, userID)
	if err != nil {
		return q, err
	}
	form := url.Values{"subscription_details[items][0][price]": {plan.StripePriceID}, "subscription_details[items][0][quantity]": {"1"}}
	if current != nil {
		if current.PlanID == plan.PlanID {
			return q, errors.New("already subscribed to this plan")
		}
		old, err := h.store.GetBillingPlan(ctx, current.PlanID)
		if err != nil {
			return q, err
		}
		currentProfile := h.subscriptionStripeProfile(current)
		if currentProfile != targetProfile {
			// Seamless cross-entity upgrade (e.g. Plus on HK -> Pro+ on US):
			// verify tier upgrade and source subscription hygiene on old entity, then preview as new subscription on target entity.
			if planTierRank(plan) <= planTierRank(old) {
				return q, errors.New("this plan change is not supported yet")
			}
			oldClient, _ := h.stripeClientForProfile(currentProfile)
			if oldClient == nil || !oldClient.enabled() {
				return q, errors.New("Stripe unavailable")
			}
			sub, err := oldClient.fetchSubscription(ctx, current.ExternalID)
			if err != nil {
				return q, err
			}
			if sub.Status != "active" || sub.Metadata["user_id"] != userID || sub.CancelAtPeriodEnd || hasPendingUpdate(sub) {
				return q, errors.New("subscription is not eligible for upgrade")
			}
			if invoiceID := customerIDFromAny(sub.LatestInvoice); invoiceID != "" {
				invoice, err := oldClient.fetchInvoice(ctx, invoiceID)
				if err != nil {
					return q, err
				}
				if invoice.Status != "paid" {
					return q, errors.New("settle the existing invoice before upgrading")
				}
			}
			q.Action = "subscribe"
			q.ReplaceSubscriptionID = current.ExternalID
			q.ReplaceStripeProfile = currentProfile
		} else {
			if !canUpgradeSubscriptionPlan(old, plan) {
				return q, errors.New("this plan change is not supported yet")
			}
			if !strings.EqualFold(old.PriceUnit, "month") || !strings.EqualFold(plan.PriceUnit, "month") {
				return q, errors.New("unsupported upgrade currency or period")
			}
			sub, err := client.fetchSubscription(ctx, current.ExternalID)
			if err != nil {
				return q, err
			}
			if sub.Status != "active" || sub.Metadata["user_id"] != userID || sub.CancelAtPeriodEnd || hasPendingUpdate(sub) || customerIDFromAny(sub.Schedule) != "" || sub.CollectionMethod != "charge_automatically" || len(sub.Items.Data) != 1 || sub.Items.Data[0].Quantity != 1 || sub.Items.Data[0].ID == "" || subscriptionPriceID(sub) != old.StripePriceID {
				return q, errors.New("subscription is not eligible for a monthly upgrade")
			}
			invoiceID := customerIDFromAny(sub.LatestInvoice)
			if invoiceID == "" {
				return q, errors.New("paid source invoice required")
			}
			invoice, err := client.fetchInvoice(ctx, invoiceID)
			if err != nil {
				return q, err
			}
			if invoice.Status != "paid" {
				return q, errors.New("settle the existing invoice before upgrading")
			}
			start, end := subscriptionPeriod(sub)
			if (sub.CurrentPeriodStart <= 0 && sub.Items.Data[0].CurrentPeriodStart <= 0) || end.Unix() <= at || start.Unix() > at {
				return q, errors.New("invalid active period")
			}
			profile, e := h.store.GetAccountBillingProfile(ctx, userID)
			if e != nil {
				return q, e
			}
			quota, e := h.store.GetAccountQuotaState(ctx, userID)
			if e != nil {
				return q, e
			}
			if profile == nil || profile.IncludedQuotaBytes != old.IncludedQuotaBytes || profile.HighSpeedQuotaBytes != old.HighSpeedQuotaBytes || quota == nil || quota.PeriodStart == nil || quota.PeriodEnd == nil || !quota.PeriodStart.Equal(start) || !quota.PeriodEnd.Equal(end) {
				return q, errors.New("source allowance requires reconciliation")
			}
			q.Action = "upgrade"
			q.SubscriptionID = sub.ID
			q.ItemID = sub.Items.Data[0].ID
			q.FromPriceID = subscriptionPriceID(sub)
			q.PeriodStart = start.Unix()
			q.RenewalAt = end.Unix()
			form.Set("subscription", sub.ID)
			form.Set("subscription_details[items][0][id]", q.ItemID)
			form.Set("subscription_details[proration_behavior]", "always_invoice")
			form.Set("subscription_details[proration_date]", strconv.FormatInt(at, 10))
		}
	}
	var invoice stripeInvoice
	if err = client.doForm(ctx, http.MethodPost, "/invoices/create_preview", form, &invoice); err != nil {
		return q, err
	}
	if !strings.EqualFold(invoice.Currency, plan.PriceCurrency) || invoice.AmountDue < 0 {
		return q, errors.New("unexpected invoice currency or total")
	}
	q.AmountDue = invoice.AmountDue
	q.Currency = strings.ToUpper(invoice.Currency)
	// Stripe computes the recurring total (discounts/tax included), not Portal.
	recurring := url.Values{}
	for k, v := range form {
		if !strings.Contains(k, "proration_") {
			recurring[k] = v
		}
	}
	recurring.Set("preview_mode", "recurring")
	var renewal stripeInvoice
	if err = client.doForm(ctx, http.MethodPost, "/invoices/create_preview", recurring, &renewal); err != nil {
		return q, err
	}
	if !strings.EqualFold(renewal.Currency, invoice.Currency) || renewal.Total < 0 {
		return q, errors.New("invalid recurring preview")
	}
	q.RenewalAmount = renewal.Total
	return q, nil
}

func (h *handler) stripeSubscriptionPreview(c *gin.Context) {
	user, ok := h.requireAuthenticatedUser(c)
	if !ok {
		return
	}
	if !requireVerifiedEmailForBilling(c, user) {
		return
	}
	if h.isReadOnlyAccount(user) {
		respondError(c, 403, "read_only_account", "demo account is read-only")
		return
	}
	defaultClient, _ := h.stripeClientForProfile("")
	var req stripeCheckoutRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		if defaultClient == nil || !defaultClient.enabled() {
			respondError(c, 503, "stripe_not_configured", "Stripe unavailable")
			return
		}
		respondError(c, 400, "invalid_billing_plan", "Invalid subscription plan")
		return
	}
	if isPaygDiscontinuedPlanID(req.PlanID, req.ProductSlug) {
		respondError(c, http.StatusGone, "payg_discontinued", "pay-as-you-go plans have been retired")
		return
	}
	plan, pErr := h.store.GetBillingPlan(c.Request.Context(), req.PlanID)
	checkClient := defaultClient
	if pErr == nil && plan != nil {
		checkClient, _ = h.stripeClientForPlan(plan)
	}
	if checkClient == nil || !checkClient.enabled() {
		respondError(c, 503, "stripe_not_configured", "Stripe unavailable")
		return
	}
	if req.Mode != "subscription" || !h.validateCheckoutPlan(c.Request.Context(), req) {
		respondError(c, 400, "invalid_billing_plan", "Invalid subscription plan")
		return
	}
	if err := h.validateBillingModeCheckout(c.Request.Context(), user.ID, req); err != nil {
		respondError(c, 409, "billing_mode_conflict", err.Error())
		return
	}
	if pending, err := h.reconcileSubscriptionPurchase(c.Request.Context(), user.ID); err != nil || pending != nil {
		respondError(c, 409, "purchase_pending", "Payment or subscription synchronization is in progress")
		return
	}
	h.reconcilePendingLifecycleOperation(c.Request.Context(), user.ID)
	if pErr != nil || !planSupportsProductSlug(plan, req.ProductSlug) {
		respondError(c, 400, "invalid_billing_plan", "Plan unavailable")
		return
	}
	quote, err := h.buildSubscriptionQuote(c.Request.Context(), user.ID, plan, time.Now().Unix())
	if err != nil {
		respondError(c, 409, "subscription_change_unavailable", "This subscription change is unavailable; refresh the account or settle its current invoice")
		return
	}
	lifecycle, err := h.store.GetSubscriptionLifecycle(c.Request.Context(), user.ID)
	if err != nil {
		respondError(c, 503, "subscription_state_unavailable", "Cannot verify subscription state")
		return
	}
	if err := store.CheckSubscriptionAction(*lifecycle, quote.Action, time.Now().UTC()); err != nil {
		c.JSON(409, gin.H{"error": "subscription_change_blocked", "cooldownUntil": lifecycle.CooldownUntil(), "pendingPlanId": lifecycle.PendingPlanID})
		return
	}
	signClient, _ := h.stripeClientForProfile(quote.StripeProfile)
	c.JSON(200, gin.H{"action": quote.Action, "planId": quote.PlanID, "amountDue": quote.AmountDue, "currency": quote.Currency, "renewalAmount": quote.RenewalAmount, "renewalAt": quote.RenewalAt, "effectiveAt": quote.ProrationDate, "expiresAt": quote.ExpiresAt, "previewToken": signClient.signSubscriptionQuote(quote), "stateVersion": lifecycle.Version, "cooldownUntil": lifecycle.CooldownUntil()})
}

func (h *handler) executeSubscriptionPurchase(c *gin.Context, user *store.User, req stripeCheckoutRequest) {
	ctx := c.Request.Context()
	plan, err := h.store.GetBillingPlan(ctx, req.PlanID)
	if err != nil || !planSupportsProductSlug(plan, req.ProductSlug) {
		respondError(c, 409, "plan_changed", "Refresh the plan preview")
		return
	}
	client, targetProfile := h.stripeClientForPlan(plan)
	if client == nil || !client.enabled() {
		respondError(c, 503, "stripe_not_configured", "Stripe unavailable")
		return
	}
	q, err := client.readSubscriptionQuote(req.PreviewToken, user.ID)
	if err != nil || q.PlanID != req.PlanID || q.PriceID != req.StripePriceID || (q.StripeProfile != "" && normalizeStripeProfile(q.StripeProfile) != targetProfile) {
		respondError(c, 409, "preview_required", "Preview and confirm the subscription before payment")
		return
	}
	if pending, err := h.reconcileSubscriptionPurchase(ctx, user.ID); err != nil || pending != nil {
		respondError(c, 409, "purchase_pending", "Payment or subscription synchronization is in progress")
		return
	}
	h.reconcilePendingLifecycleOperation(ctx, user.ID)
	verified, err := h.buildSubscriptionQuote(ctx, user.ID, plan, q.ProrationDate)
	if err != nil || verified != q {
		respondError(c, 409, "quote_changed", "The quote changed; preview again before paying")
		return
	}
	raw, _ := json.Marshal(subscriptionPurchaseRequest{subscriptionQuote: q, SourcePath: req.SourcePath, CheckoutEmail: user.Email, QuoteProof: req.PreviewToken})
	op, err := h.store.ReserveSubscriptionPurchase(ctx, user.ID, raw)
	if err != nil {
		respondError(c, 409, "purchase_pending", "Another purchase is already pending")
		return
	}
	// Recheck local subscription state after obtaining the account reservation.
	// A webhook might have completed between preview and reservation.
	current, err := h.currentPurchaseSubscription(ctx, user.ID)
	crossEntityReplace := q.Action == "subscribe" && q.ReplaceSubscriptionID != ""
	if err != nil ||
		(q.Action == "subscribe" && ((!crossEntityReplace && current != nil) || (crossEntityReplace && (current == nil || current.ExternalID != q.ReplaceSubscriptionID)))) ||
		(q.Action == "upgrade" && (current == nil || current.ExternalID != q.SubscriptionID || current.PlanID == q.PlanID)) {
		_ = h.store.UpdateSubscriptionPurchase(ctx, op.ID, "", json.RawMessage(`{"outcome":"not_submitted"}`), true)
		respondError(c, 409, "subscription_changed", "Refresh the subscription state")
		return
	}
	h.submitSubscriptionPurchase(c, user, op)
}

func retryableSubscriptionPurchase(op *store.FinanceOperation) bool {
	return op != nil && op.ProviderOperationID == "" && time.Since(op.CreatedAt) >= 0 && time.Since(op.CreatedAt) < 20*time.Minute
}

// Replay only this same account reservation and same provider idempotency key.
// Never release an ambiguous outcome or mint a second purchase to retry it.
func (h *handler) stripeSubscriptionRetry(c *gin.Context) {
	user, ok := h.requireAuthenticatedUser(c)
	if !ok {
		return
	}
	if !requireVerifiedEmailForBilling(c, user) {
		return
	}
	if h.isReadOnlyAccount(user) {
		respondError(c, 403, "read_only_account", "demo account is read-only")
		return
	}
	op, err := h.store.PendingSubscriptionPurchase(c.Request.Context(), user.ID)
	if err != nil || !retryableSubscriptionPurchase(op) {
		defaultClient, _ := h.stripeClientForProfile("")
		if defaultClient == nil || !defaultClient.enabled() {
			respondError(c, 503, "stripe_not_configured", "Stripe unavailable")
			return
		}
		respondError(c, 409, "purchase_retry_unavailable", "Resume the existing payment or request reconciliation")
		return
	}
	var stored subscriptionPurchaseRequest
	if json.Unmarshal(op.Request, &stored) != nil || stored.UserID != user.ID {
		respondError(c, 409, "purchase_retry_unavailable", "Purchase provenance needs reconciliation")
		return
	}
	client, _ := h.stripeClientForProfile(stored.StripeProfile)
	if client == nil || !client.enabled() {
		respondError(c, 503, "stripe_not_configured", "Stripe unavailable")
		return
	}
	current, err := h.currentPurchaseSubscription(c.Request.Context(), user.ID)
	crossEntityReplace := stored.Action == "subscribe" && stored.ReplaceSubscriptionID != ""
	if err != nil ||
		(stored.Action == "subscribe" && ((!crossEntityReplace && current != nil) || (crossEntityReplace && (current == nil || current.ExternalID != stored.ReplaceSubscriptionID)))) ||
		(stored.Action == "upgrade" && (current == nil || current.ExternalID != stored.SubscriptionID || current.PlanID == stored.PlanID)) {
		respondError(c, 409, "purchase_retry_unavailable", "Subscription state changed; reconcile the original payment")
		return
	}
	if err := h.validateBillingModeCheckout(c.Request.Context(), user.ID, stripeCheckoutRequest{Mode: "subscription"}); err != nil {
		respondError(c, 409, "billing_mode_conflict", "Reconcile the current billing mode before retrying")
		return
	}
	h.submitSubscriptionPurchase(c, user, op)
}

func (h *handler) submitSubscriptionPurchase(c *gin.Context, user *store.User, op *store.FinanceOperation) {
	ctx := c.Request.Context()
	var stored subscriptionPurchaseRequest
	if json.Unmarshal(op.Request, &stored) != nil || stored.UserID != user.ID || stored.CheckoutEmail == "" {
		respondError(c, 409, "purchase_retry_unavailable", "Purchase provenance needs reconciliation")
		return
	}
	q := stored.subscriptionQuote
	client, _ := h.stripeClientForProfile(q.StripeProfile)
	if client == nil || !client.enabled() {
		respondError(c, 503, "stripe_not_configured", "Stripe unavailable")
		return
	}
	// A credential/account change must not replay this operation against a
	// different Stripe authority. Quote expiry was checked before reservation;
	// this bounded retry checks its original proof, not a newly issued quote.
	if !hmac.Equal([]byte(stored.QuoteProof), []byte(client.signSubscriptionQuote(q))) {
		respondError(c, 409, "purchase_retry_unavailable", "Payment authority changed; reconcile the original request")
		return
	}
	req := stripeCheckoutRequest{
		PlanID:                q.PlanID,
		StripePriceID:         q.PriceID,
		Mode:                  "subscription",
		ProductSlug:           "xconnect",
		SourcePath:            stored.SourcePath,
		OperationKey:          op.IdempotencyKey,
		SessionExpiresAt:      op.CreatedAt.Add(time.Hour).Unix(),
		ReplaceSubscriptionID: q.ReplaceSubscriptionID,
		ReplaceStripeProfile:  q.ReplaceStripeProfile,
	}
	if planObj, pErr := h.store.GetBillingPlan(ctx, q.PlanID); pErr == nil && planObj != nil {
		recMeta := h.planReconciliationMeta(planObj, client)
		req.BusinessLine = recMeta.BusinessLine
		req.ReconciliationTag = recMeta.ReconciliationTag
		req.RegionScope = recMeta.RegionScope
		req.MerchantEntity = recMeta.MerchantEntity
		req.PlanFamily = recMeta.PlanFamily
	}
	checkoutUser := *user
	checkoutUser.Email = stored.CheckoutEmail
	var err error
	result := stripeSessionResponse{}
	providerID := ""
	if q.Action == "subscribe" {
		session, e := client.createCheckoutSession(ctx, &checkoutUser, req)
		err = e
		if e == nil {
			result = *session
			providerID = session.ID
		}
	} else {
		form := url.Values{"items[0][id]": {q.ItemID}, "items[0][price]": {q.PriceID}, "proration_behavior": {"always_invoice"}, "proration_date": {strconv.FormatInt(q.ProrationDate, 10)}, "payment_behavior": {"pending_if_incomplete"}, "expand[]": {"latest_invoice"}}
		var sub stripeSubscription
		err = client.doForm(ctx, http.MethodPost, "/subscriptions/"+url.PathEscape(q.SubscriptionID), form, &sub, op.IdempotencyKey)
		if err == nil {
			if sub.ID != q.SubscriptionID {
				err = errors.New("provider subscription mismatch")
			} else {
				result.ID = sub.ID
				invoiceID := customerIDFromAny(sub.LatestInvoice)
				if invoiceID != "" {
					providerID = invoiceID
					var invoice *stripeInvoice
					invoice, err = client.fetchInvoice(ctx, invoiceID)
					if err == nil {
						result.URL = invoice.HostedInvoiceURL
					}
				}
			}
		}
	}
	if err != nil {
		// The provider may have accepted the request before a network failure.
		// Keep the durable reservation; never create another charge speculatively.
		_ = h.store.UpdateSubscriptionPurchase(context.WithoutCancel(ctx), op.ID, providerID, nil, false)
		respondError(c, 502, "payment_reconciliation_required", "Payment result needs reconciliation; do not purchase again")
		return
	}
	receipt, _ := json.Marshal(result)
	if err = h.store.UpdateSubscriptionPurchase(context.WithoutCancel(ctx), op.ID, providerID, receipt, false); err != nil {
		respondError(c, 503, "purchase_sync_pending", "Payment is being synchronized")
		return
	}
	c.JSON(200, gin.H{"id": result.ID, "url": result.URL, "pending": true})
}

// Status polling may release a reservation only after provider expiry, or
// after a paid provider result AND the matching local webhook projection.
func (h *handler) reconcileSubscriptionPurchase(ctx context.Context, userID string) (*store.FinanceOperation, error) {
	op, err := h.store.PendingSubscriptionPurchase(ctx, userID)
	if err != nil || op == nil {
		return op, err
	}
	if op.ProviderOperationID == "" {
		return op, nil
	}
	var q subscriptionQuote
	if json.Unmarshal(op.Request, &q) != nil || q.UserID != userID {
		return op, errors.New("purchase provenance mismatch")
	}
	client, _ := h.stripeClientForProfile(q.StripeProfile)
	if client == nil {
		return op, nil
	}
	providerSub := ""
	var settled *stripeSubscription
	expired := false
	paid := false
	if strings.HasPrefix(op.ProviderOperationID, "cs_") {
		var session stripeCheckoutSession
		if err = client.doJSON(ctx, http.MethodGet, "/checkout/sessions/"+url.PathEscape(op.ProviderOperationID), &session); err != nil {
			return op, err
		}
		if session.ID != op.ProviderOperationID || session.Metadata["user_id"] != userID || session.Metadata["plan_id"] != q.PlanID {
			return op, errors.New("checkout identity mismatch")
		}
		expired = session.Status == "expired"
		paid = session.Status == "complete" && session.PaymentStatus == "paid"
		providerSub = session.Subscription
		if session.URL != "" {
			op.Response, _ = json.Marshal(stripeSessionResponse{ID: session.ID, URL: session.URL})
		}
		if paid {
			settled, err = client.fetchSubscription(ctx, providerSub)
			if err != nil {
				return op, err
			}
			paid = settled.ID == providerSub && settled.Metadata["user_id"] == userID && settled.Status == "active" && subscriptionPriceID(settled) == q.PriceID && !hasPendingUpdate(settled)
		}
	} else if strings.HasPrefix(op.ProviderOperationID, "in_") {
		sub, e := client.fetchSubscription(ctx, q.SubscriptionID)
		if e != nil {
			return op, e
		}
		if sub.ID != q.SubscriptionID || sub.Metadata["user_id"] != userID {
			return op, errors.New("subscription identity mismatch")
		}
		providerSub = sub.ID
		settled = sub
		invoiceID := op.ProviderOperationID
		if invoiceID != "" {
			invoice, e := client.fetchInvoice(ctx, invoiceID)
			if e != nil {
				return op, e
			}
			if invoice.ID != invoiceID || invoiceSubscriptionID(invoice) != q.SubscriptionID {
				return op, errors.New("invoice identity mismatch")
			}
			if invoice.HostedInvoiceURL != "" {
				op.Response, _ = json.Marshal(stripeSessionResponse{ID: invoiceID, URL: invoice.HostedInvoiceURL})
			}
			paid = invoice.Status == "paid" && subscriptionPriceID(sub) == q.PriceID && !hasPendingUpdate(sub)
			expired = !hasPendingUpdate(sub) && subscriptionPriceID(sub) == q.FromPriceID && invoice.Status == "void"
		}
	}
	if paid {
		subs, e := h.store.ListSubscriptionsByUser(ctx, userID)
		if e != nil {
			return op, e
		}
		projected := false
		for _, sub := range subs {
			if sub.ExternalID == providerSub && sub.PlanID == q.PlanID && sub.Status == "active" {
				projected = true
			}
		}
		profile, e := h.store.GetAccountBillingProfile(ctx, userID)
		if e != nil {
			if errors.Is(e, store.ErrUserNotFound) {
				return op, nil
			}
			return op, e
		}
		plan, e := h.store.GetBillingPlan(ctx, q.PlanID)
		if e != nil {
			return op, e
		}
		quota, e := h.store.GetAccountQuotaState(ctx, userID)
		if e != nil {
			if errors.Is(e, store.ErrUserNotFound) {
				return op, nil
			}
			return op, e
		}
		start, end := subscriptionQuotaPeriod(plan, settled, time.Now())
		paid = projected && profile != nil && profile.IncludedQuotaBytes == plan.IncludedQuotaBytes && profile.HighSpeedQuotaBytes == plan.HighSpeedQuotaBytes && profile.PricingRuleVersion == "plan:"+q.PlanID && quota != nil && quota.PeriodStart != nil && quota.PeriodEnd != nil && quota.PeriodStart.Equal(start) && quota.PeriodEnd.Equal(end)
	}
	if expired || paid {
		outcome := "webhook_confirmed"
		if expired {
			outcome = "expired"
		}
		receipt, _ := json.Marshal(map[string]string{"outcome": outcome})
		if err = h.store.UpdateSubscriptionPurchase(ctx, op.ID, op.ProviderOperationID, receipt, true); err != nil {
			return op, err
		}
		h.invalidateAgentUsersCache()
		return nil, nil
	}
	return op, nil
}
func (h *handler) stripeSubscriptionPending(c *gin.Context) {
	user, ok := h.requireAuthenticatedUser(c)
	if !ok {
		return
	}
	op, err := h.reconcileSubscriptionPurchase(c.Request.Context(), user.ID)
	if err != nil {
		respondError(c, 503, "purchase_status_unavailable", "Cannot verify payment status")
		return
	}
	if op == nil {
		h.reconcilePendingLifecycleOperation(c.Request.Context(), user.ID)
		lifecycle, e := h.store.GetSubscriptionLifecycle(c.Request.Context(), user.ID)
		if e != nil {
			respondError(c, 503, "subscription_state_unavailable", "Cannot verify subscription state")
			return
		}
		current, e := h.activeOrCancelingStripeSubscription(c.Request.Context(), user.ID)
		if e != nil {
			c.JSON(200, gin.H{"pending": true})
			return
		}
		planID := ""
		subscriptionStatus := ""
		externalID := ""
		pendingPlanID := lifecycle.PendingPlanID
		effectiveAt := lifecycle.EffectiveAt
		if current != nil {
			planID = current.PlanID
			subscriptionStatus = current.Status
			externalID = current.ExternalID
			if strings.EqualFold(current.Status, "canceling") && pendingPlanID == "" {
				pendingPlanID = store.BillingPlanFree
				if end := subscriptionMetaTime(current.Meta, "expiresAt"); !end.IsZero() {
					effectiveAt = &end
				}
			}
		}
		c.JSON(200, gin.H{
			"pending":             lifecycle.OperationID != "",
			"planId":              planID,
			"subscriptionStatus":  subscriptionStatus,
			"externalId":          externalID,
			"stateVersion":        lifecycle.Version,
			"cooldownUntil":       lifecycle.CooldownUntil(),
			"pendingPlanId":       pendingPlanID,
			"effectiveAt":         effectiveAt,
			"refundReviewPending": lifecycle.RefundReviewPending,
		})
		return
	}
	var q subscriptionQuote
	_ = json.Unmarshal(op.Request, &q)
	var receipt stripeSessionResponse
	_ = json.Unmarshal(op.Response, &receipt)
	c.JSON(200, gin.H{"pending": true, "planId": q.PlanID, "url": receipt.URL, "retryable": retryableSubscriptionPurchase(op)})
}
