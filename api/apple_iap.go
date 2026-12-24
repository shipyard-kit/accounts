package api

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"account/internal/store"
	"github.com/gin-gonic/gin"
)

var appleProducts = []struct {
	ProductID string `json:"productId"`
	PlanID    string `json:"planId"`
}{
	{"plus.svc.xconnect.plusgo.monthly", store.BillingPlanPlus},
	{"plus.svc.xconnect.plus.monthly", store.BillingPlanPlusMonthly2026},
	{"plus.svc.xconnect.pro.monthly", store.BillingPlanProMonthlyV2},
}

func requireVerifiedEmailForBilling(c *gin.Context, user *store.User) bool {
	if user == nil || !user.EmailVerified {
		respondError(c, http.StatusForbidden, "email_not_verified", "verify your email before purchasing or managing subscriptions")
		return false
	}
	return true
}

func (h *handler) appleCatalog(c *gin.Context) {
	u, ok := h.requireAuthenticatedUser(c)
	if !ok {
		return
	}
	c.Header("Cache-Control", "no-store")
	c.JSON(200, gin.H{"appAccountToken": u.ID, "products": appleProducts})
}

var errAppleClaim = errors.New("invalid Apple account or product")

func (h *handler) appleSync(c *gin.Context) {
	u, ok := h.requireAuthenticatedUser(c)
	if !ok {
		return
	}
	if h.isReadOnlyAccount(u) {
		respondError(c, 403, "read_only_account", "demo account is read-only")
		return
	}
	var body struct {
		JWS string `json:"signedTransactionInfo"`
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 128<<10)
	if c.ShouldBindJSON(&body) != nil || body.JWS == "" {
		respondError(c, 400, "invalid_request", "signedTransactionInfo required")
		return
	}
	tx, err := verifyAppleTransaction(body.JWS)
	if err != nil {
		respondError(c, 400, "invalid_transaction", "invalid Apple transaction")
		return
	}
	err = h.syncAppleTransaction(c.Request.Context(), u, tx)
	if errors.Is(err, errAppleClaim) {
		respondError(c, 403, "invalid_claim", err.Error())
		return
	}
	if err != nil {
		respondError(c, 503, "apple_sync_failed", "retry transaction sync")
		return
	}
	h.invalidateAgentUsersCache()
	c.Header("Cache-Control", "no-store")
	c.JSON(200, gin.H{"ok": true})
}

func (h *handler) syncAppleTransaction(ctx context.Context, u *store.User, tx appleTransaction) error {
	plan := ""
	for _, p := range appleProducts {
		if p.ProductID == tx.ProductID {
			plan = p.PlanID
		}
	}
	if tx.PurchaseDate <= 0 || tx.ExpiresDate <= tx.PurchaseDate || plan == "" || !strings.EqualFold(u.ID, tx.AppAccountToken) {
		return errAppleClaim
	}
	return h.store.WithAppleTx(ctx, u.ID, func(ctx context.Context) error {
		subs, err := h.store.ListSubscriptionsByUser(ctx, u.ID)
		if err != nil {
			return err
		}
		now := time.Now().UTC()
		start := time.UnixMilli(tx.PurchaseDate).UTC()
		end := time.UnixMilli(tx.ExpiresDate).UTC()
		id := "apple:" + tx.Environment + ":" + tx.OriginalTransactionID
		sub := &store.Subscription{UserID: u.ID, ExternalID: id, Provider: "apple", Kind: "subscription", PlanID: plan, Status: "active", Meta: map[string]any{
			"transactionId": tx.TransactionID,
			"productId":     tx.ProductID,
			"environment":   tx.Environment,
			"signedDate":    strconv.FormatInt(tx.SignedDate, 10),
			"purchaseDate":  start.Format(time.RFC3339Nano),
			"expiresAt":     end.Format(time.RFC3339Nano),
		}}
		if tx.Price > 0 && strings.TrimSpace(tx.Currency) != "" {
			sub.Meta["priceMilli"] = tx.Price
			sub.Meta["amountMinor"] = tx.Price / 10
			sub.Meta["currency"] = strings.ToUpper(strings.TrimSpace(tx.Currency))
		}
		if tx.RevocationDate > 0 {
			sub.Status = "revoked"
		} else if !now.Before(end) {
			sub.Status = "expired"
		}
		for _, old := range subs {
			if old.ExternalID != id {
				continue
			}
			signed, _ := old.Meta["signedDate"].(string)
			stamp, _ := strconv.ParseInt(signed, 10, 64)
			same := old.Meta["transactionId"] == tx.TransactionID
			// An old period can be re-signed after renewal, including for a refund.
			previous := subscriptionMetaTime(old.Meta, "purchaseDate")
			if start.Before(previous) || (same && old.Status == "revoked") ||
				(start.Equal(previous) && (tx.SignedDate < stamp || (tx.SignedDate == stamp && tx.RevocationDate == 0))) {
				return h.reconcileAccessLocked(ctx, u, now)
			}
			if old.Meta["granted"] == true && (same || sub.Status != "active") {
				sub.Meta["granted"] = true
			}
			break
		}
		if strings.EqualFold(tx.Environment, "Sandbox") {
			hasPaid := h.hasActiveProductionOrStripeSub(ctx, subs, now)
			trial, trialErr := h.ensureSandboxTrialForSync(ctx, u.ID, tx.OriginalTransactionID, now, tx.RevocationDate > 0, now)
			if trialErr != nil {
				return trialErr
			}
			if tx.RevocationDate > 0 || (trial != nil && trial.Status == store.SandboxTrialStatusRevoked) {
				sub.Status = "revoked"
				sub.Meta["granted"] = false
			} else if !store.CheckSandboxTrial(trial, now) {
				sub.Status = "expired"
				sub.Meta["granted"] = false
			} else if hasPaid {
				sub.Meta["granted"] = false
			}
		}
		if err = h.store.UpsertSubscription(ctx, sub); err != nil {
			return err
		}
		return h.reconcileAccessLocked(ctx, u, now)
	})
}

func appleActive(s *store.Subscription, now time.Time) bool {
	return appleProductionActive(s, now)
}

func (h *handler) grantApple(ctx context.Context, s *store.Subscription) error {
	return h.grantAppleAt(ctx, s, time.Now().UTC())
}

func (h *handler) grantAppleAt(ctx context.Context, s *store.Subscription, now time.Time) error {
	if isAppleSandboxSubscription(s) {
		return h.grantAppleSandboxTrial(ctx, s, now)
	}
	end := subscriptionMetaTime(s.Meta, "expiresAt")
	start := subscriptionMetaTime(s.Meta, "purchaseDate")
	if start.IsZero() || !start.Before(end) {
		return errAppleClaim
	}
	if s.Meta["granted"] == true {
		q, err := h.store.GetAccountQuotaState(ctx, s.UserID)
		if err != nil {
			return err
		}
		if q != nil && q.PeriodEnd != nil && q.PeriodEnd.Equal(end) {
			return nil
		}
	}
	plan, err := h.resolveBillingPlan(ctx, "", s.PlanID)
	if err != nil {
		return err
	}
	if err = h.applyPlanEntitlements(ctx, s.UserID, plan); err != nil {
		return err
	}
	if err = h.restoreQuotaGroupForPlan(ctx, s.UserID, plan); err != nil {
		return err
	}
	if err = h.resetQuotaForPlanOnce(ctx, s.UserID, plan, start, end); err != nil {
		return err
	}
	if err = h.supersedeActiveTrials(ctx, s.UserID); err != nil {
		return err
	}
	s.Meta["granted"] = true
	return h.store.UpsertSubscription(ctx, s)
}
