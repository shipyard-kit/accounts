package api

import (
	"log/slog"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
)

// refreshSubscriptionState reconciles any pending Stripe purchase for the
// authenticated user, invalidates cached agent allowlists, and returns the
// latest effective sync version so clients can immediately re-sync.
func (h *handler) refreshSubscriptionState(c *gin.Context) {
	user, ok := h.requireAuthenticatedUser(c)
	if !ok {
		return
	}
	if _, err := h.reconcileSubscriptionPurchase(c.Request.Context(), user.ID); err != nil {
		slog.Warn("subscription refresh reconcile failed", "userID", user.ID, "err", err)
	}
	if err := h.reconcileSubscriptionAccessAt(c.Request.Context(), user, time.Now().UTC()); err != nil {
		slog.Warn("subscription refresh access reconcile failed", "userID", user.ID, "err", err)
	}
	h.invalidateAgentUsersCache()
	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusOK, gin.H{
		"ok":          true,
		"refreshedAt": time.Now().UTC().Format(time.RFC3339),
		"syncVersion": h.effectiveSyncVersion(c.Request.Context(), user),
	})
}
