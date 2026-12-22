package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"account/internal/store"
	"github.com/gin-gonic/gin"
)

const appleAppID int64 = 6794950499

func validAppleAppID(env string, appAppleID int64) bool {
	switch env {
	case "Production":
		return appAppleID == appleAppID
	case "Sandbox":
		return appAppleID == 0 || appAppleID == appleAppID
	default:
		return false
	}
}

// Apple retries failed deliveries. The same transaction may arrive via StoreKit first.
func (h *handler) appleNotification(c *gin.Context) {
	h.handleAppleNotification(c, appleRootG3, time.Now())
}

func (h *handler) handleAppleNotification(c *gin.Context, pin string, now time.Time) {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 128<<10)
	var body struct{ SignedPayload string }
	if c.ShouldBindJSON(&body) != nil {
		c.Status(http.StatusBadRequest)
		return
	}
	allowed, err := allowedAppleEnvironments()
	if err != nil {
		c.Status(http.StatusServiceUnavailable)
		return
	}
	raw, err := verifyAppleEnvelope(body.SignedPayload, pin, now)
	var event struct {
		NotificationType string
		Data             struct {
			BundleID, Environment, SignedTransactionInfo string
			AppAppleID                                   int64
		}
	}
	if err != nil || json.Unmarshal(raw, &event) != nil || event.NotificationType == "" || event.Data.BundleID != "plus.svc.xconnect" || !allowed[event.Data.Environment] || !validAppleAppID(event.Data.Environment, event.Data.AppAppleID) {
		c.Status(http.StatusBadRequest)
		return
	}
	if event.Data.SignedTransactionInfo == "" {
		c.Status(http.StatusNoContent)
		return
	}
	tx, err := verifyAppleSignedTransaction(event.Data.SignedTransactionInfo, allowed, pin, now)
	if err != nil || tx.Environment != event.Data.Environment {
		c.Status(http.StatusBadRequest)
		return
	}
	ctx := c.Request.Context()
	user, err := h.store.GetUserByID(ctx, tx.AppAccountToken)
	if errors.Is(err, store.ErrUserNotFound) {
		c.Status(http.StatusNoContent)
		return
	}
	if err != nil {
		c.Status(http.StatusServiceUnavailable)
		return
	}
	if user == nil || h.isReadOnlyAccount(user) {
		c.Status(http.StatusNoContent)
		return
	}
	if err = h.syncAppleTransaction(ctx, user, tx); err != nil {
		c.Status(http.StatusServiceUnavailable)
		return
	}
	h.invalidateAgentUsersCache()
	c.Status(http.StatusNoContent)
}
