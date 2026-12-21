package api

import (
	"encoding/json"
	"github.com/gin-gonic/gin"
	"net/http"
	"os"
	"time"
)

// Apple retries failed deliveries. The same transaction may arrive via StoreKit first.
func (h *handler) appleNotification(c *gin.Context) {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 128<<10)
	var body struct{ SignedPayload string }
	if c.ShouldBindJSON(&body) != nil {
		c.Status(400)
		return
	}
	env, ok := os.LookupEnv("APPLE_IAP_ENVIRONMENT")
	if !ok {
		env = "Production"
	}
	raw, err := verifyAppleEnvelope(body.SignedPayload, env, appleRootG3, time.Now())
	var event struct {
		NotificationType string
		Data             struct {
			BundleID, Environment, SignedTransactionInfo string
			AppAppleID                                   int64
		}
	}
	if err != nil || json.Unmarshal(raw, &event) != nil || event.NotificationType == "" || event.Data.BundleID != "plus.svc.xconnect" || event.Data.Environment != env || (env == "Production" && event.Data.AppAppleID != 6794950499) {
		c.Status(400)
		return
	}
	if event.Data.SignedTransactionInfo == "" {
		c.Status(204)
		return
	}
	tx, err := verifyAppleTransaction(event.Data.SignedTransactionInfo)
	if err != nil {
		c.Status(400)
		return
	}
	ctx := c.Request.Context()
	user, err := h.store.GetUserByID(ctx, tx.AppAccountToken)
	if err != nil {
		c.Status(503)
		return
	}
	if user == nil || h.isReadOnlyAccount(user) {
		c.Status(204)
		return
	}
	if err = h.syncAppleTransaction(ctx, user, tx); err != nil {
		c.Status(503)
		return
	}
	c.Status(204)
}
