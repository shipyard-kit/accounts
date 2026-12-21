package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"account/internal/store"
	"github.com/gin-gonic/gin"
)

func TestAppleNotificationRejectsUnverifiedDelivery(t *testing.T) {
	router := gin.New()
	RegisterRoutes(router, WithStore(store.NewMemoryStore()))
	for _, body := range []string{
		"{}",
		`{"notificationType":"DID_RENEW","data":{"signedTransactionInfo":"unverified"}}`,
		`{"signedPayload":"invalid.signature.here"}`,
		strings.Repeat(" ", 129<<10),
	} {
		req := httptest.NewRequest(http.MethodPost, "/api/billing/apple/notifications", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		router.ServeHTTP(response, req)
		if response.Code != http.StatusBadRequest {
			t.Fatalf("unverified notification returned %d", response.Code)
		}
	}
}
