package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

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

func TestAppleNotificationEnvironmentAndAppID(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	s := newTestAppleSigner(t, now)
	h := &handler{store: store.NewMemoryStore()}
	router := gin.New()
	router.POST("/api/billing/apple/notifications", func(c *gin.Context) {
		h.handleAppleNotification(c, s.pin, now)
	})

	post := func(signedPayload string) int {
		t.Helper()
		b, err := json.Marshal(map[string]string{"signedPayload": signedPayload})
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodPost, "/api/billing/apple/notifications", strings.NewReader(string(b)))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		return rec.Code
	}

	makeNotif := func(env string, appID int64, txJWS string) string {
		t.Helper()
		data := map[string]any{
			"bundleId":    "plus.svc.xconnect",
			"environment": env,
			"appAppleId":  appID,
		}
		if txJWS != "" {
			data["signedTransactionInfo"] = txJWS
		}
		raw, err := json.Marshal(map[string]any{
			"notificationType": "DID_RENEW",
			"data":             data,
		})
		if err != nil {
			t.Fatal(err)
		}
		return s.signPayload(t, "ES256", raw)
	}

	prodTx := s.signTx(t, "ES256", "plus.svc.xconnect", "Production")
	sandboxTx := s.signTx(t, "ES256", "plus.svc.xconnect", "Sandbox")

	t.Setenv("APPLE_IAP_ENVIRONMENT", "Production,Sandbox")

	cases := []struct {
		name string
		jws  string
		want int
	}{
		{"production valid app id", makeNotif("Production", appleAppID, prodTx), http.StatusNoContent},
		{"production zero app id rejected", makeNotif("Production", 0, prodTx), http.StatusBadRequest},
		{"production wrong app id rejected", makeNotif("Production", 123456, prodTx), http.StatusBadRequest},
		{"sandbox zero app id accepted", makeNotif("Sandbox", 0, sandboxTx), http.StatusNoContent},
		{"sandbox matching app id accepted", makeNotif("Sandbox", appleAppID, sandboxTx), http.StatusNoContent},
		{"sandbox wrong nonzero app id rejected", makeNotif("Sandbox", 123456, sandboxTx), http.StatusBadRequest},
		{"outer production inner sandbox rejected", makeNotif("Production", appleAppID, sandboxTx), http.StatusBadRequest},
		{"outer sandbox inner production rejected", makeNotif("Sandbox", appleAppID, prodTx), http.StatusBadRequest},
		{"unknown environment rejected", makeNotif("Xcode", appleAppID, ""), http.StatusBadRequest},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := post(tc.jws); got != tc.want {
				t.Fatalf("got status %d want %d", got, tc.want)
			}
		})
	}

	t.Run("invalid env config fails closed", func(t *testing.T) {
		for _, bad := range []string{"", ",", "Production,Xcode"} {
			t.Setenv("APPLE_IAP_ENVIRONMENT", bad)
			if got := post(makeNotif("Production", appleAppID, prodTx)); got != http.StatusServiceUnavailable {
				t.Fatalf("env=%q got status %d want %d", bad, got, http.StatusServiceUnavailable)
			}
		}
	})
}
