package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"account/internal/store"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

func setupQRAuthTest(t *testing.T) (*gin.Engine, store.Store, *store.User, string) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	st := store.NewMemoryStore()
	user := seedActiveUser(t, st, "QR Mobile User", "qr-mobile@example.invalid", uuid.NewString())
	mobileToken := strings.Repeat("m", 64)
	if err := st.CreateSession(context.Background(), mobileToken, user.ID, time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("create mobile session: %v", err)
	}
	router := gin.New()
	RegisterRoutes(router, WithStore(st))
	return router, st, user, mobileToken
}

func postAuthJSON(router *gin.Engine, path string, body any, bearer string) *httptest.ResponseRecorder {
	raw, _ := json.Marshal(body)
	req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	return w
}

func TestQRAuthFullFlowAndSecretIsolation(t *testing.T) {
	router, _, user, mobileToken := setupQRAuthTest(t)

	// 1. Create QR transaction for allowlisted client.
	createRec := postAuthJSON(router, "/api/auth/qr/tx", map[string]string{
		"clientId":      "xworkmate-cloud",
		"clientOrigin":  "https://xworkmate-cloud.svc.plus",
		"deviceSummary": "Chrome on macOS",
	}, "")
	if createRec.Code != http.StatusCreated {
		t.Fatalf("create qr tx: got %d %s", createRec.Code, createRec.Body.String())
	}
	if createRec.Header().Get("Cache-Control") != "no-store" || createRec.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("expected no-store and no-referrer headers, got %v", createRec.Header())
	}
	var created struct {
		TxID        string `json:"txId"`
		QRURL       string `json:"qrUrl"`
		ConfirmCode string `json:"confirmCode"`
		PollSecret  string `json:"pollSecret"`
		ExpiresAt   string `json:"expiresAt"`
	}
	if err := json.Unmarshal(createRec.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode create response: %v", err)
	}
	if !validOAuthToken(created.TxID) || !validOAuthToken(created.PollSecret) || created.TxID == created.PollSecret {
		t.Fatalf("invalid txId or pollSecret: %+v", created)
	}
	if len(created.ConfirmCode) != 6 || strings.Trim(created.ConfirmCode, "0123456789") != "" {
		t.Fatalf("expected 6-digit confirmCode, got %q", created.ConfirmCode)
	}
	parsedQR, err := url.Parse(created.QRURL)
	if err != nil || parsedQR.Scheme != "https" || parsedQR.Host != "accounts.svc.plus" ||
		parsedQR.Query().Get("tx") != created.TxID || len(parsedQR.Query()) != 1 ||
		strings.Contains(created.QRURL, created.PollSecret) || strings.Contains(created.QRURL, created.ConfirmCode) {
		t.Fatalf("qrUrl leaked secret or had unexpected format: %s", created.QRURL)
	}
	exp, err := time.Parse(time.RFC3339, created.ExpiresAt)
	if err != nil || time.Until(exp) <= 75*time.Second || time.Until(exp) > 95*time.Second {
		t.Fatalf("expected ~90s expiry, got %s (err=%v)", created.ExpiresAt, err)
	}

	// 2. GET requires Authorization: Bearer (cookie/query token rejected).
	noAuthReq := httptest.NewRequest(http.MethodGet, "/api/auth/qr/tx/"+created.TxID+"?token="+mobileToken, nil)
	noAuthReq.AddCookie(&http.Cookie{Name: sessionCookieName, Value: mobileToken})
	noAuthRec := httptest.NewRecorder()
	router.ServeHTTP(noAuthRec, noAuthReq)
	if noAuthRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without Bearer header, got %d %s", noAuthRec.Code, noAuthRec.Body.String())
	}

	getReq := httptest.NewRequest(http.MethodGet, "/api/auth/qr/tx/"+created.TxID, nil)
	getReq.Header.Set("Authorization", "Bearer "+mobileToken)
	getRec := httptest.NewRecorder()
	router.ServeHTTP(getRec, getReq)
	if getRec.Code != http.StatusOK {
		t.Fatalf("get qr tx: got %d %s", getRec.Code, getRec.Body.String())
	}
	if strings.Contains(getRec.Body.String(), created.PollSecret) || strings.Contains(getRec.Body.String(), "pollSecret") {
		t.Fatalf("GET leaked pollSecret: %s", getRec.Body.String())
	}
	var inspected map[string]any
	if err := json.Unmarshal(getRec.Body.Bytes(), &inspected); err != nil {
		t.Fatalf("decode inspect: %v", err)
	}
	if inspected["status"] != "pending" || inspected["clientOrigin"] != "https://xworkmate-cloud.svc.plus" ||
		inspected["clientName"] != "XWorkmate Cloud" || inspected["confirmCode"] != created.ConfirmCode ||
		inspected["deviceSummary"] != "Chrome on macOS" {
		t.Fatalf("unexpected inspect payload: %+v", inspected)
	}

	// 3. Redeem while pending must be rejected.
	pendingRedeem := postAuthJSON(router, "/api/auth/qr/tx/"+created.TxID+"/redeem", map[string]string{
		"pollSecret": created.PollSecret,
		"clientId":   "xworkmate-cloud",
	}, "")
	if pendingRedeem.Code != http.StatusConflict || !strings.Contains(pendingRedeem.Body.String(), "qr_tx_not_approved") {
		t.Fatalf("expected 409 qr_tx_not_approved for pending tx, got %d %s", pendingRedeem.Code, pendingRedeem.Body.String())
	}

	// 4. Approve with matching confirmCode.
	approveRec := postAuthJSON(router, "/api/auth/qr/tx/"+created.TxID+"/approve", map[string]string{
		"confirmCode": created.ConfirmCode,
	}, mobileToken)
	if approveRec.Code != http.StatusOK || !strings.Contains(approveRec.Body.String(), `"status":"approved"`) {
		t.Fatalf("approve qr tx: got %d %s", approveRec.Code, approveRec.Body.String())
	}

	// 5. Reject redeem with wrong secret or wrong client without burning tx.
	wrongSecret := postAuthJSON(router, "/api/auth/qr/tx/"+created.TxID+"/redeem", map[string]string{
		"pollSecret": strings.Repeat("0", 64),
		"clientId":   "xworkmate-cloud",
	}, "")
	if wrongSecret.Code != http.StatusForbidden || !strings.Contains(wrongSecret.Body.String(), "invalid_poll_secret") {
		t.Fatalf("expected 403 invalid_poll_secret, got %d %s", wrongSecret.Code, wrongSecret.Body.String())
	}
	wrongClient := postAuthJSON(router, "/api/auth/qr/tx/"+created.TxID+"/redeem", map[string]string{
		"pollSecret": created.PollSecret,
		"clientId":   "portal",
	}, "")
	if wrongClient.Code != http.StatusForbidden || !strings.Contains(wrongClient.Body.String(), "invalid_client") {
		t.Fatalf("expected 403 invalid_client, got %d %s", wrongClient.Code, wrongClient.Body.String())
	}

	// 6. Valid redeem returns a fresh independent session token.
	redeemRec := postAuthJSON(router, "/api/auth/qr/tx/"+created.TxID+"/redeem", map[string]string{
		"pollSecret": created.PollSecret,
		"clientId":   "xworkmate-cloud",
	}, "")
	if redeemRec.Code != http.StatusOK {
		t.Fatalf("redeem qr tx: got %d %s", redeemRec.Code, redeemRec.Body.String())
	}
	var redeemed struct {
		Token       string         `json:"token"`
		AccessToken string         `json:"access_token"`
		ClientID    string         `json:"clientId"`
		User        map[string]any `json:"user"`
	}
	if err := json.Unmarshal(redeemRec.Body.Bytes(), &redeemed); err != nil {
		t.Fatalf("decode redeem: %v", err)
	}
	if redeemed.Token == "" || redeemed.Token == mobileToken || redeemed.AccessToken != redeemed.Token || redeemed.ClientID != "xworkmate-cloud" {
		t.Fatalf("expected fresh independent token, got %+v", redeemed)
	}
	if redeemed.User["id"] != user.ID {
		t.Fatalf("expected user id %s, got %+v", user.ID, redeemed.User)
	}
	sessReq := httptest.NewRequest(http.MethodGet, "/api/auth/session", nil)
	sessReq.Header.Set("Authorization", "Bearer "+redeemed.Token)
	sessRec := httptest.NewRecorder()
	router.ServeHTTP(sessRec, sessReq)
	if sessRec.Code != http.StatusOK {
		t.Fatalf("redeemed token should authenticate /api/auth/session: %d %s", sessRec.Code, sessRec.Body.String())
	}

	// 7. Second redeem rejected with 409 qr_tx_already_redeemed.
	replayRec := postAuthJSON(router, "/api/auth/qr/tx/"+created.TxID+"/redeem", map[string]string{
		"pollSecret": created.PollSecret,
		"clientId":   "xworkmate-cloud",
	}, "")
	if replayRec.Code != http.StatusConflict || !strings.Contains(replayRec.Body.String(), "qr_tx_already_redeemed") {
		t.Fatalf("expected 409 qr_tx_already_redeemed, got %d %s", replayRec.Code, replayRec.Body.String())
	}
}

func TestQRAuthAllowlistAndRejectAndExpiryAndLockout(t *testing.T) {
	router, st, _, mobileToken := setupQRAuthTest(t)

	// Disallowed clientId/clientOrigin combinations rejected.
	badCreates := []map[string]string{
		{"clientId": "evil", "clientOrigin": "https://evil.example.com"},
		{"clientId": "portal", "clientOrigin": "https://xworkmate-cloud.svc.plus"},
		{"clientId": "xworkmate-cloud", "clientOrigin": "http://xworkmate-cloud.svc.plus"},
		{"clientId": "xworkmate-cloud", "clientOrigin": "https://xworkmate-cloud.svc.plus:8443"},
		{"clientId": "xworkmate-cloud", "clientOrigin": "https://xworkmate-cloud.svc.plus/login"},
		{"clientId": "xworkmate-cloud", "clientOrigin": "https://xworkmate-cloud.svc.plus.evil.com"},
	}
	for _, payload := range badCreates {
		rec := postAuthJSON(router, "/api/auth/qr/tx", payload, "")
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "invalid_client") {
			t.Fatalf("payload %+v: got %d %s, want 400 invalid_client", payload, rec.Code, rec.Body.String())
		}
	}

	// Reject flow.
	createRec := postAuthJSON(router, "/api/auth/qr/tx", map[string]string{
		"clientId":     "portal",
		"clientOrigin": "https://www.svc.plus",
	}, "")
	var created struct {
		TxID        string `json:"txId"`
		ConfirmCode string `json:"confirmCode"`
		PollSecret  string `json:"pollSecret"`
	}
	_ = json.Unmarshal(createRec.Body.Bytes(), &created)
	rejectRec := postAuthJSON(router, "/api/auth/qr/tx/"+created.TxID+"/reject", map[string]string{}, mobileToken)
	if rejectRec.Code != http.StatusOK || !strings.Contains(rejectRec.Body.String(), `"status":"rejected"`) {
		t.Fatalf("reject failed: %d %s", rejectRec.Code, rejectRec.Body.String())
	}
	redeemRejected := postAuthJSON(router, "/api/auth/qr/tx/"+created.TxID+"/redeem", map[string]string{
		"pollSecret": created.PollSecret,
		"clientId":   "portal",
	}, "")
	if redeemRejected.Code != http.StatusConflict || !strings.Contains(redeemRejected.Body.String(), "qr_tx_rejected") {
		t.Fatalf("expected 409 qr_tx_rejected, got %d %s", redeemRejected.Code, redeemRejected.Body.String())
	}

	// 5 wrong confirmCode attempts auto-reject the transaction.
	lockRec := postAuthJSON(router, "/api/auth/qr/tx", map[string]string{
		"clientId":     "console",
		"clientOrigin": "https://console.svc.plus",
	}, "")
	var locked struct {
		TxID        string `json:"txId"`
		ConfirmCode string `json:"confirmCode"`
		PollSecret  string `json:"pollSecret"`
	}
	_ = json.Unmarshal(lockRec.Body.Bytes(), &locked)
	wrongCode := "000000"
	if locked.ConfirmCode == wrongCode {
		wrongCode = "999999"
	}
	for i := range qrAuthMaxApproveAttempts {
		rec := postAuthJSON(router, "/api/auth/qr/tx/"+locked.TxID+"/approve", map[string]string{"confirmCode": wrongCode}, mobileToken)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("attempt %d: got %d %s", i+1, rec.Code, rec.Body.String())
		}
	}
	afterLock := postAuthJSON(router, "/api/auth/qr/tx/"+locked.TxID+"/approve", map[string]string{"confirmCode": locked.ConfirmCode}, mobileToken)
	if afterLock.Code != http.StatusConflict || !strings.Contains(afterLock.Body.String(), "qr_tx_not_pending") {
		t.Fatalf("expected locked tx rejected with 409, got %d %s", afterLock.Code, afterLock.Body.String())
	}

	// Expired transaction returns 410.
	expiredTxID := strings.Repeat("c", 64)
	past := time.Now().UTC().Add(-time.Second)
	expiredPayload, _ := json.Marshal(qrAuthTxRecord{
		TxID:           expiredTxID,
		ClientID:       "portal",
		ClientName:     "SVC Plus Portal",
		ClientOrigin:   "https://www.svc.plus",
		ConfirmCode:    "123456",
		PollSecretHash: sha256Hex(strings.Repeat("d", 64)),
		Status:         qrTxStatusApproved,
		CreatedAt:      past.Add(-qrAuthTxTTL),
		ExpiresAt:      past,
	})
	_ = st.CreateOAuthExchangeCode(context.Background(), oauthRecordKey("qrtx", expiredTxID), string(expiredPayload), past, past)
	expiredRedeem := postAuthJSON(router, "/api/auth/qr/tx/"+expiredTxID+"/redeem", map[string]string{
		"pollSecret": strings.Repeat("d", 64),
		"clientId":   "portal",
	}, "")
	if expiredRedeem.Code != http.StatusGone || !strings.Contains(expiredRedeem.Body.String(), "qr_tx_expired") {
		t.Fatalf("expected 410 qr_tx_expired, got %d %s", expiredRedeem.Code, expiredRedeem.Body.String())
	}
}

func TestQRAuthConcurrentRedeemExactlyOnce(t *testing.T) {
	router, _, _, mobileToken := setupQRAuthTest(t)

	createRec := postAuthJSON(router, "/api/auth/qr/tx", map[string]string{
		"clientId":     "xworkmate-remote-desktop",
		"clientOrigin": "https://xworkmate-remote-desktop.svc.plus",
	}, "")
	if createRec.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", createRec.Code, createRec.Body.String())
	}
	var created struct {
		TxID        string `json:"txId"`
		ConfirmCode string `json:"confirmCode"`
		PollSecret  string `json:"pollSecret"`
	}
	_ = json.Unmarshal(createRec.Body.Bytes(), &created)

	approveRec := postAuthJSON(router, "/api/auth/qr/tx/"+created.TxID+"/approve", map[string]string{
		"confirmCode": created.ConfirmCode,
	}, mobileToken)
	if approveRec.Code != http.StatusOK {
		t.Fatalf("approve: %d %s", approveRec.Code, approveRec.Body.String())
	}

	const workers = 16
	var wg sync.WaitGroup
	start := make(chan struct{})
	var succeeded atomic.Int32
	var conflicts atomic.Int32
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			rec := postAuthJSON(router, "/api/auth/qr/tx/"+created.TxID+"/redeem", map[string]string{
				"pollSecret": created.PollSecret,
				"clientId":   "xworkmate-remote-desktop",
			}, "")
			switch rec.Code {
			case http.StatusOK:
				succeeded.Add(1)
			case http.StatusConflict:
				conflicts.Add(1)
			default:
				t.Errorf("unexpected status %d: %s", rec.Code, rec.Body.String())
			}
		}()
	}
	close(start)
	wg.Wait()

	if succeeded.Load() != 1 || conflicts.Load() != workers-1 {
		t.Fatalf("expected exactly 1 success and %d conflicts, got success=%d conflicts=%d", workers-1, succeeded.Load(), conflicts.Load())
	}
}
