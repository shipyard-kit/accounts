package api

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"account/internal/store"

	"github.com/gin-gonic/gin"
)

const (
	qrAuthTxTTL              = 90 * time.Second
	qrAuthMaxApproveAttempts = 5
	qrAuthMaxCASRetries      = 8
	qrAuthMaxDeviceSummary   = 128
	qrAuthURLBase            = "https://accounts.svc.plus/app/qr-auth"

	qrTxStatusPending  = "pending"
	qrTxStatusApproved = "approved"
	qrTxStatusRejected = "rejected"
	qrTxStatusRedeemed = "redeemed"
)

type qrAuthClientSpec struct {
	Name    string
	Origins []string
}

var qrAuthAllowedClients = map[string]qrAuthClientSpec{
	"portal": {
		Name: "SVC Plus Portal",
		Origins: []string{
			"https://www.svc.plus",
			"https://portal.svc.plus",
			"https://xworkmate.svc.plus",
			"https://xworktech.com",
		},
	},
	"xworkmate-cloud": {
		Name:    "XWorkmate Cloud",
		Origins: []string{"https://xworkmate-cloud.svc.plus"},
	},
	"xworkmate-remote-desktop": {
		Name:    "XWorkmate Remote Desktop",
		Origins: []string{"https://xworkmate-remote-desktop.svc.plus"},
	},
	"console": {
		Name:    "SVC Plus Console",
		Origins: []string{"https://console.svc.plus"},
	},
	"xconnect": {
		Name:    "XConnect",
		Origins: []string{"https://xconnect.svc.plus"},
	},
}

type qrAuthTxRecord struct {
	TxID             string    `json:"txId"`
	ClientID         string    `json:"clientId"`
	ClientName       string    `json:"clientName"`
	ClientOrigin     string    `json:"clientOrigin"`
	DeviceSummary    string    `json:"deviceSummary,omitempty"`
	ConfirmCode      string    `json:"confirmCode"`
	PollSecretHash   string    `json:"pollSecretHash"`
	Status           string    `json:"status"`
	FailedAttempts   int       `json:"failedAttempts,omitempty"`
	ApprovedByUserID string    `json:"approvedByUserId,omitempty"`
	RejectedByUserID string    `json:"rejectedByUserId,omitempty"`
	CreatedAt        time.Time `json:"createdAt"`
	ExpiresAt        time.Time `json:"expiresAt"`
}

func normalizeStrictHTTPSOrigin(raw string) (string, bool) {
	if raw == "" || hasWhitespaceOrControl(raw) || strings.ContainsRune(raw, '\\') {
		return "", false
	}
	parsed, err := url.Parse(raw)
	if err != nil || !strings.EqualFold(parsed.Scheme, "https") || parsed.Host == "" || parsed.Port() != "" ||
		parsed.User != nil || parsed.Opaque != "" || parsed.Path != "" || parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", false
	}
	host := strings.ToLower(parsed.Hostname())
	if host == "" {
		return "", false
	}
	return "https://" + host, true
}

func resolveQRAuthClient(clientID, clientOrigin string) (string, qrAuthClientSpec, string, bool) {
	id := strings.TrimSpace(clientID)
	spec, ok := qrAuthAllowedClients[id]
	if !ok {
		return "", qrAuthClientSpec{}, "", false
	}
	origin, ok := normalizeStrictHTTPSOrigin(strings.TrimSpace(clientOrigin))
	if !ok {
		return "", qrAuthClientSpec{}, "", false
	}
	for _, allowed := range spec.Origins {
		if origin == allowed {
			return id, spec, origin, true
		}
	}
	return "", qrAuthClientSpec{}, "", false
}

func generateSixDigitConfirmCode() (string, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(1000000))
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%06d", n.Int64()), nil
}

func sha256Hex(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

func sanitizeQRDeviceSummary(raw string) string {
	cleaned := strings.TrimSpace(raw)
	cleaned = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, cleaned)
	if utf8.RuneCountInString(cleaned) > qrAuthMaxDeviceSummary {
		runes := []rune(cleaned)
		cleaned = string(runes[:qrAuthMaxDeviceSummary])
	}
	return cleaned
}

func (h *handler) requireBearerUser(c *gin.Context) (*store.User, bool) {
	authHeader := strings.TrimSpace(c.GetHeader("Authorization"))
	if !strings.HasPrefix(strings.ToLower(authHeader), "bearer ") {
		respondError(c, http.StatusUnauthorized, "session_token_required", "mobile bearer token is required")
		return nil, false
	}
	token := strings.TrimSpace(authHeader[7:])
	if token == "" {
		respondError(c, http.StatusUnauthorized, "session_token_required", "mobile bearer token is required")
		return nil, false
	}
	sess, ok := h.lookupSession(token)
	if !ok {
		respondError(c, http.StatusUnauthorized, "invalid_session", "session token is invalid or expired")
		return nil, false
	}
	user, err := h.store.GetUserByID(c.Request.Context(), sess.userID)
	if err != nil {
		respondError(c, http.StatusInternalServerError, "session_user_lookup_failed", "failed to load session user")
		return nil, false
	}
	if !store.HasReviewAccess(user) && h.rejectIfBillingSuspended(c, user.ID) {
		return nil, false
	}
	if !user.Active || user.ArchivedAt != nil {
		respondError(c, http.StatusForbidden, "account_suspended", "your account has been suspended")
		return nil, false
	}
	h.touchUserActivity(c.Request.Context(), user)
	return user, true
}

func setQRAuthHeaders(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	c.Header("Referrer-Policy", "no-referrer")
}

func (h *handler) readQRAuthTx(c *gin.Context, txID string) (string, string, *qrAuthTxRecord, bool) {
	if !validOAuthToken(txID) {
		respondError(c, http.StatusBadRequest, "invalid_tx_id", "invalid QR transaction id")
		return "", "", nil, false
	}
	key := oauthRecordKey("qrtx", txID)
	raw, expiresAt, found, err := h.store.ReadOAuthEnrollment(c.Request.Context(), key)
	if err != nil {
		respondError(c, http.StatusServiceUnavailable, "qr_tx_unavailable", "failed to load QR transaction")
		return "", "", nil, false
	}
	if !found || !time.Now().UTC().Before(expiresAt.UTC()) {
		c.JSON(http.StatusGone, gin.H{"error": "qr_tx_expired", "message": "QR transaction is expired or not found", "status": "expired"})
		return "", "", nil, false
	}
	var rec qrAuthTxRecord
	if err := json.Unmarshal([]byte(raw), &rec); err != nil {
		respondError(c, http.StatusInternalServerError, "qr_tx_corrupt", "invalid QR transaction record")
		return "", "", nil, false
	}
	if !time.Now().UTC().Before(rec.ExpiresAt.UTC()) {
		c.JSON(http.StatusGone, gin.H{"error": "qr_tx_expired", "message": "QR transaction has expired", "status": "expired"})
		return "", "", nil, false
	}
	return key, raw, &rec, true
}

func (h *handler) createQRAuthTx(c *gin.Context) {
	setQRAuthHeaders(c)
	if h.qrCreateByIP != nil && !h.qrCreateByIP.Allow(clientIP(c)) {
		respondError(c, http.StatusTooManyRequests, "rate_limited", "too many QR login attempts, please try again later")
		return
	}
	limitReferralRequestBody(c, 4*1024)
	var req struct {
		ClientID      string `json:"clientId"`
		ClientOrigin  string `json:"clientOrigin"`
		DeviceSummary string `json:"deviceSummary"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		respondError(c, http.StatusBadRequest, "invalid_request", "invalid request payload")
		return
	}
	clientID, spec, origin, ok := resolveQRAuthClient(req.ClientID, req.ClientOrigin)
	if !ok {
		respondError(c, http.StatusBadRequest, "invalid_client", "clientId or clientOrigin is not allowlisted")
		return
	}
	txID, err := h.newRandomToken()
	if err != nil {
		respondError(c, http.StatusInternalServerError, "qr_tx_creation_failed", "failed to create QR transaction")
		return
	}
	pollSecret, err := h.newRandomToken()
	if err != nil {
		respondError(c, http.StatusInternalServerError, "qr_tx_creation_failed", "failed to create QR transaction")
		return
	}
	confirmCode, err := generateSixDigitConfirmCode()
	if err != nil {
		respondError(c, http.StatusInternalServerError, "qr_tx_creation_failed", "failed to create QR transaction")
		return
	}
	now := time.Now().UTC()
	expiresAt := now.Add(qrAuthTxTTL)
	record := qrAuthTxRecord{
		TxID:           txID,
		ClientID:       clientID,
		ClientName:     spec.Name,
		ClientOrigin:   origin,
		DeviceSummary:  sanitizeQRDeviceSummary(req.DeviceSummary),
		ConfirmCode:    confirmCode,
		PollSecretHash: sha256Hex(pollSecret),
		Status:         qrTxStatusPending,
		CreatedAt:      now,
		ExpiresAt:      expiresAt,
	}
	payload, err := json.Marshal(record)
	if err != nil {
		respondError(c, http.StatusInternalServerError, "qr_tx_creation_failed", "failed to serialize QR transaction")
		return
	}
	key := oauthRecordKey("qrtx", txID)
	if err := h.store.CreateOAuthExchangeCode(c.Request.Context(), key, string(payload), expiresAt, expiresAt); err != nil {
		respondError(c, http.StatusServiceUnavailable, "qr_tx_unavailable", "failed to persist QR transaction")
		return
	}
	qrURL := qrAuthURLBase + "?tx=" + url.QueryEscape(txID)
	c.JSON(http.StatusCreated, gin.H{
		"txId":        txID,
		"qrUrl":       qrURL,
		"confirmCode": confirmCode,
		"pollSecret":  pollSecret,
		"expiresAt":   expiresAt.Format(time.RFC3339),
	})
}

func (h *handler) getQRAuthTx(c *gin.Context) {
	setQRAuthHeaders(c)
	if _, ok := h.requireBearerUser(c); !ok {
		return
	}
	_, _, rec, ok := h.readQRAuthTx(c, c.Param("txId"))
	if !ok {
		return
	}
	// Never return pollSecret or pollSecretHash to the scanning device.
	c.JSON(http.StatusOK, gin.H{
		"txId":          rec.TxID,
		"clientId":      rec.ClientID,
		"clientName":    rec.ClientName,
		"clientOrigin":  rec.ClientOrigin,
		"deviceSummary": rec.DeviceSummary,
		"confirmCode":   rec.ConfirmCode,
		"status":        rec.Status,
		"expiresAt":     rec.ExpiresAt.UTC().Format(time.RFC3339),
	})
}

func (h *handler) approveQRAuthTx(c *gin.Context) {
	setQRAuthHeaders(c)
	user, ok := h.requireBearerUser(c)
	if !ok {
		return
	}
	limitReferralRequestBody(c, 4*1024)
	var req struct {
		ConfirmCode string `json:"confirmCode"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		respondError(c, http.StatusBadRequest, "invalid_request", "invalid request payload")
		return
	}
	submitted := strings.TrimSpace(req.ConfirmCode)
	if len(submitted) != 6 || strings.Trim(submitted, "0123456789") != "" {
		respondError(c, http.StatusBadRequest, "invalid_confirm_code", "confirmCode must be a 6-digit code")
		return
	}
	txID := c.Param("txId")
	for range qrAuthMaxCASRetries {
		key, raw, rec, ok := h.readQRAuthTx(c, txID)
		if !ok {
			return
		}
		if rec.Status != qrTxStatusPending {
			c.JSON(http.StatusConflict, gin.H{"error": "qr_tx_not_pending", "message": "QR transaction is no longer pending", "status": rec.Status})
			return
		}
		if subtle.ConstantTimeCompare([]byte(submitted), []byte(rec.ConfirmCode)) != 1 {
			nextRec := *rec
			nextRec.FailedAttempts++
			if nextRec.FailedAttempts >= qrAuthMaxApproveAttempts {
				nextRec.Status = qrTxStatusRejected
				nextRec.RejectedByUserID = user.ID
			}
			nextRaw, err := json.Marshal(nextRec)
			if err != nil {
				respondError(c, http.StatusInternalServerError, "qr_tx_update_failed", "failed to update QR transaction")
				return
			}
			updated, err := h.store.UpdateOAuthEnrollment(c.Request.Context(), key, raw, string(nextRaw))
			if err != nil {
				respondError(c, http.StatusServiceUnavailable, "qr_tx_unavailable", "failed to update QR transaction")
				return
			}
			if !updated {
				continue
			}
			c.JSON(http.StatusBadRequest, gin.H{
				"error":   "invalid_confirm_code",
				"message": "confirmCode does not match",
				"status":  nextRec.Status,
			})
			return
		}
		nextRec := *rec
		nextRec.Status = qrTxStatusApproved
		nextRec.ApprovedByUserID = user.ID
		nextRaw, err := json.Marshal(nextRec)
		if err != nil {
			respondError(c, http.StatusInternalServerError, "qr_tx_update_failed", "failed to update QR transaction")
			return
		}
		updated, err := h.store.UpdateOAuthEnrollment(c.Request.Context(), key, raw, string(nextRaw))
		if err != nil {
			respondError(c, http.StatusServiceUnavailable, "qr_tx_unavailable", "failed to update QR transaction")
			return
		}
		if !updated {
			continue
		}
		c.JSON(http.StatusOK, gin.H{
			"txId":      nextRec.TxID,
			"status":    nextRec.Status,
			"expiresAt": nextRec.ExpiresAt.UTC().Format(time.RFC3339),
		})
		return
	}
	respondError(c, http.StatusConflict, "qr_tx_conflict", "QR transaction changed concurrently; retry")
}

func (h *handler) rejectQRAuthTx(c *gin.Context) {
	setQRAuthHeaders(c)
	user, ok := h.requireBearerUser(c)
	if !ok {
		return
	}
	txID := c.Param("txId")
	for range qrAuthMaxCASRetries {
		key, raw, rec, ok := h.readQRAuthTx(c, txID)
		if !ok {
			return
		}
		if rec.Status != qrTxStatusPending {
			c.JSON(http.StatusConflict, gin.H{"error": "qr_tx_not_pending", "message": "QR transaction is no longer pending", "status": rec.Status})
			return
		}
		nextRec := *rec
		nextRec.Status = qrTxStatusRejected
		nextRec.RejectedByUserID = user.ID
		nextRaw, err := json.Marshal(nextRec)
		if err != nil {
			respondError(c, http.StatusInternalServerError, "qr_tx_update_failed", "failed to update QR transaction")
			return
		}
		updated, err := h.store.UpdateOAuthEnrollment(c.Request.Context(), key, raw, string(nextRaw))
		if err != nil {
			respondError(c, http.StatusServiceUnavailable, "qr_tx_unavailable", "failed to update QR transaction")
			return
		}
		if !updated {
			continue
		}
		c.JSON(http.StatusOK, gin.H{
			"txId":      nextRec.TxID,
			"status":    nextRec.Status,
			"expiresAt": nextRec.ExpiresAt.UTC().Format(time.RFC3339),
		})
		return
	}
	respondError(c, http.StatusConflict, "qr_tx_conflict", "QR transaction changed concurrently; retry")
}

func (h *handler) redeemQRAuthTx(c *gin.Context) {
	setQRAuthHeaders(c)
	limitReferralRequestBody(c, 4*1024)
	var req struct {
		PollSecret string `json:"pollSecret"`
		ClientID   string `json:"clientId"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		respondError(c, http.StatusBadRequest, "invalid_request", "invalid request payload")
		return
	}
	pollSecret := strings.TrimSpace(req.PollSecret)
	clientID := strings.TrimSpace(req.ClientID)
	txID := c.Param("txId")
	for range qrAuthMaxCASRetries {
		key, raw, rec, ok := h.readQRAuthTx(c, txID)
		if !ok {
			return
		}
		if !validOAuthToken(pollSecret) || subtle.ConstantTimeCompare([]byte(sha256Hex(pollSecret)), []byte(rec.PollSecretHash)) != 1 {
			respondError(c, http.StatusForbidden, "invalid_poll_secret", "invalid pollSecret")
			return
		}
		if clientID == "" || subtle.ConstantTimeCompare([]byte(clientID), []byte(rec.ClientID)) != 1 {
			respondError(c, http.StatusForbidden, "invalid_client", "clientId does not match QR transaction")
			return
		}
		switch rec.Status {
		case qrTxStatusPending:
			c.JSON(http.StatusConflict, gin.H{"error": "qr_tx_not_approved", "message": "QR transaction is still pending approval", "status": qrTxStatusPending})
			return
		case qrTxStatusRejected:
			c.JSON(http.StatusConflict, gin.H{"error": "qr_tx_rejected", "message": "QR transaction was rejected", "status": qrTxStatusRejected})
			return
		case qrTxStatusRedeemed:
			c.JSON(http.StatusConflict, gin.H{"error": "qr_tx_already_redeemed", "message": "QR transaction has already been redeemed", "status": qrTxStatusRedeemed})
			return
		case qrTxStatusApproved:
		default:
			respondError(c, http.StatusConflict, "qr_tx_not_approved", "QR transaction cannot be redeemed")
			return
		}

		// Atomic single-use transition approved -> redeemed before issuing any session.
		nextRec := *rec
		nextRec.Status = qrTxStatusRedeemed
		nextRaw, err := json.Marshal(nextRec)
		if err != nil {
			respondError(c, http.StatusInternalServerError, "qr_tx_update_failed", "failed to update QR transaction")
			return
		}
		updated, err := h.store.UpdateOAuthEnrollment(c.Request.Context(), key, raw, string(nextRaw))
		if err != nil {
			respondError(c, http.StatusServiceUnavailable, "qr_tx_unavailable", "failed to update QR transaction")
			return
		}
		if !updated {
			// Re-read to report exact terminal status (e.g. qr_tx_already_redeemed) to losing racer.
			continue
		}

		user, err := h.store.GetUserByID(c.Request.Context(), rec.ApprovedByUserID)
		if err != nil || user == nil {
			respondError(c, http.StatusUnauthorized, "invalid_session", "approving user is unavailable")
			return
		}
		if !user.Active || user.ArchivedAt != nil {
			respondError(c, http.StatusForbidden, "account_suspended", "account is disabled")
			return
		}
		if !store.HasReviewAccess(user) && h.rejectIfBillingSuspended(c, user.ID) {
			return
		}

		var token string
		var expiresAt time.Time
		if user.MFAEnabled && strings.TrimSpace(user.MFATOTPSecret) != "" {
			token, expiresAt, err = h.createSession(user.ID, store.MFAFingerprint(user.MFATOTPSecret))
		} else {
			token, expiresAt, err = h.createSession(user.ID)
		}
		if err != nil {
			respondError(c, http.StatusInternalServerError, "session_creation_failed", "failed to create session")
			return
		}
		expiresIn := int64(time.Until(expiresAt).Seconds())
		if expiresIn < 0 {
			expiresIn = 0
		}
		c.JSON(http.StatusOK, gin.H{
			"token":        token,
			"access_token": token,
			"expiresAt":    expiresAt.UTC().Format(time.RFC3339),
			"expires_in":   expiresIn,
			"clientId":     rec.ClientID,
			"clientOrigin": rec.ClientOrigin,
			"user":         sanitizeUser(user, nil),
		})
		return
	}
	c.JSON(http.StatusConflict, gin.H{"error": "qr_tx_already_redeemed", "message": "QR transaction has already been redeemed", "status": qrTxStatusRedeemed})
}
