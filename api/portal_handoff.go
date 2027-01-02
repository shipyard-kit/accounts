package api

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"time"

	"account/internal/store"

	"github.com/gin-gonic/gin"
)

const portalHandoffTTL = 30 * time.Second

var portalHandoffTargets = map[string]string{
	"https://xworkmate-cloud.svc.plus":          "/auth/handoff",
	"https://xworkmate-remote-desktop.svc.plus": "/auth/handoff",
	"https://console.svc.plus":                  "/api/auth/portal-handoff",
}

type portalHandoffRecord struct {
	UserID       string    `json:"userId"`
	TargetOrigin string    `json:"targetOrigin"`
	ReturnPath   string    `json:"returnPath"`
	TenantDomain string    `json:"tenantDomain"`
	CreatedAt    time.Time `json:"createdAt"`
	ExpiresAt    time.Time `json:"expiresAt"`
}

func validateSafeRelativeReturnPath(raw string) (string, bool) {
	if raw == "" {
		return "/", true
	}
	if len(raw) > 1024 || hasWhitespaceOrControl(raw) || strings.ContainsRune(raw, '\\') {
		return "", false
	}
	if !strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, "//") {
		return "", false
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.IsAbs() || parsed.Scheme != "" || parsed.Host != "" ||
		parsed.User != nil || parsed.Opaque != "" || strings.HasPrefix(parsed.Path, "//") {
		return "", false
	}
	return raw, true
}

func (h *handler) createPortalHandoff(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	c.Header("Referrer-Policy", "no-referrer")
	user, ok := h.requireAuthenticatedUser(c)
	if !ok {
		return
	}
	limitReferralRequestBody(c, 4*1024)
	var req struct {
		TargetOrigin string `json:"targetOrigin"`
		ReturnPath   string `json:"returnPath"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		respondError(c, http.StatusBadRequest, "invalid_request", "invalid request payload")
		return
	}
	origin, originOK := normalizeStrictHTTPSOrigin(strings.TrimSpace(req.TargetOrigin))
	if !originOK {
		respondError(c, http.StatusBadRequest, "invalid_target_origin", "targetOrigin is not allowlisted")
		return
	}
	exchangePath, allowed := portalHandoffTargets[origin]
	if !allowed {
		respondError(c, http.StatusBadRequest, "invalid_target_origin", "targetOrigin is not allowlisted")
		return
	}
	returnPath, pathOK := validateSafeRelativeReturnPath(req.ReturnPath)
	if !pathOK {
		respondError(c, http.StatusBadRequest, "invalid_return_path", "returnPath must be a safe relative path")
		return
	}
	handoffCode, err := h.newRandomToken()
	if err != nil {
		respondError(c, http.StatusInternalServerError, "handoff_creation_failed", "failed to create handoff code")
		return
	}
	now := time.Now().UTC()
	expiresAt := now.Add(portalHandoffTTL)
	record := portalHandoffRecord{
		UserID:       user.ID,
		TargetOrigin: origin,
		ReturnPath:   returnPath,
		TenantDomain: store.SharedTenantDomain(),
		CreatedAt:    now,
		ExpiresAt:    expiresAt,
	}
	payload, err := json.Marshal(record)
	if err != nil {
		respondError(c, http.StatusInternalServerError, "handoff_creation_failed", "failed to serialize handoff record")
		return
	}
	key := oauthRecordKey("portal_handoff", handoffCode)
	if err := h.store.CreateOAuthExchangeCode(c.Request.Context(), key, string(payload), expiresAt, expiresAt); err != nil {
		respondError(c, http.StatusServiceUnavailable, "handoff_unavailable", "failed to persist handoff code")
		return
	}
	q := url.Values{}
	q.Set("code", handoffCode)
	q.Set("return_path", returnPath)
	exchangeURL := origin + exchangePath + "?" + q.Encode()
	c.JSON(http.StatusOK, gin.H{
		"handoffCode":  handoffCode,
		"exchangeUrl":  exchangeURL,
		"targetOrigin": origin,
		"returnPath":   returnPath,
		"expiresAt":    expiresAt.Format(time.RFC3339),
	})
}

func (h *handler) redeemPortalHandoff(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	c.Header("Referrer-Policy", "no-referrer")
	limitReferralRequestBody(c, 4*1024)
	var req struct {
		HandoffCode  string `json:"handoffCode"`
		TargetOrigin string `json:"targetOrigin"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		respondError(c, http.StatusBadRequest, "invalid_request", "invalid request payload")
		return
	}
	handoffCode := strings.TrimSpace(req.HandoffCode)
	if !validOAuthToken(handoffCode) {
		respondError(c, http.StatusUnauthorized, "invalid_handoff_code", "handoff code is invalid or expired")
		return
	}
	ctx := c.Request.Context()
	key := oauthRecordKey("portal_handoff", handoffCode)

	// Peek first so a mismatched targetOrigin does not burn a legitimate code.
	rawPeek, peekExpires, found, err := h.store.ReadOAuthEnrollment(ctx, key)
	if err != nil {
		respondError(c, http.StatusServiceUnavailable, "handoff_unavailable", "failed to load handoff code")
		return
	}
	if !found || !time.Now().UTC().Before(peekExpires.UTC()) {
		respondError(c, http.StatusUnauthorized, "invalid_handoff_code", "handoff code is invalid or expired")
		return
	}
	var peek portalHandoffRecord
	if err := json.Unmarshal([]byte(rawPeek), &peek); err != nil || !time.Now().UTC().Before(peek.ExpiresAt.UTC()) {
		respondError(c, http.StatusUnauthorized, "invalid_handoff_code", "handoff code is invalid or expired")
		return
	}
	if reqTarget := strings.TrimSpace(req.TargetOrigin); reqTarget != "" {
		normalized, ok := normalizeStrictHTTPSOrigin(reqTarget)
		if !ok || normalized != peek.TargetOrigin {
			respondError(c, http.StatusForbidden, "target_origin_mismatch", "targetOrigin does not match handoff code")
			return
		}
	}

	// Atomically consume the handoff code once.
	raw, _, consumed, err := h.store.ConsumeOAuthExchangeCode(ctx, key)
	if err != nil {
		respondError(c, http.StatusServiceUnavailable, "handoff_unavailable", "failed to consume handoff code")
		return
	}
	if !consumed {
		respondError(c, http.StatusUnauthorized, "invalid_handoff_code", "handoff code is invalid or expired")
		return
	}
	var rec portalHandoffRecord
	if err := json.Unmarshal([]byte(raw), &rec); err != nil {
		respondError(c, http.StatusUnauthorized, "invalid_handoff_code", "handoff code is invalid or expired")
		return
	}
	user, err := h.store.GetUserByID(ctx, rec.UserID)
	if err != nil || user == nil {
		respondError(c, http.StatusUnauthorized, "invalid_handoff_code", "handoff user is unavailable")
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
	groups := user.Groups
	if groups == nil {
		groups = []string{}
	}
	permissions := user.Permissions
	if permissions == nil {
		permissions = []string{}
	}
	c.JSON(http.StatusOK, gin.H{
		"valid":        true,
		"targetOrigin": rec.TargetOrigin,
		"returnPath":   rec.ReturnPath,
		"sessionToken": token,
		"expiresAt":    expiresAt.UTC().Format(time.RFC3339),
		"expires_in":   expiresIn,
		"user": gin.H{
			"id":           user.ID,
			"email":        user.Email,
			"name":         user.Name,
			"role":         user.Role,
			"tenantDomain": rec.TenantDomain,
			"groups":       groups,
			"permissions":  permissions,
			"mfaEnabled":   user.MFAEnabled,
		},
	})
}
