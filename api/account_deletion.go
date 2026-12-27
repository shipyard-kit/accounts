package api

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"strings"
	"time"

	"account/internal/store"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
	"golang.org/x/crypto/bcrypt"
)

const (
	deletionEmailTTL      = 10 * time.Minute
	deletionEmailCooldown = time.Minute
)

// WithAccountDeletionRequests enables intake after the operator fulfillment
// process has been qualified. The routes are absent by default.
func WithAccountDeletionRequests(enabled bool) Option {
	return func(h *handler) {
		h.accountDeletionRequestsEnabled = enabled
	}
}

type accountDeletionInput struct {
	Password  string `json:"password"`
	MFACode   string `json:"mfaCode"`
	EmailCode string `json:"emailCode"`
}

func (h *handler) authenticateAccountDeletion(c *gin.Context) (*store.User, string, bool) {
	c.Header("Cache-Control", "no-store")
	// Require explicit bearer authentication on this destructive route. A
	// cookie, query string token or independently verified JWT is insufficient.
	scheme, credential, _ := strings.Cut(c.GetHeader("Authorization"), " ")
	token := strings.TrimSpace(credential)
	if !strings.EqualFold(scheme, "Bearer") || token == "" {
		respondError(c, http.StatusUnauthorized, "invalid_session", "an Accounts bearer session is required")
		return nil, "", false
	}
	ctx := c.Request.Context()
	userID, _, err := h.store.GetSession(ctx, token)
	if errors.Is(err, store.ErrSessionNotFound) {
		respondError(c, http.StatusUnauthorized, "invalid_session", "session is invalid or expired")
		return nil, "", false
	}
	if err != nil {
		respondError(c, http.StatusServiceUnavailable, "deletion_unavailable", "failed to verify session")
		return nil, "", false
	}
	user, err := h.store.GetUserByID(ctx, userID)
	if errors.Is(err, store.ErrUserNotFound) {
		respondError(c, http.StatusUnauthorized, "invalid_session", "session user is unavailable")
		return nil, "", false
	}
	if err != nil {
		respondError(c, http.StatusServiceUnavailable, "deletion_unavailable", "failed to load account")
		return nil, "", false
	}
	if store.AccountDeletionProtected(user) {
		respondError(c, http.StatusForbidden, "protected_account", "this account cannot request self-service deletion")
		return nil, "", false
	}
	// Billing suspension does not invalidate a session for this specific
	// action. No paid feature or billing write is authorized by this check.
	if !user.Active {
		respondError(c, http.StatusForbidden, "account_suspended", "account is disabled")
		return nil, "", false
	}
	return user, token, true
}

func deletionEmailProof(session, code string) string {
	sum := sha256.Sum256([]byte(session + "\x00" + strings.TrimSpace(code)))
	return hex.EncodeToString(sum[:])
}

func (h *handler) issueAccountDeletionEmailCode(c *gin.Context) {
	user, session, ok := h.authenticateAccountDeletion(c)
	if !ok {
		return
	}
	email := strings.ToLower(strings.TrimSpace(user.Email))
	if user.PasswordHash != "" || !user.EmailVerified || email == "" {
		respondError(c, http.StatusConflict, "email_proof_unavailable", "email confirmation requires a verified account without a password")
		return
	}
	if !h.emailSenderConfigured {
		respondError(c, http.StatusServiceUnavailable, "deletion_unavailable", "email delivery is unavailable")
		return
	}
	code, err := h.newRandomToken()
	if err != nil {
		respondError(c, http.StatusServiceUnavailable, "deletion_unavailable", "failed to generate confirmation code")
		return
	}
	ctx := c.Request.Context()
	now := time.Now().UTC()
	challenge := &store.PasswordRecoveryChallenge{
		ID: uuid.NewString(), UserID: user.ID, Email: email, Kind: store.AccountDeletionEmailChallenge,
		SecretHash: deletionEmailProof(session, code), CreatedAt: now, ExpiresAt: now.Add(deletionEmailTTL),
	}
	if err := h.store.CreatePasswordRecoveryCodeChallenge(ctx, challenge, deletionEmailCooldown); err != nil {
		if errors.Is(err, store.ErrPasswordRecoveryCooldown) {
			c.Header("Retry-After", "60")
			respondError(c, http.StatusTooManyRequests, "rate_limited", "wait before requesting another confirmation code")
			return
		}
		respondError(c, http.StatusServiceUnavailable, "deletion_unavailable", "failed to store confirmation code")
		return
	}
	if err := h.emailSender.Send(ctx, EmailMessage{
		To: []string{email}, Subject: "Confirm your account deletion request",
		PlainBody: "Enter this code in the app to request account deletion. It expires in 10 minutes.\n\n" +
			code + "\n\nIf you did not request it, ignore this email.",
	}); err != nil {
		_ = h.store.InvalidatePasswordRecoveryChallenge(ctx, challenge.ID, time.Now().UTC())
		respondError(c, http.StatusServiceUnavailable, "deletion_unavailable", "failed to send confirmation code")
		return
	}
	c.JSON(http.StatusAccepted, gin.H{"status": "email_code_sent", "expiresAt": challenge.ExpiresAt})
}

func (h *handler) requestAccountDeletion(c *gin.Context) {
	user, session, ok := h.authenticateAccountDeletion(c)
	if !ok {
		return
	}
	var input accountDeletionInput
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 4096)
	if hasQueryParameter(c, "password", "mfaCode", "emailCode") || c.ShouldBindJSON(&input) != nil {
		respondError(c, http.StatusBadRequest, "invalid_request", "provide confirmation credentials in the JSON body")
		return
	}
	if !allowAuthProbe(c, h.deletionProofByIP, h.deletionProofByUser, user.ID) {
		return
	}
	emailProof := ""
	if user.PasswordHash != "" {
		if bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte(input.Password)) != nil {
			respondError(c, http.StatusUnauthorized, "reauthentication_failed", "current password is required")
			return
		}
	} else {
		if !user.EmailVerified || strings.TrimSpace(user.Email) == "" || len(strings.TrimSpace(input.EmailCode)) != 64 {
			respondError(c, http.StatusUnauthorized, "email_proof_required", "a deletion confirmation code from your verified email is required")
			return
		}
		emailProof = deletionEmailProof(session, input.EmailCode)
	}
	if user.MFAEnabled {
		valid, _ := totp.ValidateCustom(strings.TrimSpace(input.MFACode), user.MFATOTPSecret, time.Now().UTC(), totp.ValidateOpts{
			Period: 30, Skew: 1, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1,
		})
		if strings.TrimSpace(user.MFATOTPSecret) == "" || !valid {
			respondError(c, http.StatusUnauthorized, "mfa_proof_required", "a current authenticator code is required")
			return
		}
	}
	receipt, err := h.store.RequestAccountDeletion(c.Request.Context(), user, session, emailProof)
	switch {
	case errors.Is(err, store.ErrSessionNotFound):
		respondError(c, http.StatusUnauthorized, "invalid_session", "session is invalid or expired")
	case errors.Is(err, store.ErrAccountDeletionProof):
		respondError(c, http.StatusUnauthorized, "reauthentication_failed", "confirmation expired or credentials changed")
	case errors.Is(err, store.ErrUserProtected):
		respondError(c, http.StatusForbidden, "protected_account", "this account cannot request self-service deletion")
	case errors.Is(err, store.ErrAccountDeletionPending):
		respondError(c, http.StatusConflict, "account_deletion_pending", "account deletion is already pending")
	case err != nil:
		respondError(c, http.StatusServiceUnavailable, "deletion_unavailable", "failed to accept deletion request")
	default:
		h.removeMFAChallengesForUser(user.ID)
		h.removeReactivationCode(user.Email)
		c.SetSameSite(http.SameSiteLaxMode)
		c.SetCookie(sessionCookieName, "", -1, "/", h.cookieDomainFor(c), requestIsHTTPS(c), true)
		c.JSON(http.StatusAccepted, gin.H{"requestId": receipt.ID, "requestedAt": receipt.RequestedAt, "status": "pending"})
	}
}
