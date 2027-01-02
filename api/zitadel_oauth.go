package api

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"account/internal/auth"
	"account/internal/ofrep"
	"account/internal/store"
)

const zitadelDiscoveryTimeout = 5 * time.Second

func (h *handler) initZitadelOAuthFromEnv() {
	if h.oauthProviders != nil {
		if _, exists := h.oauthProviders["zitadel"]; exists {
			return
		}
	}

	issuerURL := strings.TrimSpace(os.Getenv("ZITADEL_ISSUER_URL"))
	clientID := strings.TrimSpace(os.Getenv("ZITADEL_CLIENT_ID"))
	clientSecret := strings.TrimSpace(os.Getenv("ZITADEL_CLIENT_SECRET"))
	redirectURL := strings.TrimSpace(os.Getenv("ZITADEL_REDIRECT_URL"))

	var missing []string
	if issuerURL == "" {
		missing = append(missing, "ZITADEL_ISSUER_URL")
	}
	if clientID == "" {
		missing = append(missing, "ZITADEL_CLIENT_ID")
	}
	if clientSecret == "" {
		missing = append(missing, "ZITADEL_CLIENT_SECRET")
	}
	if redirectURL == "" {
		missing = append(missing, "ZITADEL_REDIRECT_URL")
	}
	if len(missing) > 0 {
		if len(missing) < 4 {
			slog.Warn("zitadel oidc not fully configured; skipping provider registration", "missing", missing)
		}
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), zitadelDiscoveryTimeout)
	defer cancel()

	provider, err := auth.NewZitadelProvider(ctx, auth.ZitadelConfig{
		IssuerURL:    issuerURL,
		ClientID:     clientID,
		ClientSecret: clientSecret,
		RedirectURL:  redirectURL,
	})
	if err != nil {
		slog.Warn("zitadel oidc disabled due to discovery/config error", "err", err)
		return
	}

	providers := make(map[string]auth.OAuthProvider, len(h.oauthProviders)+1)
	for k, v := range h.oauthProviders {
		providers[k] = v
	}
	providers["zitadel"] = provider
	h.oauthProviders = providers
}

func (h *handler) initFlagdClientFromEnv() {
	if h.flagdClient != nil {
		return
	}
	client, err := ofrep.NewFlagdClient(os.Getenv("FLAGD_OFREP_URL"))
	if err != nil {
		slog.Error("failed to initialize flagd/OFREP client; zitadel SSO will fail closed", "err", err)
		return
	}
	h.flagdClient = client
}

func (h *handler) enforceZitadelSSOGate(c *gin.Context, profile *auth.OAuthUserProfile) bool {
	if profile == nil {
		respondError(c, http.StatusForbidden, "email_not_verified", "Zitadel email must be verified")
		return false
	}
	email := strings.ToLower(strings.TrimSpace(profile.Email))
	if email == "" || !profile.Verified {
		respondError(c, http.StatusForbidden, "email_not_verified", "Zitadel email must be verified")
		return false
	}

	role := h.resolveZitadelLocalRole(c.Request.Context(), profile.ID, email)
	return h.evaluateZitadelSSOGate(c, profile.ID, email, role)
}

func (h *handler) resolveZitadelLocalRole(ctx context.Context, externalID, email string) string {
	if h.store == nil {
		return "anonymous"
	}
	if userID, err := h.store.GetOAuthIdentityUserID(ctx, "zitadel", externalID); err == nil {
		if user, userErr := h.store.GetUserByID(ctx, userID); userErr == nil && user != nil {
			return normalizeOFREPRole(user.Role)
		}
		return "anonymous"
	} else if !errors.Is(err, store.ErrUserNotFound) {
		return "anonymous"
	}
	if user, err := h.store.GetUserByEmail(ctx, email); err == nil && user != nil {
		return normalizeOFREPRole(user.Role)
	}
	return "anonymous"
}

func normalizeOFREPRole(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case store.RoleRoot, store.RoleAdmin:
		return "admin"
	case store.RoleOperator:
		return "operator"
	default:
		return "tenant"
	}
}

func flagEvaluationEnv() string {
	if env := strings.TrimSpace(os.Getenv("FLAG_ENV")); env != "" {
		return env
	}
	if env := strings.TrimSpace(os.Getenv("APP_ENV")); env != "" {
		return env
	}
	return "prod"
}

func (h *handler) evaluateZitadelSSOGate(c *gin.Context, targetingKey, email, role string) bool {
	if h.flagdClient == nil {
		respondError(c, http.StatusForbidden, "zitadel_sso_disabled", "Zitadel SSO feature gate is unavailable")
		return false
	}
	normalizedEmail := strings.ToLower(strings.TrimSpace(email))
	allowed, res := h.flagdClient.EvaluateBool(c.Request.Context(), ofrep.FlagZitadelSSOEnabled, ofrep.FlagdContext{
		TargetingKey: targetingKey,
		Email:        normalizedEmail,
		EmailDomain:  ofrep.EmailDomainOf(normalizedEmail),
		Role:         role,
		Env:          flagEvaluationEnv(),
	})
	if !allowed {
		c.JSON(http.StatusForbidden, gin.H{
			"error":   "zitadel_sso_disabled",
			"message": "Zitadel SSO is not enabled for this account",
			"reason":  res.Reason,
		})
		return false
	}
	return true
}
