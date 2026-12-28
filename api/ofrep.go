package api

import (
	"log/slog"
	"os"
	"strings"

	"github.com/gin-gonic/gin"

	"account/internal/ofrep"
	"account/internal/store"
)

func (h *handler) registerOFREPRoutes(r *gin.Engine) {
	gw, err := ofrep.NewGateway(ofrep.GatewayConfig{
		ResolveIdentity:  h.resolveOFREPIdentity,
		IsHTTPS:          requestIsHTTPS,
		AnonCookieSecret: os.Getenv("FLAG_ANON_COOKIE_SECRET"),
	})
	if err != nil {
		slog.Error("failed to initialize OFREP v1 gateway; routes disabled", "err", err)
		return
	}
	gw.RegisterRoutes(r)
}

// resolveOFREPIdentity extracts a verified user identity when an active Bearer JWT
// or xc_session cookie is present. Unauthenticated or stale callers cleanly resolve
// as anonymous guests (never redirecting to /login or returning 401 on public flags).
func (h *handler) resolveOFREPIdentity(c *gin.Context) ofrep.Identity {
	token := extractToken(c.GetHeader("Authorization"))
	if token == "" {
		if cookie, err := c.Cookie(sessionCookieName); err == nil {
			token = strings.TrimSpace(cookie)
		}
	}
	if token == "" {
		return ofrep.Identity{Role: "anonymous"}
	}

	userID := ""
	if h.tokenService != nil {
		if claims, err := h.tokenService.ValidateAccessToken(token); err == nil && claims != nil {
			userID = strings.TrimSpace(claims.UserID)
		}
	}
	if userID == "" {
		if sess, ok := h.lookupSession(token); ok {
			userID = strings.TrimSpace(sess.userID)
		}
	}
	if userID == "" {
		return ofrep.Identity{Role: "anonymous"}
	}

	user, err := h.store.GetUserByID(c.Request.Context(), userID)
	if err != nil || user == nil || !user.Active {
		return ofrep.Identity{Role: "anonymous"}
	}

	role := "tenant"
	isInternal := false
	switch strings.ToLower(strings.TrimSpace(user.Role)) {
	case store.RoleRoot, store.RoleAdmin:
		role = "admin"
		isInternal = true
	case store.RoleOperator:
		role = "operator"
		isInternal = true
	}

	tenantID := ""
	if tenant, _, err := h.store.ResolveTenantByHost(c.Request.Context(), h.resolveTenantHost(c)); err == nil && tenant != nil {
		tenantID = strings.TrimSpace(tenant.ID)
	}

	return ofrep.Identity{
		Authenticated: true,
		UserID:        user.ID,
		TenantID:      tenantID,
		Role:          role,
		IsInternal:    isInternal,
	}
}
