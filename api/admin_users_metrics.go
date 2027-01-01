package api

import (
	"errors"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"

	"account/internal/service"
	"account/internal/store"
)

const (
	permissionAdminSettingsRead  = "admin.settings.read"
	permissionAdminSettingsWrite = "admin.settings.write"
	permissionAdminUsersMetrics  = "admin.users.metrics.read"
	permissionAdminBillingLedger = "admin.billing.ledger.read"
	permissionAdminUsersListRead = "admin.users.list.read"
	permissionAdminAgentsStatus  = "admin.agents.status.read"
	// permissionAdminAgentsGrantsWrite gates creating, renewing, and revoking
	// temporary Free grants on bound Custom nodes. Operators can view agent
	// inventory and grant status by default, but write access requires this
	// explicit permission.
	permissionAdminAgentsGrantsWrite = "admin.agents.grants.write"
	permissionAdminUsersPause        = "admin.users.pause.write"
	permissionAdminUsersResume       = "admin.users.resume.write"
	// Distinct from pause/resume above, which move AccountQuotaState's
	// ProxyAccessState (VLESS). These two move users.active -- the flag
	// auth.RequireActiveUser checks on every protected endpoint, so an
	// account without it can log in and then be refused everywhere else.
	permissionAdminUsersActivate   = "admin.users.activate.write"
	permissionAdminUsersDeactivate = "admin.users.deactivate.write"
	permissionAdminUsersDelete     = "admin.users.delete.write"
	permissionAdminUsersRenewUUID  = "admin.users.renew_uuid.write"
	permissionAdminUsersRoleWrite  = "admin.users.role.write"
	permissionAdminBlacklistRead   = "admin.blacklist.read"
	permissionAdminBlacklistWrite  = "admin.blacklist.write"
	// permissionAdminBillingMoneyWrite gates the two operations that move real
	// money: crediting/debiting an account balance, and publishing the price
	// catalog the public pricing page reads. Being able to edit the price list
	// and being able to put money into an account are not the same level of
	// trust, so they no longer share admin.settings.write.
	permissionAdminBillingMoneyWrite = "admin.billing.money.write"
	permissionXConnectZeroRead       = "xconnect.zero.read"
	permissionXConnectZeroManage     = "xconnect.zero.manage"
)

var defaultOperatorPermissions = map[string]bool{
	permissionXConnectZeroRead:       true,
	permissionXConnectZeroManage:     false,
	permissionAdminSettingsRead:      true,
	permissionAdminSettingsWrite:     false,
	permissionAdminUsersMetrics:      true,
	permissionAdminBillingLedger:     true,
	permissionAdminUsersListRead:     true,
	permissionAdminAgentsStatus:      true,
	permissionAdminAgentsGrantsWrite: false,
	permissionAdminUsersPause:        true,
	permissionAdminUsersResume:       true,
	// Asymmetric on purpose. Restoring an account an operator is already
	// fielding a support request about is low risk and reversible, so it sits
	// with pause/resume. Withdrawing every protected endpoint from an account
	// is closer to delete in blast radius, so it stays with the admin until
	// someone grants it deliberately through the permission matrix.
	permissionAdminUsersActivate:   true,
	permissionAdminUsersDeactivate: false,
	permissionAdminUsersDelete:     false,
	permissionAdminUsersRenewUUID:  true,
	permissionAdminUsersRoleWrite:  false,
	permissionAdminBlacklistRead:   true,
	permissionAdminBlacklistWrite:  true,
	// Denied to operators by default. It can still be granted deliberately
	// through the permission matrix, but it is not something an operator holds
	// simply by being an operator.
	permissionAdminBillingMoneyWrite: false,
}

func (h *handler) adminUsersMetrics(c *gin.Context) {
	if h.metricsProvider == nil {
		respondError(c, http.StatusServiceUnavailable, "metrics_unavailable", "user metrics provider is not configured")
		return
	}

	if _, ok := h.requireAdminPermission(c, permissionAdminUsersMetrics); !ok {
		return
	}

	metrics, err := h.metricsProvider.Compute(c.Request.Context())
	if err != nil {
		status := http.StatusInternalServerError
		message := "failed to compute user metrics"
		if errors.Is(err, service.ErrUserRepositoryNotConfigured) || errors.Is(err, service.ErrSubscriptionProviderNotConfigured) {
			status = http.StatusServiceUnavailable
			message = "user metrics dependency is not available"
		}
		respondError(c, status, "metrics_unavailable", message)
		return
	}

	c.JSON(http.StatusOK, metrics)
}

func (h *handler) requireAdminPermission(c *gin.Context, permission string) (*store.User, bool) {
	token := h.resolveSessionToken(c)
	if token == "" {
		respondError(c, http.StatusUnauthorized, "session_token_required", "session token is required")
		return nil, false
	}

	sess, ok := h.lookupSession(token)
	if !ok {
		respondError(c, http.StatusUnauthorized, "invalid_session", "session not found or expired")
		return nil, false
	}

	user, err := h.store.GetUserByID(c.Request.Context(), sess.userID)
	if err != nil {
		respondError(c, http.StatusInternalServerError, "session_user_lookup_failed", "failed to load session user")
		return nil, false
	}
	if !user.Active {
		respondError(c, http.StatusForbidden, "account_suspended", "your account has been suspended")
		return nil, false
	}

	if h.isReadOnlyAccount(user) && c.Request.Method != http.MethodGet {
		respondError(c, http.StatusForbidden, "read_only_account", "demo account is read-only")
		return nil, false
	}

	if store.IsRootRole(user.Role) {
		return user, true
	}
	if strings.EqualFold(strings.TrimSpace(user.Role), store.RoleAdmin) {
		return user, true
	}

	if store.IsOperatorRole(user.Role) {
		if permission != "" && !hasPermission(user.Permissions, permission) && !h.operatorPermissionAllowed(c, permission) {
			respondError(c, http.StatusForbidden, "forbidden", "operator permission denied")
			return nil, false
		}
		return user, true
	}

	if strings.EqualFold(strings.TrimSpace(user.Role), store.RoleReadOnly) {
		method := c.Request.Method
		if method != http.MethodGet && method != http.MethodHead {
			respondError(c, http.StatusForbidden, "read_only_account", "demo account is read-only")
			return nil, false
		}
		if permission == "" || !hasPermission(user.Permissions, permission) {
			respondError(c, http.StatusForbidden, "forbidden", "readonly permission denied")
			return nil, false
		}
		return user, true
	}

	respondError(c, http.StatusForbidden, "forbidden", "insufficient permissions")
	return nil, false
}

func (h *handler) operatorPermissionAllowed(c *gin.Context, permission string) bool {
	defaultAllowed := defaultOperatorPermissions[permission]
	settings, err := service.GetAdminSettings(c.Request.Context())
	if err != nil {
		return defaultAllowed
	}

	module, ok := settings.Matrix[permission]
	if !ok {
		return defaultAllowed
	}

	allowed, ok := module[store.RoleOperator]
	if !ok {
		return defaultAllowed
	}
	return allowed
}

func hasPermission(permissions []string, target string) bool {
	target = strings.TrimSpace(target)
	if target == "" {
		return false
	}
	for _, permission := range permissions {
		normalized := strings.TrimSpace(permission)
		if normalized == "*" || strings.EqualFold(normalized, target) {
			return true
		}
	}
	return false
}

func (h *handler) resolveSessionToken(c *gin.Context) string {
	token := extractToken(c.GetHeader("Authorization"))
	if token == "" {
		if value := c.Query("token"); value != "" {
			token = value
		}
	}
	if token == "" {
		if cookie, err := c.Cookie(sessionCookieName); err == nil {
			cookie = strings.TrimSpace(cookie)
			if cookie != "" {
				token = cookie
			}
		}
	}
	return strings.TrimSpace(token)
}

func registerAdminRoutes(group *gin.RouterGroup, h *handler) {
	admin := group.Group("/admin")
	admin.GET("/users/metrics", h.adminUsersMetrics)
	admin.GET("/agents/status", h.adminAgentStatus)
	admin.GET("/agents/inventory", h.adminAgentInventory)
	admin.GET("/agents/grants", h.adminListAgentFreeGrants)
	admin.POST("/agents/grants", h.adminUpsertAgentFreeGrant)
	admin.PUT("/agents/grants", h.adminUpsertAgentFreeGrant)
	admin.DELETE("/agents/grants", h.adminRevokeAgentFreeGrant)
	admin.GET("/traffic/nodes", h.adminTrafficNodes)
	admin.GET("/traffic/accounts/:uuid", h.adminTrafficAccount)
	admin.GET("/collector/status", h.adminCollectorStatus)
	admin.GET("/scheduler/status", h.adminSchedulerStatus)

	// User management
	admin.POST("/users", h.createCustomUser)
	admin.POST("/users/:userId/pause", h.pauseUser)
	admin.POST("/users/:userId/resume", h.resumeUser)
	admin.POST("/users/:userId/activate", h.activateUser)
	admin.POST("/users/:userId/reactivate", h.activateUser)
	admin.POST("/users/:userId/deactivate", h.deactivateUser)
	admin.DELETE("/users/:userId", h.deleteUser)
	admin.POST("/users/:userId/renew-uuid", h.renewProxyUUID)

	// Email blacklist
	admin.GET("/blacklist", h.listBlacklist)
	admin.POST("/blacklist", h.addToBlacklist)
	admin.DELETE("/blacklist/:email", h.removeFromBlacklist)

	// Sandbox mode
	admin.GET("/sandbox/binding", h.getSandboxBinding)
	admin.POST("/sandbox/bind", h.bindSandboxNode)

	// Ads provider configuration
	admin.GET("/ads-config", h.getAdsProviderConfig)
	admin.PUT("/ads-config", h.updateAdsProviderConfig)
}
