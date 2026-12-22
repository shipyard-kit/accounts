package api

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"

	"account/internal/store"
)

type createCustomUserRequest struct {
	Email  string   `json:"email"`
	UUID   string   `json:"uuid"`
	Groups []string `json:"groups"`
}

func normalizeGroups(values []string) []string {
	if len(values) == 0 {
		return nil
	}

	seen := make(map[string]struct{}, len(values))
	groups := make([]string, 0, len(values))
	for _, value := range values {
		normalized := strings.TrimSpace(value)
		if normalized == "" {
			continue
		}
		if _, ok := seen[normalized]; ok {
			continue
		}
		seen[normalized] = struct{}{}
		groups = append(groups, normalized)
	}
	if len(groups) == 0 {
		return nil
	}
	return groups
}

func generatePasswordHash() (string, error) {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(hex.EncodeToString(b)), bcrypt.DefaultCost)
	if err != nil {
		return "", err
	}
	return string(hash), nil
}

func (h *handler) createCustomUser(c *gin.Context) {
	requestUser, ok := h.requireAdminPermission(c, permissionAdminUsersRoleWrite)
	if !ok {
		return
	}

	if !store.IsAdminRole(requestUser.Role) {
		respondError(c, http.StatusForbidden, "admin_only", "only admin or root account can create custom uuid users")
		return
	}

	var req createCustomUserRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		respondError(c, http.StatusBadRequest, "invalid_request", "invalid request payload")
		return
	}

	email := strings.ToLower(strings.TrimSpace(req.Email))
	if email == "" || !strings.Contains(email, "@") {
		respondError(c, http.StatusBadRequest, "invalid_email", "email must be a valid address")
		return
	}

	userUUID := strings.TrimSpace(req.UUID)
	if _, err := uuid.Parse(userUUID); err != nil {
		respondError(c, http.StatusBadRequest, "invalid_uuid", "uuid must be a valid UUID")
		return
	}

	groups := normalizeGroups(req.Groups)
	if len(groups) == 0 {
		respondError(c, http.StatusBadRequest, "invalid_groups", "at least one group is required")
		return
	}

	blacklisted, err := h.store.IsBlacklisted(c.Request.Context(), email)
	if err != nil {
		respondError(c, http.StatusInternalServerError, "blacklist_check_failed", "failed to verify email status")
		return
	}
	if blacklisted {
		respondError(c, http.StatusForbidden, "email_blacklisted", "this email address is blocked")
		return
	}

	passwordHash, err := generatePasswordHash()
	if err != nil {
		respondError(c, http.StatusInternalServerError, "password_generation_failed", "failed to prepare account credentials")
		return
	}

	user := &store.User{
		ID:            userUUID,
		Name:          email,
		Email:         email,
		PasswordHash:  passwordHash,
		EmailVerified: true,
		Level:         store.LevelUser,
		Role:          store.RoleUser,
		Groups:        groups,
		Active:        true,
		ProxyUUID:     userUUID,
	}

	if err := h.store.CreateUser(c.Request.Context(), user); err != nil {
		switch {
		case errors.Is(err, store.ErrEmailExists):
			respondError(c, http.StatusConflict, "email_exists", "user with this email already exists")
			return
		case errors.Is(err, store.ErrNameExists):
			respondError(c, http.StatusConflict, "name_exists", "user with this name already exists")
			return
		case errors.Is(err, store.ErrInvalidName):
			respondError(c, http.StatusBadRequest, "invalid_name", "name is invalid")
			return
		default:
			respondError(c, http.StatusInternalServerError, "user_creation_failed", "failed to create user")
			return
		}
	}

	createdUser, err := h.store.GetUserByID(c.Request.Context(), user.ID)
	if err != nil {
		createdUser = user
	}

	c.JSON(http.StatusCreated, gin.H{
		"message": "user_created",
		"user":    sanitizeUser(createdUser, nil),
	})
}

func (h *handler) pauseUser(c *gin.Context) {
	actor, ok := h.requireAdminPermission(c, permissionAdminUsersPause)
	if !ok {
		return
	}

	userID := c.Param("userId")
	user, err := h.store.GetUserByID(c.Request.Context(), userID)
	if err != nil {
		if errors.Is(err, store.ErrUserNotFound) {
			respondError(c, http.StatusNotFound, "user_not_found", "user not found")
			return
		}
		respondError(c, http.StatusInternalServerError, "user_lookup_failed", "failed to find user")
		return
	}
	if h.isRootAccount(user) {
		respondError(c, http.StatusForbidden, "root_protected", "root account cannot be paused")
		return
	}

	reason, ok := readAccessOperationReason(c)
	if !ok {
		return
	}
	audit := &store.AuditLog{Action: "admin.user.proxy.pause", ActorUUID: actor.ID, Details: auditDetails(user.ID, reason, nil, nil)}
	if err := h.store.SetOperatorProxyPause(c.Request.Context(), user.ID, true, audit); err != nil {
		respondError(c, http.StatusInternalServerError, "update_failed", "failed to pause proxy access")
		return
	}
	h.invalidateAgentUsersCache()

	c.JSON(http.StatusOK, gin.H{"message": "vless access paused"})
}

func (h *handler) resumeUser(c *gin.Context) {
	actor, ok := h.requireAdminPermission(c, permissionAdminUsersResume)
	if !ok {
		return
	}

	userID := c.Param("userId")
	user, err := h.store.GetUserByID(c.Request.Context(), userID)
	if err != nil {
		if errors.Is(err, store.ErrUserNotFound) {
			respondError(c, http.StatusNotFound, "user_not_found", "user not found")
			return
		}
		respondError(c, http.StatusInternalServerError, "user_lookup_failed", "failed to find user")
		return
	}
	if h.isRootAccount(user) {
		respondError(c, http.StatusForbidden, "root_protected", "root account is always active")
		return
	}

	audit := &store.AuditLog{Action: "admin.user.proxy.resume", ActorUUID: actor.ID, Details: auditDetails(user.ID, "reason omitted by caller", nil, nil)}
	if err := h.store.SetOperatorProxyPause(c.Request.Context(), user.ID, false, audit); err != nil {
		if errors.Is(err, store.ErrProxyQuotaExhausted) {
			respondError(c, http.StatusConflict, "quota_exhausted", "proxy access is paused by exhausted quota; reset or adjust quota to restore access")
			return
		}
		respondError(c, http.StatusInternalServerError, "update_failed", "failed to resume proxy access")
		return
	}
	h.invalidateAgentUsersCache()

	c.JSON(http.StatusOK, gin.H{"message": "vless access resumed"})
}

// setUserActive controls login and every protected endpoint. It does not
// change the independent proxy-access state, quotas, plans or verification.
func (h *handler) setUserActive(c *gin.Context, active bool, actor *store.User) {
	userID := c.Param("userId")
	user, err := h.store.GetUserByID(c.Request.Context(), userID)
	if err != nil {
		if errors.Is(err, store.ErrUserNotFound) {
			respondError(c, http.StatusNotFound, "user_not_found", "user not found")
			return
		}
		respondError(c, http.StatusInternalServerError, "user_lookup_failed", "failed to find user")
		return
	}

	// Root is force-activated by enforceRootProfile on every boot, so
	// deactivating it would silently undo itself at the next deploy. Refuse
	// instead of pretending it worked. Activating root is allowed: it is a
	// no-op that matches the invariant.
	if !active && h.isRootAccount(user) {
		respondError(c, http.StatusForbidden, "root_protected", "root account is always active")
		return
	}

	wasArchived := user.ArchivedAt != nil
	if err := h.store.SetUserActiveWithAudit(c.Request.Context(), user.ID, active, actor.ID); err != nil {
		if errors.Is(err, store.ErrAccountDeletionPending) {
			respondError(c, http.StatusConflict, "account_deletion_pending", "account deletion is pending")
			return
		}
		if errors.Is(err, store.ErrUserNotFound) {
			respondError(c, http.StatusNotFound, "user_not_found", "user not found")
			return
		}
		respondError(c, http.StatusInternalServerError, "update_failed", "failed to update user active state and audit")
		return
	}

	message := "user deactivated"
	if active {
		if wasArchived {
			message = "user reactivated"
		} else {
			message = "user activated"
		}
	}
	c.JSON(http.StatusOK, gin.H{"message": message, "active": active, "reactivated": active && wasArchived})
}

// activateUser restores an account that cannot use any protected endpoint
// because users.active is false.
func (h *handler) activateUser(c *gin.Context) {
	actor, ok := h.requireAdminPermission(c, permissionAdminUsersActivate)
	if !ok {
		return
	}
	h.setUserActive(c, true, actor)
}

// deactivateUser withdraws an account's access to every protected endpoint
// and blocks new login with account_suspended.
func (h *handler) deactivateUser(c *gin.Context) {
	actor, ok := h.requireAdminPermission(c, permissionAdminUsersDeactivate)
	if !ok {
		return
	}
	h.setUserActive(c, false, actor)
}

func (h *handler) deleteUser(c *gin.Context) {
	actor, ok := h.requireAdminPermission(c, permissionAdminUsersDelete)
	if !ok {
		return
	}
	reason, ok := requireReason(c, c.Query("reason"))
	if !ok {
		return
	}

	userID := c.Param("userId")
	user, err := h.store.GetUserByID(c.Request.Context(), userID)
	if err != nil {
		if errors.Is(err, store.ErrUserNotFound) {
			respondError(c, http.StatusNotFound, "user_not_found", "user not found")
			return
		}
		respondError(c, http.StatusInternalServerError, "user_lookup_failed", "failed to find user")
		return
	}
	if h.isRootAccount(user) {
		respondError(c, http.StatusForbidden, "root_protected", "root account is protected from archive")
		return
	}
	archivedAt := time.Now().UTC()
	auditEntry := &store.AuditLog{
		Action:    store.AuditActionUserArchive,
		ActorUUID: actor.ID,
		Details: auditDetails(user.ID, reason,
			map[string]any{"role": user.Role, "active": user.Active, "archived_at": user.ArchivedAt},
			map[string]any{"lifecycle_state": "archived", "active": false}),
	}
	if err := h.store.DeleteUser(c.Request.Context(), userID, auditEntry, c.GetHeader("X-Request-ID")); err != nil {
		if errors.Is(err, store.ErrUserNotFound) {
			respondError(c, http.StatusNotFound, "user_not_found", "user not found")
			return
		}
		if errors.Is(err, store.ErrUserArchiveUnsupported) {
			respondError(c, http.StatusConflict, "archive_unsupported", "atomic archive requires the account lifecycle migration")
			return
		}
		if errors.Is(err, store.ErrUserProtected) {
			respondError(c, http.StatusForbidden, "root_protected", "root account is protected from archive")
			return
		}
		if errors.Is(err, store.ErrUserAlreadyArchived) {
			respondError(c, http.StatusConflict, "user_already_archived", "user is already archived")
			return
		}
		if errors.Is(err, store.ErrUserArchiveReplayConflict) {
			respondError(c, http.StatusConflict, "request_id_reused", "request ID was already used with different archive details")
			return
		}
		respondError(c, http.StatusInternalServerError, "archive_failed", "failed to archive user and record audit")
		return
	}

	if !auditEntry.CreatedAt.IsZero() {
		archivedAt = auditEntry.CreatedAt
	}
	c.JSON(http.StatusOK, gin.H{"message": "user archived", "archivedAt": archivedAt, "transitionId": auditEntry.Details["transition_id"]})
}

func (h *handler) renewProxyUUID(c *gin.Context) {
	actor, ok := h.requireAdminPermission(c, permissionAdminUsersRenewUUID)
	if !ok {
		return
	}

	userID := c.Param("userId")
	var req struct {
		ExpiresInDays int    `json:"expires_in_days"`
		ExpiresAt     string `json:"expires_at"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		respondError(c, http.StatusBadRequest, "invalid_request", "invalid request payload")
		return
	}

	user, err := h.store.GetUserByID(c.Request.Context(), userID)
	if err != nil {
		if errors.Is(err, store.ErrUserNotFound) {
			respondError(c, http.StatusNotFound, "user_not_found", "user not found")
			return
		}
		respondError(c, http.StatusInternalServerError, "user_lookup_failed", "failed to find user")
		return
	}
	if h.isRootAccount(user) && !h.isRootAccount(actor) {
		respondError(c, http.StatusForbidden, "root_protected", "root account proxy UUID cannot be modified")
		return
	}
	if req.ExpiresAt != "" {
		t, err := time.Parse("2006-01-02", req.ExpiresAt)
		if err != nil {
			respondError(c, http.StatusBadRequest, "invalid_date", "invalid date format, use YYYY-MM-DD")
			return
		}
		expiration := t.UTC()
		user.ProxyUUIDExpiresAt = &expiration
	} else if req.ExpiresInDays > 0 {
		expiration := time.Now().UTC().AddDate(0, 0, req.ExpiresInDays)
		user.ProxyUUIDExpiresAt = &expiration
	} else {
		user.ProxyUUIDExpiresAt = nil
	}

	credentialID, err := uuid.NewV7()
	if err != nil {
		respondError(c, http.StatusInternalServerError, "uuid_generation_failed", "failed to rotate credential UUID")
		return
	}
	// This rotates the network credential only. users.uuid remains immutable.
	user.ProxyUUID = credentialID.String()

	if err := h.store.UpdateUser(c.Request.Context(), user); err != nil {
		respondError(c, http.StatusInternalServerError, "update_failed", "failed to renew proxy UUID")
		return
	}
	if err := h.syncRotatedCredentialUUIDs(c.Request.Context(), user.ID, user.ProxyUUID); err != nil {
		respondError(c, http.StatusInternalServerError, "credential_update_failed", "failed to align tenant bridge credentials")
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"message":    "proxy UUID renewed",
		"proxy_uuid": user.ProxyUUID,
		"expires_at": user.ProxyUUIDExpiresAt,
	})
}

func (h *handler) listBlacklist(c *gin.Context) {
	if _, ok := h.requireAdminPermission(c, permissionAdminBlacklistRead); !ok {
		return
	}

	list, err := h.store.ListBlacklist(c.Request.Context())
	if err != nil {
		respondError(c, http.StatusInternalServerError, "list_failed", "failed to list blacklist")
		return
	}

	c.JSON(http.StatusOK, gin.H{"blacklist": list})
}

func (h *handler) addToBlacklist(c *gin.Context) {
	if _, ok := h.requireAdminPermission(c, permissionAdminBlacklistWrite); !ok {
		return
	}

	var req struct {
		Email string `json:"email"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		respondError(c, http.StatusBadRequest, "invalid_request", "invalid request payload")
		return
	}

	if err := h.store.AddToBlacklist(c.Request.Context(), req.Email); err != nil {
		respondError(c, http.StatusInternalServerError, "add_failed", "failed to add to blacklist")
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": "email added to blacklist"})
}

func (h *handler) removeFromBlacklist(c *gin.Context) {
	if _, ok := h.requireAdminPermission(c, permissionAdminBlacklistWrite); !ok {
		return
	}

	email := c.Param("email")
	if err := h.store.RemoveFromBlacklist(c.Request.Context(), email); err != nil {
		respondError(c, http.StatusInternalServerError, "remove_failed", "failed to remove from blacklist")
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": "email removed from blacklist"})
}

func generateRandomUUID() string {
	return uuid.New().String()
}
