package api

import (
	"account/internal/store"
	"github.com/gin-gonic/gin"
	"golang.org/x/crypto/bcrypt"
	"strings"
	"time"
)

// Only an explicit administrator request rotates the protected review credential.
func (h *handler) rotateReviewPassword(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	actor, ok := h.requireAdminPermission(c, permissionAdminUsersRoleWrite)
	if !ok {
		return
	}
	if !store.IsAdminRole(actor.Role) || !strings.HasPrefix(c.GetHeader("Authorization"), "Bearer ") || extractToken(c.GetHeader("Authorization")) == "" {
		respondError(c, 403, "admin_required", "administrator bearer session required")
		return
	}
	ctx := c.Request.Context()
	u, err := h.store.GetUserByEmail(ctx, store.ReviewEmail)
	if err != nil || !store.IsReviewIdentity(u) || u.ID != c.Param("userId") || h.isRootAccount(u) || u.ID == actor.ID || (u.Role != store.RoleUser && u.Role != store.RoleReadOnly) {
		respondError(c, 403, "invalid_review_target", "protected review account required")
		return
	}
	token, err := h.newRandomToken()
	if err != nil {
		c.Status(500)
		return
	}
	password := "Xr7!" + token[:32]
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		c.Status(500)
		return
	}
	details := gin.H{"target_uuid": u.ID}
	if h.recordAudit(ctx, actor.ID, "review.password.rotation_requested", details) != nil {
		c.Status(503)
		return
	}
	if err := h.store.RotateReviewPassword(ctx, u.ID, string(hash), time.Now().UTC()); err != nil {
		c.Status(503)
		return
	}
	_ = h.recordAudit(ctx, actor.ID, "review.password.rotated", details)
	c.JSON(200, gin.H{"password": password})
}
