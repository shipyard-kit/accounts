package api

import (
	"context"
	"strings"

	"github.com/google/uuid"

	"account/internal/store"
)

// ensureReviewProxyUUID provisions a permanent VLESS ProxyUUID for the active
// App Review account when its proxy credential is missing, without overwriting
// an existing credential or granting access to any other identity.
func (h *handler) ensureReviewProxyUUID(ctx context.Context, user *store.User) error {
	if h == nil || h.store == nil || user == nil {
		return nil
	}
	if !store.HasReviewAccess(user) || strings.TrimSpace(user.ProxyUUID) != "" {
		return nil
	}
	user.ProxyUUID = uuid.New().String()
	user.ProxyUUIDExpiresAt = nil
	if err := h.store.UpdateUser(ctx, user); err != nil {
		return err
	}
	return h.syncRotatedCredentialUUIDs(ctx, user.ID, user.ProxyUUID)
}
