package api

import (
	"account/internal/store"
	"context"
	"maps"
	"strings"
	"time"
)

func (h *handler) proxyAccountBlocked(ctx context.Context, user *store.User) (bool, error) {
	if store.ReviewAccessDisabled(user) {
		return true, nil
	}
	if store.HasReviewAccess(user) {
		return false, nil
	}
	// Reconcile calendar grants before inspecting blocked IDs. Otherwise an
	// exhausted account can never reach the subsequent config/renewal checks.
	if err := h.ensureFreeQuotaPeriod(ctx, user, time.Now().UTC()); err != nil {
		return false, err
	}
	blacklisted, err := h.store.IsBlacklisted(ctx, strings.ToLower(strings.TrimSpace(user.Email)))
	if err != nil || blacklisted {
		return blacklisted, err
	}
	blocked, err := h.proxyBlockedIDs(ctx)
	return blocked[strings.TrimSpace(user.ID)], err
}

func reviewQuotaPause(u *store.User, q *store.AccountQuotaState) bool {
	return store.HasReviewAccess(u) && q != nil && q.AccountUUID == u.ID
}

func (h *handler) proxyBlockedIDs(ctx context.Context) (map[string]bool, error) {
	ids, err := h.store.ListProxyBlockedAccountUUIDs(ctx)
	if err != nil || len(ids) == 0 {
		return ids, err
	}
	u, err := h.store.GetUserByEmail(ctx, store.ReviewEmail)
	if err != nil || !store.HasReviewAccess(u) || !ids[u.ID] {
		return ids, nil
	}
	ids = maps.Clone(ids)
	delete(ids, u.ID)
	return ids, nil
}
