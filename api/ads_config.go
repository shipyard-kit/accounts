package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"account/internal/service"
	"account/internal/store"
)

const (
	defaultAdTierCacheTTL = 120 * time.Second
	publicAdsCacheControl = "public, max-age=60, s-maxage=300, stale-while-revalidate=600"
)

type cachedAdTierEntry struct {
	hasPaid   bool
	expiresAt time.Time
}

type adTierResponse struct {
	Authenticated             bool   `json:"authenticated"`
	HasActivePaidSubscription bool   `json:"hasActivePaidSubscription"`
	Tier                      string `json:"tier"`
}

// WithAdTierCacheTTL overrides the short-lived per-user paid subscription cache
// TTL used by GET /api/auth/ad-tier.
func WithAdTierCacheTTL(ttl time.Duration) Option {
	return func(h *handler) {
		if ttl >= 0 {
			h.adTierCacheTTL = ttl
		}
	}
}

func (h *handler) invalidateAdTierCache(userID string) {
	h.adTierCacheMu.Lock()
	defer h.adTierCacheMu.Unlock()
	if h.adTierCache == nil {
		return
	}
	userID = strings.TrimSpace(userID)
	if userID == "" {
		clear(h.adTierCache)
		return
	}
	delete(h.adTierCache, userID)
}

func (h *handler) getAdsProviderConfig(c *gin.Context) {
	if _, ok := h.requireAdminPermission(c, permissionAdminSettingsRead); !ok {
		return
	}

	cfg, err := service.GetAdsProviderConfig(c.Request.Context())
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusOK, cfg)
}

func (h *handler) updateAdsProviderConfig(c *gin.Context) {
	adminUser, ok := h.requireAdminPermission(c, permissionAdminSettingsWrite)
	if !ok {
		return
	}
	if h.isReadOnlyAccount(adminUser) {
		respondError(c, http.StatusForbidden, "read_only_account", "demo account is read-only")
		return
	}

	var req service.AdsProviderConfig
	if err := c.ShouldBindJSON(&req); err != nil {
		respondError(c, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}

	saved, err := service.SaveAdsProviderConfig(c.Request.Context(), req, adminUser.Email)
	if err != nil {
		switch {
		case errors.Is(err, service.ErrInvalidAdsProviderConfig):
			respondError(c, http.StatusBadRequest, "invalid_ads_config", err.Error())
		case errors.Is(err, service.ErrServiceDBNotInitialized):
			respondError(c, http.StatusServiceUnavailable, "service_unavailable", err.Error())
		default:
			respondError(c, http.StatusInternalServerError, "ads_config_save_failed", err.Error())
		}
		return
	}

	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusOK, saved)
}

func (h *handler) getPublicAdsConfig(c *gin.Context) {
	cfg, err := service.GetAdsProviderConfig(c.Request.Context())
	if err != nil {
		respondError(c, http.StatusInternalServerError, "ads_config_unavailable", "failed to load ads configuration")
		return
	}

	publicCfg := cfg
	if publicCfg.KillSwitch {
		publicCfg.Provider = service.AdsProviderOff
	}

	payload, err := json.Marshal(publicCfg)
	if err != nil {
		respondError(c, http.StatusInternalServerError, "ads_config_marshal_failed", "failed to encode ads configuration")
		return
	}

	sum := sha256.Sum256(payload)
	etag := `"` + hex.EncodeToString(sum[:16]) + `"`
	c.Header("Cache-Control", publicAdsCacheControl)
	c.Header("ETag", etag)

	if ifNoneMatchMatches(c.GetHeader("If-None-Match"), etag) {
		c.Status(http.StatusNotModified)
		return
	}

	c.Data(http.StatusOK, "application/json; charset=utf-8", payload)
}

func ifNoneMatchMatches(headerValue, etag string) bool {
	headerValue = strings.TrimSpace(headerValue)
	if headerValue == "" {
		return false
	}
	if headerValue == "*" {
		return true
	}
	for _, part := range strings.Split(headerValue, ",") {
		candidate := strings.TrimSpace(part)
		if candidate == etag || candidate == "W/"+etag {
			return true
		}
		if strings.HasPrefix(candidate, "W/") && strings.TrimSpace(strings.TrimPrefix(candidate, "W/")) == etag {
			return true
		}
	}
	return false
}

// getAdTier resolves the caller's ad-free paid-subscription tier without
// emitting noisy 401/403 responses for unauthenticated, expired, or suspended
// visitors. Response contains zero PII.
func (h *handler) getAdTier(c *gin.Context) {
	c.Header("Cache-Control", "private, no-store")
	c.Header("Vary", "Authorization, Cookie")

	guest := adTierResponse{
		Authenticated:             false,
		HasActivePaidSubscription: false,
		Tier:                      "guest",
	}

	user := h.resolveOptionalActiveUser(c)
	if user == nil {
		c.JSON(http.StatusOK, guest)
		return
	}

	hasPaid, ok := h.resolvePaidAdTier(c.Request.Context(), user.ID)
	if !ok {
		c.JSON(http.StatusOK, adTierResponse{
			Authenticated:             true,
			HasActivePaidSubscription: false,
			Tier:                      "free",
		})
		return
	}

	tier := "free"
	if hasPaid {
		tier = "paid"
	}
	c.JSON(http.StatusOK, adTierResponse{
		Authenticated:             true,
		HasActivePaidSubscription: hasPaid,
		Tier:                      tier,
	})
}

func (h *handler) resolveOptionalActiveUser(c *gin.Context) *store.User {
	token := extractToken(c.GetHeader("Authorization"))
	if token == "" {
		if cookie, err := c.Cookie(sessionCookieName); err == nil {
			token = strings.TrimSpace(cookie)
		}
	}
	if token == "" {
		return nil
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
		return nil
	}

	user, err := h.store.GetUserByID(c.Request.Context(), userID)
	if err != nil || user == nil || !user.Active {
		return nil
	}
	return user
}

func (h *handler) resolvePaidAdTier(ctx context.Context, userID string) (bool, bool) {
	now := time.Now().UTC()
	ttl := h.adTierCacheTTL

	if ttl > 0 {
		h.adTierCacheMu.RLock()
		entry, cached := h.adTierCache[userID]
		h.adTierCacheMu.RUnlock()
		if cached && now.Before(entry.expiresAt) {
			return entry.hasPaid, true
		}
	}

	hasPaid, err := h.hasActivePaidSubscriptionForAdTier(ctx, userID, now)
	if err != nil {
		return false, false
	}

	if ttl > 0 {
		h.adTierCacheMu.Lock()
		if h.adTierCache == nil {
			h.adTierCache = make(map[string]cachedAdTierEntry)
		}
		h.adTierCache[userID] = cachedAdTierEntry{
			hasPaid:   hasPaid,
			expiresAt: now.Add(ttl),
		}
		h.adTierCacheMu.Unlock()
	}

	return hasPaid, true
}

func isNonPaidAdTierPlan(planID string) bool {
	normalized := strings.ReplaceAll(strings.ToUpper(strings.TrimSpace(planID)), "-", "_")
	switch normalized {
	case "FREE", "WHITELIST_FREE", "TRIAL_ONCE_5GB", "TRIAL_5GB_ONCE", "PAUSED":
		return true
	default:
		return false
	}
}

func isReplacedSubscription(s *store.Subscription) bool {
	if s == nil || s.Meta == nil {
		return false
	}
	v, ok := s.Meta["replaced_by_subscription_id"]
	if !ok || v == nil {
		return false
	}
	if str, isStr := v.(string); isStr {
		return strings.TrimSpace(str) != ""
	}
	return true
}

// hasActivePaidSubscriptionForAdTier evaluates strictly paid subscriptions for ad-free
// eligibility:
//   - Stripe subscriptions (provider=="stripe" && kind=="subscription", not replaced):
//     active / canceling / canceled / cancelled / past_due within valid period or
//     payment grace. Strictly EXCLUDES trialing, expired, revoked, refunded, unpaid,
//     paused, incomplete*, and non-paid plans (TRIAL_ONCE_5GB, WHITELIST_FREE, FREE).
//   - Apple IAP Production (provider=="apple", Production environment only,
//     status=="active", purchaseDate <= now < expiresAt). Strictly EXCLUDES Sandbox.
func (h *handler) hasActivePaidSubscriptionForAdTier(ctx context.Context, userID string, now time.Time) (bool, error) {
	now = now.UTC()
	subs, err := h.store.ListSubscriptionsByUser(ctx, userID)
	if err != nil {
		return false, err
	}
	if len(subs) == 0 {
		return false, nil
	}

	var quotaLoaded bool
	var quota *store.AccountQuotaState
	inPaymentGrace := func() bool {
		if !quotaLoaded {
			quotaLoaded = true
			q, qErr := h.store.GetAccountQuotaState(ctx, userID)
			if qErr == nil {
				quota = q
			}
		}
		if quota == nil || !quota.Arrears || quota.ArrearsSince == nil {
			return false
		}
		return now.Before(quota.ArrearsSince.UTC().Add(subscriptionGracePeriod()))
	}

	for i := range subs {
		s := &subs[i]
		if isNonPaidAdTierPlan(s.PlanID) {
			continue
		}

		// Apple IAP Production ONLY (strictly exclude Sandbox trials).
		if strings.EqualFold(strings.TrimSpace(s.Provider), "apple") {
			if isAppleSandboxSubscription(s) {
				continue
			}
			if isAppleProductionSubscription(s) && appleProductionActive(s, now) {
				return true, nil
			}
			continue
		}

		// Stripe subscription ONLY.
		if !strings.EqualFold(strings.TrimSpace(s.Provider), "stripe") ||
			!strings.EqualFold(strings.TrimSpace(s.Kind), "subscription") {
			continue
		}
		if isReplacedSubscription(s) {
			continue
		}

		status := strings.ToLower(strings.TrimSpace(s.Status))
		switch status {
		case "active":
			end, endErr := h.subscriptionEffectivePeriodEnd(ctx, s)
			if endErr != nil {
				end = subscriptionMetaTime(s.Meta, "expiresAt")
			}
			if end.IsZero() {
				return true, nil
			}
			if now.Before(end) || inPaymentGrace() {
				return true, nil
			}
		case "canceling", "canceled", "cancelled":
			end, endErr := h.subscriptionEffectivePeriodEnd(ctx, s)
			if endErr != nil {
				end = subscriptionMetaTime(s.Meta, "expiresAt")
			}
			if end.IsZero() && s.CancelledAt != nil {
				end = s.CancelledAt.UTC()
			}
			if !end.IsZero() && now.Before(end) {
				return true, nil
			}
		case "past_due":
			end, endErr := h.subscriptionEffectivePeriodEnd(ctx, s)
			if endErr != nil {
				end = subscriptionMetaTime(s.Meta, "expiresAt")
			}
			if (!end.IsZero() && now.Before(end)) || inPaymentGrace() {
				return true, nil
			}
		default:
			// Strictly exclude trialing, expired, revoked, refunded, unpaid,
			// paused, incomplete, incomplete_expired, and unknown statuses.
		}
	}

	return false, nil
}
