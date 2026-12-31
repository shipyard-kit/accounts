package api

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"account/internal/observability"
	"account/internal/store"
	"github.com/gin-gonic/gin"
)

const (
	referralCampaignErrConfigMissing    = "config_missing"
	referralCampaignErrDBTimeout        = "db_timeout"
	referralCampaignErrContextCanceled  = "context_canceled"
	referralCampaignErrStoreUnavailable = "store_unavailable"
	referralCampaignErrDBError          = "db_error"
)

var (
	errReferralCampaignStoreUnavailable = errors.New("referral campaign store is unavailable")
	referralCampaignReadTimeout         = 3 * time.Second
)

func classifyReferralCampaignError(err error) string {
	switch {
	case err == nil || errors.Is(err, store.ErrReferralNotFound):
		return referralCampaignErrConfigMissing
	case errors.Is(err, context.DeadlineExceeded):
		return referralCampaignErrDBTimeout
	case errors.Is(err, context.Canceled):
		return referralCampaignErrContextCanceled
	case errors.Is(err, errReferralCampaignStoreUnavailable):
		return referralCampaignErrStoreUnavailable
	default:
		return referralCampaignErrDBError
	}
}

func (h *handler) respondReferralCampaignUnavailable(c *gin.Context, err error) {
	h.respondReferralCampaignUnavailableWithMessage(c, err, "referral campaign configuration is unavailable")
}

func (h *handler) respondReferralCampaignUnavailableWithMessage(c *gin.Context, err error, message string) {
	if err == nil {
		err = store.ErrReferralNotFound
	}
	category := classifyReferralCampaignError(err)
	ctx := context.Background()
	path := ""
	method := ""
	if c.Request != nil {
		ctx = c.Request.Context()
		if c.Request.URL != nil {
			path = c.Request.URL.Path
		}
		method = c.Request.Method
	}
	attrs := []any{
		"status", http.StatusServiceUnavailable,
		"code", "campaign_unavailable",
		"error_category", category,
		"err", err,
		"path", path,
		"method", method,
	}
	attrs = append(attrs, observability.TraceLogAttrs(ctx)...)
	if category == referralCampaignErrContextCanceled {
		slog.WarnContext(ctx, "referral_campaign_unavailable", attrs...)
	} else {
		slog.ErrorContext(ctx, "referral_campaign_unavailable", attrs...)
	}
	c.JSON(http.StatusServiceUnavailable, gin.H{
		"error":   "campaign_unavailable",
		"message": message,
	})
}

func (h *handler) referralCampaignAt(ctx context.Context, at time.Time) (*store.ReferralCampaign, error) {
	st, ok := h.store.(store.ReferralCampaignStore)
	if !ok {
		return nil, errReferralCampaignStoreUnavailable
	}
	if ctx == nil {
		ctx = context.Background()
	}
	readCtx := ctx
	var cancel context.CancelFunc
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		readCtx, cancel = context.WithTimeout(ctx, referralCampaignReadTimeout)
		defer cancel()
	}
	campaign, err := st.GetReferralCampaign(readCtx, at)
	if err != nil {
		if !errors.Is(err, context.DeadlineExceeded) && errors.Is(readCtx.Err(), context.DeadlineExceeded) {
			err = fmt.Errorf("%w: %w", context.DeadlineExceeded, err)
		}
		return nil, err
	}
	if campaign == nil {
		return nil, store.ErrReferralNotFound
	}
	return campaign, nil
}

func (h *handler) publicReferralCampaign(c *gin.Context) {
	now := time.Now().UTC()
	campaign, err := h.referralCampaignAt(c.Request.Context(), now)
	if err != nil || campaign == nil {
		h.respondReferralCampaignUnavailable(c, err)
		return
	}
	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusOK, gin.H{"campaign": gin.H{
		"revision": campaign.Revision, "enabled": campaign.Enabled, "active": campaign.Active(now), "internalOnly": currentReferralAccess().internal,
		"startsAt": campaign.StartsAt, "endsAt": campaign.EndsAt, "cashbackBps": 1000, "annualBonusDays": 30,
	}})
}

func (h *handler) adminGetReferralCampaign(c *gin.Context) {
	if _, ok := h.requireAdminPermission(c, permissionAdminBillingMoneyWrite); !ok {
		return
	}
	campaign, err := h.referralCampaignAt(c.Request.Context(), time.Now().UTC())
	if err != nil || campaign == nil {
		h.respondReferralCampaignUnavailable(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"campaign": campaign})
}

func (h *handler) adminConfigureReferralCampaign(c *gin.Context) {
	actor, ok := h.requireAdminPermission(c, permissionAdminBillingMoneyWrite)
	if !ok {
		return
	}
	// A complete desired configuration avoids ambiguous PATCH semantics:
	// enabled is mandatory, and null dates explicitly remove a time boundary.
	var req struct {
		Enabled  *bool      `json:"enabled"`
		StartsAt *time.Time `json:"startsAt"`
		EndsAt   *time.Time `json:"endsAt"`
		Reason   string     `json:"reason"`
	}
	limitReferralRequestBody(c, 16*1024)
	if err := c.ShouldBindJSON(&req); err != nil || req.Enabled == nil {
		status := http.StatusBadRequest
		if referralBodyTooLarge(err) {
			status = http.StatusRequestEntityTooLarge
		}
		respondError(c, status, "invalid_campaign", "enabled and reason are required; dates must use RFC3339 or null")
		return
	}
	h.persistReferralCampaign(c, actor, &store.ReferralCampaign{Enabled: *req.Enabled, StartsAt: req.StartsAt, EndsAt: req.EndsAt, Reason: req.Reason})
}

func (h *handler) adminOpenReferralCampaign(c *gin.Context)  { h.adminToggleReferralCampaign(c, true) }
func (h *handler) adminCloseReferralCampaign(c *gin.Context) { h.adminToggleReferralCampaign(c, false) }

func (h *handler) adminToggleReferralCampaign(c *gin.Context, enabled bool) {
	actor, ok := h.requireAdminPermission(c, permissionAdminBillingMoneyWrite)
	if !ok {
		return
	}
	var req struct {
		Reason string `json:"reason"`
	}
	limitReferralRequestBody(c, 16*1024)
	if err := c.ShouldBindJSON(&req); err != nil {
		status := http.StatusBadRequest
		if referralBodyTooLarge(err) {
			status = http.StatusRequestEntityTooLarge
		}
		respondError(c, status, "invalid_campaign", "an audit reason is required")
		return
	}
	current, err := h.referralCampaignAt(c.Request.Context(), time.Now().UTC())
	if err != nil || current == nil {
		h.respondReferralCampaignUnavailable(c, err)
		return
	}
	// Operational open/close preserves the previously defined schedule.
	h.persistReferralCampaign(c, actor, &store.ReferralCampaign{Enabled: enabled, StartsAt: current.StartsAt, EndsAt: current.EndsAt, Reason: req.Reason})
}

func (h *handler) persistReferralCampaign(c *gin.Context, actor *store.User, input *store.ReferralCampaign) {
	input.ActorUUID = actor.ID
	st, ok := h.store.(store.ReferralCampaignStore)
	if !ok {
		h.respondReferralCampaignUnavailable(c, errReferralCampaignStoreUnavailable)
		return
	}
	campaign, err := st.ConfigureReferralCampaign(c.Request.Context(), input)
	if err != nil {
		if errors.Is(err, store.ErrReferralCampaignInvalid) {
			respondError(c, http.StatusBadRequest, "invalid_campaign", "invalid campaign dates or audit reason")
			return
		}
		h.respondReferralCampaignUnavailableWithMessage(c, err, "referral campaign configuration could not be saved")
		return
	}
	// The immutable revision itself retains actor and reason atomically. The
	// shared audit log is supplemental, and a failure must be reported honestly.
	if err := h.recordAudit(c.Request.Context(), actor.ID, "referral.campaign.configure", map[string]any{"revision": campaign.Revision, "enabled": campaign.Enabled, "reason": campaign.Reason}); err != nil {
		respondError(c, http.StatusInternalServerError, "audit_write_failed", "campaign revision was saved but supplemental audit logging failed")
		return
	}
	c.JSON(http.StatusOK, gin.H{"campaign": campaign})
}
