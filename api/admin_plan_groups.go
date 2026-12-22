package api

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"account/internal/store"
)

const (
	maxAdminPlanGroupBatch = 500
	adminPlanPreviewTTL    = 10 * time.Minute
)

type adminPlanGroupUpdate struct {
	SubscriptionRecord *store.SubscriptionRecord `json:"subscriptionRecord,omitempty"`
	UserID             string                    `json:"userId"`
	PlanID             string                    `json:"planId,omitempty"`
	Groups             *[]string                 `json:"groups,omitempty"`
	ValidFrom          json.RawMessage           `json:"validFrom,omitempty"`
	ValidUntil         json.RawMessage           `json:"validUntil,omitempty"`
}

type adminPlanGroupRequest struct {
	CSV          *string                `json:"csv,omitempty"`
	Reconcile    bool                   `json:"reconcile,omitempty"`
	Mode         string                 `json:"mode"`
	RequestID    string                 `json:"requestId"`
	PreviewToken string                 `json:"previewToken"`
	Reason       string                 `json:"reason"`
	Updates      []adminPlanGroupUpdate `json:"updates"`
}

type adminPlanGroupPreviewRow struct {
	UserID                      string   `json:"userId"`
	PlanID                      string   `json:"planId"`
	Before                      gin.H    `json:"before"`
	After                       gin.H    `json:"after"`
	Groups                      []string `json:"groups"`
	UsedBytesPreserved          int64    `json:"usedBytesPreserved"`
	RemainingIncludedQuota      int64    `json:"remainingIncludedQuota"`
	HighSpeedUsedBytesPreserved int64    `json:"highSpeedUsedBytesPreserved,omitempty"`
	RemainingHighSpeedQuota     int64    `json:"remainingHighSpeedQuota"`
	ConfigurationSyncWillPause  bool     `json:"configurationSyncWillPause"`
}

func (h *handler) adminAssignPlanGroup(c *gin.Context) {
	userID := strings.TrimSpace(c.Param("userId"))
	if userID == "" {
		respondError(c, http.StatusBadRequest, "userId_required", "userId is required")
		return
	}
	h.adminChangePlanGroups(c, []string{userID})
}

func (h *handler) adminAssignPlanGroupsBatch(c *gin.Context) {
	h.adminChangePlanGroups(c, nil)
}

func (h *handler) adminChangePlanGroups(c *gin.Context, pathUserIDs []string) {
	actor, ok := h.requireAdminPermission(c, permissionAdminSettingsWrite)
	if !ok {
		return
	}
	var req adminPlanGroupRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		respondError(c, http.StatusBadRequest, "invalid_request", "invalid request payload")
		return
	}
	reason, ok := requireReason(c, req.Reason)
	if !ok {
		return
	}
	requestID := strings.TrimSpace(req.RequestID)
	if requestID == "" || len(requestID) > 128 {
		respondError(c, http.StatusBadRequest, "request_id_required", "requestId must be 1 to 128 characters")
		return
	}
	if req.Mode != "preview" && req.Mode != "apply" {
		respondError(c, http.StatusBadRequest, "invalid_mode", "mode must be preview or apply")
		return
	}

	if req.Mode == "apply" {
		if strings.TrimSpace(req.PreviewToken) == "" {
			respondError(c, http.StatusBadRequest, "preview_required", "previewToken from a current preview is required")
			return
		}
		expectedIDs := pathUserIDs
		if len(req.Updates) > 0 && len(pathUserIDs) == 0 {
			expectedIDs = make([]string, 0, len(req.Updates))
			for _, update := range req.Updates {
				expectedIDs = append(expectedIDs, strings.TrimSpace(update.UserID))
			}
		}
		h.applyAdminPlanGroupPreview(c, actor.ID, reason, requestID, strings.TrimSpace(req.PreviewToken), expectedIDs)
		return
	}
	var skipped []gin.H
	if req.CSV != nil {
		if !subscriptionImportRoleAllowed(actor) || len(pathUserIDs) > 0 || len(req.Updates) > 0 {
			respondError(c, 403, "root_required", "CSV reconciliation requires root and the batch endpoint")
			return
		}
		source, skippedRows, prepareErr := h.prepareSubscriptionImport(c.Request.Context(), *req.CSV)
		if prepareErr != nil {
			respondError(c, 400, "invalid_csv", prepareErr.Error())
			return
		}
		skipped = skippedRows
		if len(skipped) > 0 && strings.Count(source, "\n") == 1 {
			c.JSON(200, gin.H{"mode": "preview", "requestId": requestID, "changes": []any{}, "skipped": skipped, "noChanges": true})
			return
		}

		updates, err := h.subscriptionCSVUpdates(c.Request.Context(), source, false)
		if err != nil {
			respondError(c, 400, "invalid_csv", err.Error())
			return
		}
		req.Updates = updates
	}
	if len(pathUserIDs) > 0 {
		if len(req.Updates) != 1 {
			respondError(c, http.StatusBadRequest, "invalid_request", "single-account preview must contain one update")
			return
		}
		req.Updates[0].UserID = pathUserIDs[0]
	} else if len(req.Updates) == 0 || len(req.Updates) > maxAdminPlanGroupBatch {
		respondError(c, http.StatusBadRequest, "invalid_request", "updates must contain between 1 and 500 users")
		return
	}

	ctx := c.Request.Context()
	changes := make([]store.AdminPlanGroupChange, 0, len(req.Updates))
	seen := make(map[string]struct{}, len(req.Updates))
	for _, update := range req.Updates {
		userID := strings.TrimSpace(update.UserID)
		if userID == "" {
			respondError(c, http.StatusBadRequest, "userId_required", "userId is required")
			return
		}
		if _, duplicate := seen[userID]; duplicate {
			respondError(c, http.StatusBadRequest, "duplicate_user", "each user may appear only once")
			return
		}
		seen[userID] = struct{}{}
		user, err := h.store.GetUserByID(ctx, userID)
		if err != nil {
			if errors.Is(err, store.ErrUserNotFound) {
				respondError(c, http.StatusNotFound, "user_not_found", "user not found")
			} else {
				respondError(c, http.StatusInternalServerError, "user_lookup_failed", "failed to load user")
			}
			return
		}
		if h.isRootAccount(user) {
			respondError(c, http.StatusForbidden, "root_protected", "root account plan cannot be modified")
			return
		}

		planID := strings.ToUpper(strings.TrimSpace(update.PlanID))
		if planID == "" {
			if update.Groups == nil {
				respondError(c, http.StatusBadRequest, "plan_required", "planId is required")
				return
			}
			// The legacy segment editor may still update labels, but it cannot
			// change or remove the managed entitlement group.
			currentPlanGroup := store.MonthlyQuotaGroup(user)
			for _, requested := range *update.Groups {
				if isMonthlyQuotaGroup(requested) && store.NormalizeMonthlyQuotaGroup(requested) != currentPlanGroup {
					respondError(c, http.StatusBadRequest, "plan_group_requires_plan_id", "managed quota groups must be changed through planId")
					return
				}
			}
			groups := store.WithSubscriptionSourcePlan(store.PreserveRegistrationGroups(user.Groups, normalizeGroups(*update.Groups)), store.SubscriptionSourcePlan(user.Groups))
			if err := h.validateSubscriptionOverride(ctx, actor, user, groups); err != nil {
				respondError(c, http.StatusBadRequest, "invalid_subscription_override", err.Error())
				return
			}
			if currentPlanGroup != "" {
				groups = replaceMonthlyQuotaGroup(groups, currentPlanGroup)
			}
			profile, err := h.store.GetAccountBillingProfile(ctx, user.ID)
			if err != nil && !errors.Is(err, store.ErrUserNotFound) {
				respondError(c, http.StatusInternalServerError, "billing_profile_unavailable", "failed to load account plan")
				return
			}
			change := store.AdminPlanGroupChange{UserID: user.ID, PlanID: existingPlanID(profile), Groups: groups}
			if profile != nil {
				change.PackageName, change.IncludedQuotaBytes = profile.PackageName, profile.IncludedQuotaBytes
				change.HighSpeedQuotaBytes = profile.HighSpeedQuotaBytes
				change.RegionMultiplier, change.LineMultiplier = profile.RegionMultiplier, profile.LineMultiplier
				change.PeakMultiplier, change.OffPeakMultiplier = profile.PeakMultiplier, profile.OffPeakMultiplier
				change.PricingRuleVersion = profile.PricingRuleVersion
			}
			if err := setPlanValidity(&change, user, update); err != nil {
				respondError(c, http.StatusBadRequest, "invalid_validity", err.Error())
				return
			}
			changes = append(changes, change)
			continue
		}

		if update.SubscriptionRecord != nil {
			record := update.SubscriptionRecord
			if !subscriptionImportRoleAllowed(actor) {
				respondError(c, 403, "forbidden", "subscription import requires an operations role")
				return
			}
			if record.MonthlyQuotaBytes < 0 || record.AnnualQuotaBytes < 0 || record.FeeMinor < 0 || len(record.Note) > 10000 || len(record.PaymentStatus) > 100 || len(record.SubscriptionType) > 100 {
				respondError(c, 400, "invalid_subscription_record", "invalid quota, fee or subscription text")
				return
			}
			if record.ValidFrom != nil && record.ValidUntil != nil && record.ValidUntil.Before(*record.ValidFrom) {
				respondError(c, 400, "invalid_validity", "invalid subscription validity")
				return
			}
			record.UserID = user.ID
		}
		if record := update.SubscriptionRecord; record != nil {
			record.PlanCode = strings.ToUpper(strings.TrimSpace(record.PlanCode))
			if record.PlanCode == "" {
				record.PlanCode = planID
			}
			if record.PlanCode != "FREE" && record.PlanCode != "PLUS" && record.PlanCode != "PRO" && record.PlanCode != "CUSTOM" && record.PlanCode != "UNLIMITED-BETA" {
				respondError(c, 400, "invalid_source_plan", "invalid source plan")
				return
			}
			if record.PlanCode == "CUSTOM" {
				change, err := h.customSubscriptionImport(ctx, user, update)
				if err != nil {
					respondError(c, 400, "custom_import_requires_profile", err.Error())
					return
				}
				changes = append(changes, change)
				continue
			}
		}
		group, err := planIDToQuotaGroup(planID)
		if err != nil {
			respondError(c, http.StatusBadRequest, "invalid_plan", err.Error())
			return
		}
		var plan *store.BillingPlan
		if planID == store.BillingPlanPaused {
			if store.IsWhitelistFreeMember(user) {
				plan = h.resolveWhitelistFreePlan(ctx)
			} else {
				plan = &store.BillingPlan{
					PlanID:              store.BillingPlanPaused,
					DisplayName:         "暂停流量",
					Kind:                "subscription",
					PackageName:         "paused",
					IncludedQuotaBytes:  0,
					HighSpeedQuotaBytes: 0,
					Active:              true,
				}
			}
		} else {
			plan, err = h.store.GetBillingPlan(ctx, planID)
			if planID == "PRO" && update.SubscriptionRecord != nil && errors.Is(err, store.ErrBillingPlanNotFound) {
				base, e := h.store.GetBillingPlan(ctx, store.BillingPlanPlus)
				if e == nil && base != nil && base.Active {
					copy := *base
					copy.PlanID = "PRO"
					copy.PackageName = "pro"
					copy.DisplayName = "Pro"
					copy.IncludedQuotaBytes = 50 << 30
					copy.HighSpeedQuotaBytes = store.DefaultProHighSpeedQuotaBytes
					copy.Features = map[string]any{}
					if existing, e := h.store.GetAccountBillingProfile(ctx, user.ID); e == nil && existing != nil {
						copy.PriceMultipliers = map[string]float64{"region": existing.RegionMultiplier, "line": existing.LineMultiplier, "peak": existing.PeakMultiplier, "offpeak": existing.OffPeakMultiplier}
					}
					plan = &copy
					err = nil
				}
			}
			if err != nil || plan == nil || !plan.Active {
				if errors.Is(err, store.ErrBillingPlanNotFound) || (err == nil && plan != nil && !plan.Active) {
					respondError(c, http.StatusBadRequest, "plan_unavailable", "selected plan is not active in the billing catalog")
				} else {
					respondError(c, http.StatusInternalServerError, "plan_lookup_failed", "failed to load selected plan")
				}
				return
			}
		}
		change := store.AdminPlanGroupChange{
			UserID: user.ID, PlanID: plan.PlanID, SetEntitlement: true, Groups: replaceMonthlyQuotaGroup(user.Groups, group),
			PackageName: plan.PackageName, IncludedQuotaBytes: plan.IncludedQuotaBytes, HighSpeedQuotaBytes: plan.HighSpeedQuotaBytes,
			RegionMultiplier: plan.Multiplier("region"), LineMultiplier: plan.Multiplier("line"),
			PeakMultiplier: plan.Multiplier("peak"), OffPeakMultiplier: plan.Multiplier("offpeak"),
			PricingRuleVersion: fmt.Sprintf("plan:%s", plan.PlanID),
		}
		change.SubscriptionRecord = update.SubscriptionRecord
		if planID == store.BillingPlanPaused || planID == store.BillingPlanFree {
			labels := make([]string, 0, len(change.Groups)+1)
			for _, label := range change.Groups {
				switch label {
				case store.SubscriptionListedGroup, store.SubscriptionUnlimitedOverrideGroup,
					"segment:free", store.OneTimeTrialQuotaGroup, store.MonthlyFreeQuotaLimitGroup,
					"segment:subscribed", "segment:monthly", "segment:yearly",
					"segment:subscription:monthly", "segment:subscription:yearly":
					continue
				}
				labels = append(labels, label)
			}
			if store.IsWhitelistFreeMember(user) {
				labels = append(labels, store.WhitelistFreeQuotaGroup)
			}
			change.Groups = normalizeGroups(labels)
		}
		if record := change.SubscriptionRecord; record != nil {
			labels := make([]string, 0, len(change.Groups)+2)
			for _, label := range change.Groups {
				switch label {
				case "segment:free", "segment:registered", store.OneTimeTrialQuotaGroup, "segment:subscribed", "segment:monthly", "segment:yearly":
					continue
				}
				labels = append(labels, label)
			}
			if planID == store.BillingPlanPaused || planID == store.BillingPlanFree {
				if store.IsWhitelistFreeMember(user) {
					labels = append(labels, store.WhitelistFreeQuotaGroup)
				}
			} else {
				labels = append(labels, "segment:subscribed", store.SubscriptionListedGroup)
				switch record.SubscriptionType {
				case "year":
					labels = append(labels, "segment:yearly")
				case "month":
					labels = append(labels, "segment:monthly")
				}
				if enabled, _ := plan.Features["temporary_subscription_unlimited"].(bool); record.PlanCode != "PRO" && enabled && (record.SubscriptionType == "month" || record.SubscriptionType == "year") {
					labels = append(labels, store.SubscriptionUnlimitedOverrideGroup)
				}
			}
			if record.PlanCode == "PRO" {
				filtered := labels[:0]
				for _, g := range labels {
					if g != store.SubscriptionUnlimitedOverrideGroup {
						filtered = append(filtered, g)
					}
				}
				labels = filtered
			}
			change.Groups = labels
		}
		if change.SubscriptionRecord != nil {
			change.Groups = normalizeGroups(store.WithSubscriptionSourcePlan(change.Groups, change.SubscriptionRecord.PlanCode))
		}
		if change.SubscriptionRecord != nil && planID != store.BillingPlanFree && planID != store.BillingPlanPaused && change.SubscriptionRecord.MonthlyQuotaBytes > 0 {
			change.IncludedQuotaBytes = change.SubscriptionRecord.MonthlyQuotaBytes
		}
		if err := setPlanValidity(&change, user, update); err != nil {
			respondError(c, http.StatusBadRequest, "invalid_validity", err.Error())
			return
		}
		changes = append(changes, change)
	}
	if req.CSV != nil {
		changed := make([]store.AdminPlanGroupChange, 0, len(changes))
		for _, change := range changes {
			same, err := h.subscriptionImportUnchanged(ctx, change)
			if err != nil {
				respondError(c, 503, "comparison_failed", "could not compare subscription records")
				return
			}
			if !same {
				changed = append(changed, change)
			}
		}
		changes = changed
		if len(changes) == 0 {
			c.JSON(200, gin.H{"mode": "preview", "requestId": requestID, "changes": changes, "skipped": skipped, "noChanges": true})
			return
		}
	}
	sort.Slice(changes, func(i, j int) bool { return changes[i].UserID < changes[j].UserID })
	previewToken, tokenHash, err := generateAdminPreviewToken()
	if err != nil {
		respondError(c, http.StatusInternalServerError, "preview_failed", "failed to create plan preview")
		return
	}
	expiresAt := time.Now().UTC().Add(adminPlanPreviewTTL)
	previewChanges, err := h.store.CreateAdminPlanGroupPreview(ctx, store.AdminPlanGroupPreview{
		ActorUUID: actor.ID, Reason: reason, RequestID: requestID, TokenHash: tokenHash,
		ExpiresAt: expiresAt, Changes: changes,
	})
	if err != nil {
		h.respondAdminPlanGroupStoreError(c, err)
		return
	}
	rows := make([]adminPlanGroupPreviewRow, 0, len(previewChanges))
	for _, change := range previewChanges {
		beforeFrom, beforeUntil := change.ExpectedValidFrom, change.ExpectedValidUntil
		desiredFrom, desiredUntil := beforeFrom, beforeUntil
		if change.SetValidFrom {
			desiredFrom = change.ValidFrom
		}
		if change.SetValidUntil {
			desiredUntil = change.ValidUntil
		}
		var beforeRecord *store.SubscriptionRecord
		if change.SubscriptionRecord != nil {
			var err error
			beforeRecord, err = h.store.GetSubscriptionRecord(ctx, change.UserID)
			if err != nil && !errors.Is(err, store.ErrUserNotFound) {
				respondError(c, 503, "preview_failed", "failed to read subscription comparison")
				return
			}
			if beforeRecord != nil && (change.ExpectedRecordUpdatedAt == nil || !beforeRecord.UpdatedAt.Equal(*change.ExpectedRecordUpdatedAt)) {
				respondError(c, 409, "preview_stale", "subscription changed while preparing preview")
				return
			}
		}
		rows = append(rows, adminPlanGroupPreviewRow{
			UserID: change.UserID, PlanID: change.PlanID, Groups: change.Groups,
			Before: gin.H{"subscriptionRecord": beforeRecord, "groups": change.ExpectedGroups, "validFrom": adminPlanDateString(beforeFrom), "validUntil": adminPlanDateString(beforeUntil),
				"includedQuotaBytes": change.ExpectedProfileIncludedQuota, "highSpeedQuotaBytes": change.ExpectedProfileHighSpeedQuota,
				"remainingIncludedQuota": change.ExpectedQuotaRemaining, "remainingHighSpeedQuota": change.ExpectedHighSpeedQuotaRemaining},
			After: gin.H{"groups": change.Groups, "validFrom": adminPlanDateString(desiredFrom), "validUntil": adminPlanDateString(desiredUntil),
				"includedQuotaBytes": change.IncludedQuotaBytes, "highSpeedQuotaBytes": change.HighSpeedQuotaBytes, "subscriptionRecord": change.SubscriptionRecord},
			UsedBytesPreserved: change.UsedBytesPreserved, RemainingIncludedQuota: change.RemainingAfter,
			HighSpeedUsedBytesPreserved: change.HighSpeedUsedBytesPreserved, RemainingHighSpeedQuota: change.HighSpeedRemainingAfter,
			ConfigurationSyncWillPause: planChangeQuotaPaused(change),
		})
	}
	c.JSON(http.StatusOK, gin.H{"mode": "preview", "requestId": requestID, "previewToken": previewToken,
		"expiresAt": expiresAt, "changes": rows, "skipped": skipped})
}

func (h *handler) applyAdminPlanGroupPreview(c *gin.Context, actorID, reason, requestID, token string, expectedIDs []string) {
	tokenHash := hashAdminPreviewToken(token)
	changes, replayed, err := h.store.ApplyAdminPlanGroupBatch(c.Request.Context(), store.AdminPlanGroupBatch{
		ActorUUID: actorID, Reason: reason, RequestID: requestID, PreviewTokenHash: tokenHash, ExpectedUserIDs: expectedIDs,
	})
	if err != nil {
		h.respondAdminPlanGroupStoreError(c, err)
		return
	}
	rows := make([]adminPlanGroupPreviewRow, 0, len(changes))
	for _, change := range changes {
		rows = append(rows, adminPlanGroupPreviewRow{UserID: change.UserID, PlanID: change.PlanID, Groups: change.Groups,
			UsedBytesPreserved: change.UsedBytesPreserved, RemainingIncludedQuota: change.RemainingAfter,
			HighSpeedUsedBytesPreserved: change.HighSpeedUsedBytesPreserved, RemainingHighSpeedQuota: change.HighSpeedRemainingAfter,
			ConfigurationSyncWillPause: planChangeQuotaPaused(change)})
	}
	c.JSON(http.StatusOK, gin.H{"mode": "applied", "requestId": requestID, "replayed": replayed, "changes": rows})
}

func (h *handler) respondAdminPlanGroupStoreError(c *gin.Context, err error) {
	switch {
	case errors.Is(err, store.ErrAdminPlanGroupStale):
		respondError(c, http.StatusConflict, "preview_stale", "account usage or plan state changed after preview; preview again")
	case errors.Is(err, store.ErrAdminPlanGroupReplay):
		respondError(c, http.StatusConflict, "idempotency_conflict", "requestId was already used for a different operation")
	case errors.Is(err, store.ErrAdminPlanGroupPreview):
		respondError(c, http.StatusConflict, "preview_expired_or_used", "preview is expired, invalid, or already consumed")
	case errors.Is(err, store.ErrUserNotFound):
		respondError(c, http.StatusNotFound, "user_not_found", "user not found")
	case errors.Is(err, store.ErrUserProtected):
		respondError(c, http.StatusForbidden, "root_protected", "root account plan cannot be modified")
	default:
		respondError(c, http.StatusInternalServerError, "plan_update_failed", "failed to prepare or apply plan changes")
	}
}

func setPlanValidity(change *store.AdminPlanGroupChange, user *store.User, update adminPlanGroupUpdate) error {
	validFrom, setValidFrom, err := parseAdminPlanDate(update.ValidFrom)
	if err != nil {
		return errors.New("validFrom must be null or use YYYY-MM-DD")
	}
	validUntil, setValidUntil, err := parseAdminPlanDate(update.ValidUntil)
	if err != nil {
		return errors.New("validUntil must be null or use YYYY-MM-DD")
	}
	desiredFrom, desiredUntil := user.SubscriptionValidFrom, user.SubscriptionValidUntil
	if setValidFrom {
		desiredFrom = validFrom
	}
	if setValidUntil {
		desiredUntil = validUntil
	}
	if desiredFrom != nil && desiredUntil != nil && desiredUntil.Before(*desiredFrom) {
		return errors.New("validUntil must be on or after validFrom")
	}
	change.ExpectedGroups = append([]string(nil), user.Groups...)
	change.ExpectedValidFrom, change.ExpectedValidUntil = cloneAdminTime(user.SubscriptionValidFrom), cloneAdminTime(user.SubscriptionValidUntil)
	change.SetValidFrom, change.ValidFrom, change.SetValidUntil, change.ValidUntil = setValidFrom, validFrom, setValidUntil, validUntil
	return nil
}

func generateAdminPreviewToken() (string, string, error) {
	random := make([]byte, 32)
	if _, err := rand.Read(random); err != nil {
		return "", "", err
	}
	token := hex.EncodeToString(random)
	return token, hashAdminPreviewToken(token), nil
}

func hashAdminPreviewToken(token string) string {
	hash := sha256.Sum256([]byte(token))
	return hex.EncodeToString(hash[:])
}

func existingPlanID(profile *store.AccountBillingProfile) string {
	if profile == nil || !strings.HasPrefix(profile.PricingRuleVersion, "plan:") {
		return ""
	}
	return strings.TrimPrefix(profile.PricingRuleVersion, "plan:")
}

func isMonthlyQuotaGroup(group string) bool {
	return store.IsMonthlyQuotaGroup(group)
}

func planIDToQuotaGroup(planID string) (string, error) {
	switch strings.ToUpper(strings.TrimSpace(planID)) {
	case store.BillingPlanPaused:
		return "", nil
	case store.BillingPlanWhitelistFree:
		return store.WhitelistFreeQuotaGroup, nil
	case store.BillingPlanPlus, store.BillingPlanPlusMonthly2026, "PRO", store.BillingPlanProMonthlyV2, store.BillingPlanProYearlyV2:
		return store.MonthlyPlusQuotaLimitGroup, nil
	case store.BillingPlanUnlimitedBeta:
		return store.MonthlyUnlimitedBetaQuotaGroup, nil
	default:
		return "", errors.New("planId must be PLUS, PRO or PAUSED")
	}
}

func replaceMonthlyQuotaGroup(existing []string, selected string) []string {
	groups := make([]string, 0, len(existing)+1)
	for _, group := range existing {
		if !isMonthlyQuotaGroup(group) {
			groups = append(groups, group)
		}
	}
	groups = append(groups, selected)
	return normalizeGroups(groups)
}

func parseAdminPlanDate(raw json.RawMessage) (*time.Time, bool, error) {
	if len(raw) == 0 {
		return nil, false, nil
	}
	if string(raw) == "null" {
		return nil, true, nil
	}
	var value string
	if err := json.Unmarshal(raw, &value); err != nil {
		return nil, true, err
	}
	parsed, err := time.Parse("2006-01-02", strings.TrimSpace(value))
	if err != nil {
		return nil, true, err
	}
	parsed = parsed.UTC()
	return &parsed, true, nil
}

func cloneAdminTime(value *time.Time) *time.Time {
	if value == nil {
		return nil
	}
	cloned := value.UTC()
	return &cloned
}

func adminPlanDateString(value *time.Time) any {
	if value == nil {
		return nil
	}
	return value.UTC().Format("2006-01-02")
}
