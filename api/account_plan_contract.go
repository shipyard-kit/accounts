package api

import (
	"context"
	"errors"
	"strings"

	"account/internal/store"
)

type accountPlanContractPayload struct {
	PlanID                     string `json:"planId,omitempty"`
	DisplayName                string `json:"displayName"`
	PackageName                string `json:"packageName"`
	MaxTrafficBytes            int64  `json:"maxTrafficBytes"`
	CatalogMaxTrafficBytes     int64  `json:"catalogMaxTrafficBytes,omitempty"`
	HighSpeedQuotaBytes        int64  `json:"highSpeedQuotaBytes,omitempty"`
	CatalogHighSpeedQuotaBytes int64  `json:"catalogHighSpeedQuotaBytes,omitempty"`
	QuotaCycle                 string `json:"quotaCycle,omitempty"`
	Unlimited                  bool   `json:"unlimited"`
	Assigned                   bool   `json:"assigned"`
	Source                     string `json:"source"`
}

type accountPlanContract struct {
	CurrentPlan      *accountPlanContractPayload
	DefaultPlan      *accountPlanContractPayload
	AssignmentStatus string
}

// accountPlanContract resolves display metadata from the local plan catalog.
// The account billing profile remains the effective assigned allowance used
// by metering; the default plan is returned as reference data only and never
// creates or changes an account assignment.
func (h *handler) accountPlanContract(ctx context.Context, profile *store.AccountBillingProfile, users ...*store.User) (accountPlanContract, error) {
	result := accountPlanContract{AssignmentStatus: "unassigned"}

	if len(users) > 0 && users[0] != nil && store.HasReviewAccess(users[0]) {
		reviewQuota := store.DefaultReviewQuotaBytes
		if profile != nil && profile.IncludedQuotaBytes > 0 {
			reviewQuota = profile.IncludedQuotaBytes
		}
		result.AssignmentStatus = "assigned"
		result.CurrentPlan = &accountPlanContractPayload{
			PlanID:          store.BillingPlanReview,
			DisplayName:     "App Review 专属套餐",
			PackageName:     "review",
			MaxTrafficBytes: reviewQuota,
			QuotaCycle:      "unlimited",
			Unlimited:       true,
			Assigned:        true,
			Source:          "review_plan",
		}
		return result, nil
	}

	if profile == nil {
		return result, nil
	}

	if len(users) > 0 && users[0] != nil && store.SubscriptionSourcePlan(users[0].Groups) == "CUSTOM" {
		result.AssignmentStatus = "assigned"
		result.CurrentPlan = &accountPlanContractPayload{
			PlanID: "CUSTOM", DisplayName: "Custom", PackageName: profile.PackageName,
			MaxTrafficBytes: profile.IncludedQuotaBytes, QuotaCycle: "natural_month",
			Assigned: true, Source: "subscription_import",
		}
		return result, nil
	}

	version := strings.TrimSpace(profile.PricingRuleVersion)
	pkgLower := strings.ToLower(strings.TrimSpace(profile.PackageName))
	if strings.EqualFold(version, "plan:"+store.BillingPlanTrialOnce5GB) || pkgLower == "trial" {
		result.AssignmentStatus = "assigned"
		result.CurrentPlan = &accountPlanContractPayload{
			PlanID:          store.BillingPlanTrialOnce5GB,
			DisplayName:     "新用户 5GB 一次性体验",
			PackageName:     "trial",
			MaxTrafficBytes: profile.IncludedQuotaBytes,
			QuotaCycle:      "one_time",
			Assigned:        true,
			Source:          "account_entitlement",
		}
		return result, nil
	}
	if strings.EqualFold(version, "plan:"+store.BillingPlanPaused) || pkgLower == "paused" {
		result.AssignmentStatus = "assigned"
		result.CurrentPlan = &accountPlanContractPayload{
			PlanID:          store.BillingPlanPaused,
			DisplayName:     "暂停流量",
			PackageName:     "paused",
			MaxTrafficBytes: 0,
			QuotaCycle:      "paused",
			Assigned:        true,
			Source:          "account_entitlement",
		}
		return result, nil
	}

	var catalogPlan *store.BillingPlan
	var err error
	if strings.HasPrefix(version, "plan:") {
		catalogPlan, err = h.store.GetBillingPlan(ctx, strings.TrimPrefix(version, "plan:"))
		if err != nil && !errors.Is(err, store.ErrBillingPlanNotFound) {
			return result, err
		}
	}
	if catalogPlan == nil && (strings.EqualFold(version, "plan:"+store.BillingPlanWhitelistFree) || pkgLower == "whitelist") {
		catalogPlan, err = h.store.GetBillingPlan(ctx, store.BillingPlanWhitelistFree)
		if err != nil && !errors.Is(err, store.ErrBillingPlanNotFound) {
			return result, err
		}
		if catalogPlan == nil {
			result.AssignmentStatus = "assigned"
			result.CurrentPlan = &accountPlanContractPayload{
				PlanID:          store.BillingPlanWhitelistFree,
				DisplayName:     "白名单免费体验组",
				PackageName:     "whitelist",
				MaxTrafficBytes: profile.IncludedQuotaBytes,
				QuotaCycle:      "natural_month",
				Assigned:        true,
				Source:          "account_entitlement",
			}
			return result, nil
		}
	}
	if catalogPlan == nil {
		plans, listErr := h.store.ListBillingPlans(ctx, true)
		if listErr != nil {
			return result, listErr
		}
		for i := range plans {
			if strings.EqualFold(strings.TrimSpace(plans[i].PackageName), strings.TrimSpace(profile.PackageName)) {
				catalogPlan = &plans[i]
				break
			}
		}
	}

	if catalogPlan != nil {
		result.AssignmentStatus = "assigned"
		result.CurrentPlan = planContractFromCatalog(catalogPlan, profile.IncludedQuotaBytes, profile.HighSpeedQuotaBytes, true, "account_entitlement")
		return result, nil
	}

	packageName := strings.TrimSpace(profile.PackageName)
	if packageName == "" {
		packageName = "default"
	}
	if strings.EqualFold(packageName, "default") {
		// Legacy profiles named "default" predate an explicit local plan
		// assignment. Keep their stored quota untouched and expose FREE only as
		// the separate, unassigned catalog reference above.
		return result, nil
	}
	result.AssignmentStatus = "assigned"
	result.CurrentPlan = &accountPlanContractPayload{
		PlanID:          existingPlanID(profile),
		DisplayName:     packageName,
		PackageName:     packageName,
		MaxTrafficBytes: profile.IncludedQuotaBytes,
		Assigned:        true,
		Source:          "account_billing_profile",
	}
	return result, nil
}

func planContractFromCatalog(plan *store.BillingPlan, effectiveQuota, effectiveHighSpeedQuota int64, assigned bool, source string) *accountPlanContractPayload {
	if plan == nil {
		return nil
	}
	maxTraffic := plan.IncludedQuotaBytes
	highSpeed := plan.HighSpeedQuotaBytes
	if assigned {
		// The profile is the exact allowance currently enforced for this
		// assignment. Catalog edits become effective on the next assignment.
		maxTraffic = effectiveQuota
		highSpeed = effectiveHighSpeedQuota
	}
	quotaCycle, _ := plan.Features["quota_cycle"].(string)
	fastLane, _ := plan.Features["fast_lane"].(map[string]any)
	mode, _ := fastLane["mode"].(string)
	return &accountPlanContractPayload{
		PlanID:                     plan.PlanID,
		DisplayName:                plan.DisplayName,
		PackageName:                plan.PackageName,
		MaxTrafficBytes:            maxTraffic,
		CatalogMaxTrafficBytes:     plan.IncludedQuotaBytes,
		HighSpeedQuotaBytes:        highSpeed,
		CatalogHighSpeedQuotaBytes: plan.HighSpeedQuotaBytes,
		QuotaCycle:                 quotaCycle,
		Unlimited:                  mode == "unlimited",
		Assigned:                   assigned,
		Source:                     source,
	}
}
