package api

import (
	"context"
	"errors"
	"sort"
	"strings"
	"time"

	"account/internal/agentproto"
	"account/internal/routingpolicy"
	"account/internal/store"
)

// effectiveAgentResourceClass is the single control-plane decision used when
// rendering a subscription path. Custom whitelist wins over public tiers;
// active one-time trial accounts get access to all public pools
// (Media-Pool + Pro-EC2-Pool); otherwise the billing package selects Pro, quota
// groups select Plus, and Free/Whitelist falls back to Media-Pool only. The
// agent independently enforces this scope.
func effectiveAgentResourceClass(_ networkAccess, user *store.User, packageName string) string {
	if store.HasReviewAccess(user) {
		return agentResourcePro
	}
	if isCustomDedicatedUser(user, packageName) {
		return agentResourceCustom
	}
	if store.IsOneTimeTrialMember(user) || strings.EqualFold(strings.TrimSpace(packageName), "trial") {
		return agentResourcePro
	}
	group := store.MonthlyQuotaGroup(user)
	if strings.EqualFold(strings.TrimSpace(packageName), agentResourcePro) &&
		(group == store.MonthlyPlusQuotaLimitGroup || group == store.MonthlyUnlimitedBetaQuotaGroup) {
		return agentResourcePro
	}
	if group == store.MonthlyPlusQuotaLimitGroup || group == store.MonthlyUnlimitedBetaQuotaGroup {
		return agentResourcePlus
	}
	return agentResourceFree
}

func (h *handler) billingPackageName(ctx context.Context, user *store.User) (string, error) {
	if user == nil {
		return "", nil
	}
	profile, err := h.store.GetAccountBillingProfile(ctx, user.ID)
	if errors.Is(err, store.ErrUserNotFound) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if profile == nil {
		return "", nil
	}
	return strings.ToLower(strings.TrimSpace(profile.PackageName)), nil
}

// poolXHTTPPath keeps the transport path independent from the resource class.
// Resource classes are authorization metadata; the edge route remains /split.
func poolXHTTPPath(basePath, _ string) string {
	basePath = "/" + strings.TrimLeft(strings.TrimSpace(basePath), "/")
	return basePath
}

func regionalPoolsForUser(reader agentStatusReader, access networkAccess, user *store.User, packageName string, now time.Time) []regionalPool {
	if store.ReviewAccessDisabled(user) {
		return nil
	}
	wantClass := effectiveAgentResourceClass(access, user, packageName)
	customAllowed := wantClass == agentResourceCustom || isCustomDedicatedUser(user, packageName)
	if reader == nil {
		return nil
	}
	policy := routingpolicy.DefaultPolicy()
	type aggregate struct {
		pool    regionalPool
		ids     map[string]bool
		reasons map[regionalClosureReason]bool
	}
	groups := map[string]*aggregate{}
	for _, snapshot := range reader.Statuses() {
		report := snapshot.Report
		resourceClass, _ := reportedResourceClass(snapshot)
		if resourceClass == "" {
			continue
		}
		scope, scopeValid := agentResourceScope(snapshot.Agent.Groups)
		customEmails := report.Xray.AllowedEmails
		if len(customEmails) == 0 && snapshot.Agent.NodeID != "" {
			customEmails = snapshot.Agent.AllowedEmails
		}
		tempFreeAllowed := resourceClass == agentResourceCustom &&
			scopeValid &&
			wantClass == agentResourceFree &&
			snapshot.Agent.NodeID != "" &&
			len(customEmails) > 0 &&
			store.HasActiveAgentFreeGrant(user, snapshot.Agent.NodeID, now)
		if resourceClass == agentResourceCustom && !agentEmailAllowed(customEmails, user) && !tempFreeAllowed {
			continue
		}
		if snapshot.UpdatedAt.IsZero() || (report.Role != "" && report.Role != "agent-proxy") || !networkScopeAllows(access, snapshot.Agent.Groups) {
			continue
		}
		region := strings.ToLower(strings.TrimSpace(report.Xray.Region))
		entry := regionalEntryHost(report.Xray.EntryPoint)
		if store.HasReviewAccess(user) && (!reviewNodeAllowed(reviewNodeKey(snapshot.Agent.NodeID, snapshot.Agent.ID), resourceClass) || !strings.EqualFold(entry, reviewEntry)) {
			continue
		}
		if region == "" || entry == "" {
			continue
		}
		isTrial := store.IsOneTimeTrialMember(user) || strings.EqualFold(strings.TrimSpace(packageName), "trial")
		isCustomPool := resourceClass == agentResourceCustom ||
			strings.EqualFold(strings.TrimSpace(report.Xray.RoutingPool), routingpolicy.RoutingPoolCustomDedicated)
		var classAllowed bool
		if isCustomPool {
			if isTrial {
				classAllowed = false
			} else if resourceClass == agentResourceCustom {
				if len(customEmails) > 0 {
					classAllowed = scopeValid && (customAllowed || wantClass == agentResourcePlus || wantClass == agentResourcePro || (scope.CustomAllowFree && wantClass == agentResourceFree) || tempFreeAllowed)
				} else {
					classAllowed = scopeValid && customAllowed
				}
			}
		} else {
			publicEmailOverride := agentproto.PublicResourceClass(resourceClass) && publicUnionEmailMatches(snapshot.Agent.Groups, user)
			classAllowed = publicAgentResourceClassAllows(resourceClass, wantClass) || publicEmailOverride
		}
		if !classAllowed {
			continue
		}
		key := region + "\x00" + entry + "\x00" + resourceClass
		group := groups[key]
		if group == nil {
			pool := regionalPool{Private: resourceClass == agentResourceCustom && len(customEmails) > 0, Code: region, Entry: entry, DisplayName: strings.TrimSpace(snapshot.Agent.Name), ResourceClass: resourceClass, ClosedReasons: make([]regionalClosureReason, 0)}
			populateRegionalPoolRoutingMetadata(&pool, resourceClass, report, policy)
			group = &aggregate{pool: pool, ids: map[string]bool{}, reasons: map[regionalClosureReason]bool{}}
			groups[key] = group
		}
		if group.pool.DisplayName == "" {
			group.pool.DisplayName = strings.TrimSpace(snapshot.Agent.Name)
		}
		id := strings.TrimSpace(report.Xray.Pool)
		if id == "" {
			id = snapshot.Agent.ID
		}
		group.ids[id] = true
		fresh := !snapshot.UpdatedAt.After(now) && now.Sub(snapshot.UpdatedAt) <= regionalHeartbeatTTL
		open := report.Xray.OpenToUsers == nil || *report.Xray.OpenToUsers
		group.pool.OpenToUsers = group.pool.OpenToUsers || (open && fresh && report.Healthy && report.Xray.Running)
		if !open {
			group.reasons[regionalExplicitDisabled] = true
		}
		if !fresh {
			group.reasons[regionalStale] = true
		}
		if !report.Healthy {
			group.reasons[regionalUnhealthy] = true
		}
		if !report.Xray.Running {
			group.reasons[regionalXrayNotRunning] = true
		}
	}
	selected := make([]regionalPool, 0, len(groups))
	for _, group := range groups {
		group.pool.PoolCount = len(group.ids)
		if !group.pool.OpenToUsers {
			for _, reason := range []regionalClosureReason{regionalExplicitDisabled, regionalStale, regionalUnhealthy, regionalXrayNotRunning} {
				if group.reasons[reason] {
					group.pool.ClosedReasons = append(group.pool.ClosedReasons, reason)
				}
			}
		}
		selected = append(selected, group.pool)
	}
	sort.Slice(selected, func(i, j int) bool {
		if selected[i].Code == selected[j].Code {
			return selected[i].Entry < selected[j].Entry
		}
		return selected[i].Code < selected[j].Code
	})
	return selected
}

// agentEmailAllowed only narrows the existing entitlement scope.
func agentEmailAllowed(emails []string, user *store.User) bool {
	if len(emails) == 0 {
		return true
	}
	if user == nil {
		return false
	}
	for _, email := range emails {
		if strings.EqualFold(strings.TrimSpace(email), strings.TrimSpace(user.Email)) && strings.TrimSpace(email) != "" {
			return true
		}
	}
	return false
}
