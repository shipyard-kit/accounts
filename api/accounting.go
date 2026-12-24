package api

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"

	"account/internal/routingpolicy"
	"account/internal/store"
)

const (
	accountingDataSource           = "postgresql"
	defaultUsageSummaryCacheTTL    = 30 * time.Second
	maxUsageSummaryCacheEntries    = 2048
)

type cachedUsageSummaryEntry struct {
	summaries         []store.AccountTrafficNodeSummary
	hasSummaries      bool
	currentBalanceUSD float64
	hasBalanceUSD     bool
	expiresAt         time.Time
}

func cloneTrafficSummaries(in []store.AccountTrafficNodeSummary) []store.AccountTrafficNodeSummary {
	if in == nil {
		return nil
	}
	out := make([]store.AccountTrafficNodeSummary, len(in))
	for i, item := range in {
		if item.LastBucketAt != nil {
			ts := *item.LastBucketAt
			item.LastBucketAt = &ts
		}
		out[i] = item
	}
	return out
}

func (h *handler) usageSummaryTTL() time.Duration {
	if h.usageSummaryCacheTTL > 0 {
		return h.usageSummaryCacheTTL
	}
	return defaultUsageSummaryCacheTTL
}

func (h *handler) getCachedUsageSummary(accountUUID string, now time.Time) (cachedUsageSummaryEntry, bool) {
	h.usageSummaryCacheMu.Lock()
	defer h.usageSummaryCacheMu.Unlock()
	if h.usageSummaryCache == nil {
		return cachedUsageSummaryEntry{}, false
	}
	entry, ok := h.usageSummaryCache[accountUUID]
	if !ok || !now.Before(entry.expiresAt) {
		if ok {
			delete(h.usageSummaryCache, accountUUID)
		}
		return cachedUsageSummaryEntry{}, false
	}
	if entry.hasSummaries {
		entry.summaries = cloneTrafficSummaries(entry.summaries)
	}
	return entry, true
}

func (h *handler) setCachedUsageSummary(accountUUID string, entry cachedUsageSummaryEntry, now time.Time) {
	ttl := h.usageSummaryTTL()
	if ttl <= 0 {
		return
	}
	entry.expiresAt = now.Add(ttl)
	if entry.hasSummaries {
		entry.summaries = cloneTrafficSummaries(entry.summaries)
	}
	h.usageSummaryCacheMu.Lock()
	defer h.usageSummaryCacheMu.Unlock()
	if h.usageSummaryCache == nil {
		h.usageSummaryCache = make(map[string]cachedUsageSummaryEntry)
	}
	if len(h.usageSummaryCache) >= maxUsageSummaryCacheEntries {
		for k, v := range h.usageSummaryCache {
			if !now.Before(v.expiresAt) {
				delete(h.usageSummaryCache, k)
			}
		}
		if len(h.usageSummaryCache) >= maxUsageSummaryCacheEntries {
			for k := range h.usageSummaryCache {
				delete(h.usageSummaryCache, k)
				break
			}
		}
	}
	h.usageSummaryCache[accountUUID] = entry
}

type poolUsageSummary struct {
	UplinkBytes   int64 `json:"uplinkBytes"`
	DownlinkBytes int64 `json:"downlinkBytes"`
	TotalBytes    int64 `json:"totalBytes"`
}

type nodeHeartbeatRequest struct {
	NodeID            string  `json:"nodeId"`
	Region            string  `json:"region"`
	LineCode          string  `json:"lineCode"`
	PricingGroup      string  `json:"pricingGroup"`
	StatsEnabled      bool    `json:"statsEnabled"`
	XrayRevision      string  `json:"xrayRevision"`
	Healthy           bool    `json:"healthy"`
	LatencyMS         int     `json:"latencyMs"`
	ErrorRate         float64 `json:"errorRate"`
	ActiveConnections int     `json:"activeConnections"`
	HealthScore       float64 `json:"healthScore"`
	SampledAt         string  `json:"sampledAt"`
}

func parseOptionalTime(value string) (time.Time, error) {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return time.Time{}, nil
	}
	parsed, err := time.Parse(time.RFC3339, trimmed)
	if err == nil {
		return parsed.UTC(), nil
	}
	return time.Parse("2006-01-02T15:04", trimmed)
}

func (h *handler) summarizeAccountTraffic(ctx context.Context, accountUUID string, start, end time.Time) ([]store.AccountTrafficNodeSummary, error) {
	if summaryStore, ok := h.store.(store.TrafficSummaryStore); ok {
		return summaryStore.SummarizeTrafficMinuteBucketsByAccount(ctx, accountUUID, start, end)
	}
	buckets, err := h.store.ListTrafficMinuteBucketsByAccount(ctx, accountUUID, start, end)
	if err != nil {
		return nil, err
	}
	type groupKey struct {
		nodeID      string
		routingPool string
	}
	grouped := make(map[groupKey]*store.AccountTrafficNodeSummary)
	for _, bucket := range buckets {
		key := groupKey{
			nodeID:      strings.TrimSpace(bucket.NodeID),
			routingPool: strings.TrimSpace(bucket.RoutingPool),
		}
		entry := grouped[key]
		if entry == nil {
			entry = &store.AccountTrafficNodeSummary{
				NodeID:      key.nodeID,
				RoutingPool: key.routingPool,
			}
			grouped[key] = entry
		}
		entry.UplinkBytes += bucket.UplinkBytes
		entry.DownlinkBytes += bucket.DownlinkBytes
		entry.TotalBytes += bucket.TotalBytes
		timestamp := bucket.BucketStart.UTC()
		if entry.LastBucketAt == nil || timestamp.After(*entry.LastBucketAt) {
			entry.LastBucketAt = &timestamp
		}
	}
	result := make([]store.AccountTrafficNodeSummary, 0, len(grouped))
	for _, entry := range grouped {
		result = append(result, *entry)
	}
	return result, nil
}

func (h *handler) accountUsageSummary(c *gin.Context) {
	user, ok := h.requireAuthenticatedUser(c)
	if !ok {
		return
	}
	ctx := c.Request.Context()
	if err := h.ensureReviewProxyUUID(ctx, user); err != nil {
		respondError(c, http.StatusInternalServerError, "proxy_uuid_provision_failed", "failed to provision proxy UUID")
		return
	}
	if err := h.ensureFreeQuotaPeriod(ctx, user, time.Now().UTC()); err != nil {
		respondError(c, 503, "quota_unavailable", "failed to reconcile quota period")
		return
	}

	var (
		summaries         []store.AccountTrafficNodeSummary
		summariesErr      error
		currentBalanceUSD float64
		walletErr         error
		quota             *store.AccountQuotaState
		quotaErr          error
		profile           *store.AccountBillingProfile
		profileErr        error
		wg                sync.WaitGroup
	)
	now := time.Now().UTC()
	cached, cacheHit := h.getCachedUsageSummary(user.ID, now)
	needTraffic := !cacheHit || !cached.hasSummaries
	needWallet := !cacheHit || !cached.hasBalanceUSD
	if !needTraffic {
		summaries = cached.summaries
	}
	if !needWallet {
		currentBalanceUSD = cached.currentBalanceUSD
	}

	wg.Add(2)
	if needTraffic {
		wg.Add(1)
		go func() {
			defer wg.Done()
			summaries, summariesErr = h.summarizeAccountTraffic(ctx, user.ID, time.Time{}, time.Time{})
		}()
	}
	if needWallet {
		wg.Add(1)
		go func() {
			defer wg.Done()
			currentBalanceUSD, walletErr = h.store.GetWalletBalance(ctx, user.ID, "USD")
		}()
	}
	go func() {
		defer wg.Done()
		quota, quotaErr = h.store.GetAccountQuotaState(ctx, user.ID)
	}()
	go func() {
		defer wg.Done()
		profile, profileErr = h.store.GetAccountBillingProfile(ctx, user.ID)
	}()
	wg.Wait()

	if needTraffic || needWallet {
		next := cached
		if needTraffic && summariesErr == nil {
			next.summaries = summaries
			next.hasSummaries = true
		}
		if needWallet && walletErr == nil {
			next.currentBalanceUSD = currentBalanceUSD
			next.hasBalanceUSD = true
		}
		if next.hasSummaries || next.hasBalanceUSD {
			h.setCachedUsageSummary(user.ID, next, time.Now().UTC())
		}
	}

	if summariesErr != nil {
		respondError(c, http.StatusInternalServerError, "usage_summary_unavailable", "failed to load usage summary")
		return
	}

	var totalBytes, uplinkBytes, downlinkBytes int64
	var lastBucketAt *time.Time
	poolUsageBreakdown := make(map[string]poolUsageSummary)
	var agentPools, snapshotPools map[string]string
	var metadataLoaded bool
	for _, summary := range summaries {
		totalBytes += summary.TotalBytes
		uplinkBytes += summary.UplinkBytes
		downlinkBytes += summary.DownlinkBytes
		if summary.LastBucketAt != nil {
			timestamp := summary.LastBucketAt.UTC()
			if lastBucketAt == nil || timestamp.After(*lastBucketAt) {
				lastBucketAt = &timestamp
			}
		}
		poolName := strings.TrimSpace(summary.RoutingPool)
		if poolName == "" {
			if !metadataLoaded {
				agentPools, snapshotPools = h.loadNodeRoutingPoolMaps(ctx)
				metadataLoaded = true
			}
			poolName = resolveBucketRoutingPool(summary.NodeID, agentPools, snapshotPools)
		}
		entry := poolUsageBreakdown[poolName]
		entry.UplinkBytes += summary.UplinkBytes
		entry.DownlinkBytes += summary.DownlinkBytes
		entry.TotalBytes += summary.TotalBytes
		poolUsageBreakdown[poolName] = entry
	}

	currentBalance := 0.0
	remainingQuota := int64(0)
	remainingHighSpeedQuota := int64(0)
	includedQuota := int64(0)
	highSpeedQuota := int64(0)
	usedBytes := int64(0)
	highSpeedUsedBytes := int64(0)
	usagePercent := 0.0
	highSpeedUsagePercent := 0.0
	suspendState := "active"
	throttleState := "normal"
	arrears := false
	var arrearsSince *time.Time
	var periodStart, periodEnd *time.Time
	var billingProfile *store.AccountBillingProfile
	if quotaErr == nil && quota != nil {
		currentBalance = quota.CurrentBalance
		remainingQuota = quota.RemainingIncludedQuota
		remainingHighSpeedQuota = quota.RemainingHighSpeedQuota
		suspendState = quota.SuspendState
		throttleState = quota.ThrottleState
		arrears = quota.Arrears
		arrearsSince = quota.ArrearsSince
		periodStart = quota.PeriodStart
		periodEnd = quota.PeriodEnd
	}
	if periodEnd == nil && user.SubscriptionValidUntil != nil {
		periodEnd = user.SubscriptionValidUntil
	}
	if profileErr == nil && profile != nil {
		billingProfile = profile
		includedQuota = profile.IncludedQuotaBytes
		usedBytes = includedQuota - remainingQuota
		if usedBytes < 0 {
			usedBytes = 0
		}
		if includedQuota > 0 {
			usagePercent = float64(usedBytes) / float64(includedQuota) * 100
		}
		highSpeedQuota = profile.HighSpeedQuotaBytes
		if highSpeedQuota > 0 {
			highSpeedUsedBytes = highSpeedQuota - remainingHighSpeedQuota
			if highSpeedUsedBytes < 0 {
				highSpeedUsedBytes = 0
			}
			highSpeedUsagePercent = float64(highSpeedUsedBytes) / float64(highSpeedQuota) * 100
		}
	}
	planContract, err := h.accountPlanContract(c.Request.Context(), billingProfile, user)
	if err != nil {
		respondError(c, http.StatusInternalServerError, "billing_plan_unavailable", "failed to resolve the account plan")
		return
	}

	quotaExhausted := billingProfile != nil &&
		billingProfile.IncludedQuotaBytes > 0 && store.IsMonthlyQuotaLimitMember(user) && remainingQuota <= 0
	highSpeedQuotaExhausted := billingProfile != nil &&
		billingProfile.HighSpeedQuotaBytes > 0 && store.IsMonthlyQuotaLimitMember(user) && remainingHighSpeedQuota <= 0
	isWhitelistFree := store.IsWhitelistFreeMember(user)
	isOneTimeTrial := store.IsOneTimeTrialMember(user) && !isWhitelistFree
	var sandboxTrialPayload map[string]any
	if trial, trialErr := h.store.GetSandboxTrial(c.Request.Context(), user.ID); trialErr == nil && trial != nil {
		sandboxTrialPayload = map[string]any{
			"status":     trial.Status,
			"startedAt":  trial.StartedAt.UTC(),
			"expiresAt":  trial.ExpiresAt.UTC(),
			"quotaBytes": trial.QuotaBytes,
			"usedBytes":  trial.UsedBytes,
			"endReason":  trial.EndReason,
		}
		if trial.EndedAt != nil {
			sandboxTrialPayload["endedAt"] = trial.EndedAt.UTC()
		}
	}
	if store.HasSubscriptionUnlimitedOverride(user, time.Now()) && planContract.CurrentPlan != nil {
		planContract.CurrentPlan.Unlimited = true
		planContract.CurrentPlan.Source = "temporary_subscription_override"
	}
	if store.HasReviewAccess(user) {
		hasProfileQuota := profileErr == nil && profile != nil && profile.IncludedQuotaBytes > 0
		if !hasProfileQuota {
			includedQuota = store.DefaultReviewQuotaBytes
		}
		if !hasProfileQuota || quotaErr != nil || quota == nil || (quota.PeriodStart == nil && quota.RemainingIncludedQuota <= 0) {
			remainingQuota = includedQuota
			usedBytes = 0
		} else {
			if remainingQuota < 0 {
				remainingQuota = 0
			} else if remainingQuota > includedQuota {
				remainingQuota = includedQuota
			}
			usedBytes = includedQuota - remainingQuota
		}
		usagePercent = float64(usedBytes) / float64(includedQuota) * 100
		arrears = false
		arrearsSince = nil
		suspendState = "active"
		throttleState = "normal"
		highSpeedQuota = 0
		remainingHighSpeedQuota = 0
		highSpeedUsedBytes = 0
		highSpeedUsagePercent = 0
		quotaExhausted = false
		highSpeedQuotaExhausted = false
		billingProfile = &store.AccountBillingProfile{
			AccountUUID:        user.ID,
			PackageName:        "review",
			PricingRuleVersion: "plan:" + store.BillingPlanReview,
			IncludedQuotaBytes: includedQuota,
		}
		if planContract.CurrentPlan != nil {
			planContract.CurrentPlan.MaxTrafficBytes = includedQuota
			planContract.CurrentPlan.Unlimited = true
			planContract.CurrentPlan.Source = "review_plan"
		}
	}
	networkAccessState, networkAccessReason := "", ""
	if quotaErr == nil || errors.Is(quotaErr, store.ErrUserNotFound) {
		if profileErr == nil || errors.Is(profileErr, store.ErrUserNotFound) {
			networkAccessState, networkAccessReason = networkAccessPresentation(user, billingProfile, quota)
		}
	}

	syncDelaySeconds := 0
	if lastBucketAt != nil {
		syncDelaySeconds = int(time.Since(*lastBucketAt).Seconds())
		if syncDelaySeconds < 0 {
			syncDelaySeconds = 0
		}
	}

	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusOK, gin.H{
		"accountUuid":            user.ID,
		"totalBytes":             totalBytes,
		"uplinkBytes":            uplinkBytes,
		"downlinkBytes":          downlinkBytes,
		"sourceOfTruth":          accountingDataSource,
		"currentBalance":         currentBalance,
		"currentBalanceUsd":      currentBalanceUSD,
		"remainingIncludedQuota": remainingQuota,
		// New fields only: keep the existing totalBytes and
		// remainingIncludedQuota contract intact for deployed Portal clients.
		// The values are account-level aggregates across every node_id that
		// reports this user's canonical UUID; email remains display/identity
		// metadata and is never used as a standalone billing key.
		"includedQuotaBytes":      includedQuota,
		"usedBytes":               usedBytes,
		"usagePercent":            usagePercent,
		"highSpeedQuotaBytes":     highSpeedQuota,
		"remainingHighSpeedQuota": remainingHighSpeedQuota,
		"highSpeedUsedBytes":      highSpeedUsedBytes,
		"highSpeedUsagePercent":   highSpeedUsagePercent,
		"highSpeedQuotaExhausted": highSpeedQuotaExhausted,
		"vpsQuotaBytes":           includedQuota,
		"remainingVpsQuota":       remainingQuota,
		"vpsUsedBytes":            usedBytes,
		"vpsUsagePercent":         usagePercent,
		"vpsQuotaExhausted":       quotaExhausted,
		"poolUsageBreakdown":      poolUsageBreakdown,
		"periodStart":             periodStart,
		"periodEnd":               periodEnd,
		"suspendState":            suspendState,
		"throttleState":           throttleState,
		"quotaExhausted":          quotaExhausted,
		"temporaryUnlimited":      store.HasSubscriptionUnlimitedOverride(user, time.Now()),
		"isWhitelistFree":         isWhitelistFree,
		"isOneTimeTrial":          isOneTimeTrial,
		"networkAccessState":      networkAccessState,
		"networkAccessReason":     networkAccessReason,
		"arrears":                 arrears,
		"arrearsSince":            arrearsSince,
		"lastBucketAt":            lastBucketAt,
		"syncDelaySeconds":        syncDelaySeconds,
		"billingProfile":          billingProfile,
		"currentPlan":             planContract.CurrentPlan,
		"defaultPlan":             planContract.DefaultPlan,
		"planAssignmentStatus":    planContract.AssignmentStatus,
		"sandboxTrial":            sandboxTrialPayload,
	})
}

func (h *handler) loadNodeRoutingPoolMaps(ctx context.Context) (map[string]string, map[string]string) {
	policy := routingpolicy.DefaultPolicy()
	agentPools := make(map[string]string)
	if h.agentStatusReader != nil {
		for _, snapshot := range h.agentStatusReader.Statuses() {
			if class, _ := reportedResourceClass(snapshot); class != "" {
				pool := policy.PoolForResourceClass(class)
				if id := strings.TrimSpace(snapshot.Agent.ID); id != "" {
					agentPools[id] = pool
				}
				if nodeID := strings.TrimSpace(snapshot.Agent.NodeID); nodeID != "" {
					agentPools[nodeID] = pool
				}
				if entry := regionalEntryHost(snapshot.Report.Xray.EntryPoint); entry != "" {
					agentPools[entry] = pool
				}
			}
		}
	}
	snapshotPools := make(map[string]string)
	if snapshots, err := h.store.ListLatestNodeHealthSnapshots(ctx); err == nil {
		for _, snap := range snapshots {
			if pg := strings.TrimSpace(snap.PricingGroup); pg != "" {
				snapshotPools[strings.TrimSpace(snap.NodeID)] = policy.PoolForResourceClass(pg)
			}
		}
	}
	return agentPools, snapshotPools
}

func resolveBucketRoutingPool(nodeID string, agentPools, snapshotPools map[string]string) string {
	trimmed := strings.TrimSpace(nodeID)
	stripped := trimmed
	if _, after, ok := strings.Cut(trimmed, ":"); ok && strings.TrimSpace(after) != "" {
		stripped = strings.TrimSpace(after)
	}
	for _, candidate := range []string{trimmed, stripped} {
		if candidate == "" {
			continue
		}
		if pool := agentPools[candidate]; pool != "" {
			return pool
		}
		if pool := snapshotPools[candidate]; pool != "" {
			return pool
		}
	}
	return routingpolicy.RoutingPoolMediaPriority
}

func (h *handler) accountUsageBuckets(c *gin.Context) {
	user, ok := h.requireAuthenticatedUser(c)
	if !ok {
		return
	}

	start, err := parseOptionalTime(c.Query("start"))
	if err != nil {
		respondError(c, http.StatusBadRequest, "invalid_start", "start must be RFC3339")
		return
	}
	end, err := parseOptionalTime(c.Query("end"))
	if err != nil {
		respondError(c, http.StatusBadRequest, "invalid_end", "end must be RFC3339")
		return
	}

	raw := strings.EqualFold(strings.TrimSpace(c.Query("raw")), "true")
	includeZero := strings.EqualFold(strings.TrimSpace(c.Query("includeZero")), "true")
	var buckets []store.TrafficMinuteBucket
	if !raw && !includeZero {
		if compactStore, ok := h.store.(store.CompactTrafficBucketsStore); ok {
			minutePrecisionAfter := time.Now().UTC().Add(-25 * time.Hour).Truncate(time.Hour)
			buckets, err = compactStore.ListCompactTrafficMinuteBucketsByAccount(c.Request.Context(), user.ID, start, end, minutePrecisionAfter)
		} else {
			buckets, err = h.store.ListTrafficMinuteBucketsByAccount(c.Request.Context(), user.ID, start, end)
		}
	} else {
		buckets, err = h.store.ListTrafficMinuteBucketsByAccount(c.Request.Context(), user.ID, start, end)
	}
	if err != nil {
		respondError(c, http.StatusInternalServerError, "usage_buckets_unavailable", "failed to load usage buckets")
		return
	}
	if !includeZero && !raw && len(buckets) > 0 {
		filtered := make([]store.TrafficMinuteBucket, 0, len(buckets))
		for _, bucket := range buckets {
			if bucket.TotalBytes == 0 && bucket.UplinkBytes == 0 && bucket.DownlinkBytes == 0 {
				continue
			}
			filtered = append(filtered, bucket)
		}
		buckets = filtered
	}
	if buckets == nil {
		buckets = make([]store.TrafficMinuteBucket, 0)
	}

	c.JSON(http.StatusOK, gin.H{
		"accountUuid":   user.ID,
		"buckets":       buckets,
		"sourceOfTruth": accountingDataSource,
	})
}

func (h *handler) accountBillingSummary(c *gin.Context) {
	user, ok := h.requireAuthenticatedUser(c)
	if !ok {
		return
	}
	ledger, err := h.store.ListBillingLedgerByAccount(c.Request.Context(), user.ID, 20)
	if err != nil {
		respondError(c, http.StatusInternalServerError, "billing_summary_unavailable", "failed to load billing summary")
		return
	}

	var quota *store.AccountQuotaState
	if snapshot, err := h.store.GetAccountQuotaState(c.Request.Context(), user.ID); err == nil {
		quota = snapshot
	}
	var billingProfile *store.AccountBillingProfile
	if profile, err := h.store.GetAccountBillingProfile(c.Request.Context(), user.ID); err == nil {
		billingProfile = profile
	}
	planContract, err := h.accountPlanContract(c.Request.Context(), billingProfile, user)
	if err != nil {
		respondError(c, http.StatusInternalServerError, "billing_plan_unavailable", "failed to resolve the account plan")
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"accountUuid":          user.ID,
		"quotaState":           quota,
		"billingProfile":       billingProfile,
		"currentPlan":          planContract.CurrentPlan,
		"defaultPlan":          planContract.DefaultPlan,
		"planAssignmentStatus": planContract.AssignmentStatus,
		"ledger":               ledger,
		"sourceOfTruth":        accountingDataSource,
	})
}

func (h *handler) accountPolicy(c *gin.Context) {
	user, ok := h.requireAuthenticatedUser(c)
	if !ok {
		return
	}

	policy, err := h.store.GetLatestAccountPolicySnapshot(c.Request.Context(), user.ID)
	if err != nil {
		if errors.Is(err, store.ErrUserNotFound) {
			respondError(c, http.StatusNotFound, "policy_not_found", "account policy snapshot is not available")
			return
		}
		respondError(c, http.StatusInternalServerError, "account_policy_unavailable", "failed to load account policy snapshot")
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"accountUuid":        policy.AccountUUID,
		"policyVersion":      policy.PolicyVersion,
		"authState":          policy.AuthState,
		"rateProfile":        policy.RateProfile,
		"connProfile":        policy.ConnProfile,
		"eligibleNodeGroups": policy.EligibleNodeGroups,
		"preferredStrategy":  policy.PreferredStrategy,
		"degradeMode":        policy.DegradeMode,
		"expiresAt":          policy.ExpiresAt,
	})
}

func (h *handler) adminTrafficNodes(c *gin.Context) {
	if _, ok := h.requireAdminPermission(c, permissionAdminAgentsStatus); !ok {
		return
	}

	nodes, err := h.store.ListLatestNodeHealthSnapshots(c.Request.Context())
	if err != nil {
		respondError(c, http.StatusInternalServerError, "node_health_unavailable", "failed to load node health snapshots")
		return
	}

	c.JSON(http.StatusOK, gin.H{"nodes": nodes})
}

const defaultAdminTrafficLookbackDays = 30

func (h *handler) adminTrafficAccount(c *gin.Context) {
	if _, ok := h.requireAdminPermission(c, permissionAdminUsersListRead); !ok {
		return
	}

	accountUUID := strings.TrimSpace(c.Param("uuid"))
	if accountUUID == "" {
		respondError(c, http.StatusBadRequest, "account_uuid_required", "account uuid is required")
		return
	}

	var start, end time.Time
	if rawStart := strings.TrimSpace(c.Query("start")); rawStart != "" {
		parsed, err := time.Parse(time.RFC3339, rawStart)
		if err != nil {
			respondError(c, http.StatusBadRequest, "invalid_start_time", "start must be an RFC3339 timestamp")
			return
		}
		start = parsed.UTC()
	}
	if rawEnd := strings.TrimSpace(c.Query("end")); rawEnd != "" {
		parsed, err := time.Parse(time.RFC3339, rawEnd)
		if err != nil {
			respondError(c, http.StatusBadRequest, "invalid_end_time", "end must be an RFC3339 timestamp")
			return
		}
		end = parsed.UTC()
	}
	if !start.IsZero() && !end.IsZero() && end.Before(start) {
		respondError(c, http.StatusBadRequest, "invalid_time_range", "end must not be before start")
		return
	}
	// Guard against unbounded full-history bucket scans when callers omit both bounds.
	if start.IsZero() && end.IsZero() {
		start = time.Now().UTC().AddDate(0, 0, -defaultAdminTrafficLookbackDays)
	}

	buckets, err := h.store.ListTrafficMinuteBucketsByAccount(c.Request.Context(), accountUUID, start, end)
	if err != nil {
		respondError(c, http.StatusInternalServerError, "account_traffic_unavailable", "failed to load account traffic")
		return
	}
	ledger, err := h.store.ListBillingLedgerByAccount(c.Request.Context(), accountUUID, 20)
	if err != nil {
		respondError(c, http.StatusInternalServerError, "account_billing_unavailable", "failed to load account billing")
		return
	}
	policy, _ := h.store.GetLatestAccountPolicySnapshot(c.Request.Context(), accountUUID)
	quota, _ := h.store.GetAccountQuotaState(c.Request.Context(), accountUUID)
	billingProfile, _ := h.store.GetAccountBillingProfile(c.Request.Context(), accountUUID)

	c.JSON(http.StatusOK, gin.H{
		"accountUuid":    accountUUID,
		"buckets":        buckets,
		"ledger":         ledger,
		"policy":         policy,
		"quotaState":     quota,
		"billingProfile": billingProfile,
	})
}

func (h *handler) adminCollectorStatus(c *gin.Context) {
	if _, ok := h.requireAdminPermission(c, permissionAdminAgentsStatus); !ok {
		return
	}

	checkpoints, err := h.store.ListTrafficStatCheckpoints(c.Request.Context())
	if err != nil {
		respondError(c, http.StatusInternalServerError, "collector_status_unavailable", "failed to load collector checkpoints")
		return
	}
	var minuteBucketCount int64
	if summaryStore, ok := h.store.(store.TrafficSummaryStore); ok {
		count, countErr := summaryStore.CountTrafficMinuteBuckets(c.Request.Context())
		if countErr != nil {
			respondError(c, http.StatusInternalServerError, "collector_status_unavailable", "failed to load collector buckets")
			return
		}
		minuteBucketCount = count
	} else {
		buckets, listErr := h.store.ListTrafficMinuteBuckets(c.Request.Context())
		if listErr != nil {
			respondError(c, http.StatusInternalServerError, "collector_status_unavailable", "failed to load collector buckets")
			return
		}
		minuteBucketCount = int64(len(buckets))
	}

	var latestCheckpointAt *time.Time
	for _, checkpoint := range checkpoints {
		timestamp := checkpoint.LastSeenAt.UTC()
		if latestCheckpointAt == nil || timestamp.After(*latestCheckpointAt) {
			latestCheckpointAt = &timestamp
		}
	}

	c.JSON(http.StatusOK, gin.H{
		"checkpointCount":    len(checkpoints),
		"minuteBucketCount":  minuteBucketCount,
		"latestCheckpointAt": latestCheckpointAt,
	})
}

func (h *handler) adminSchedulerStatus(c *gin.Context) {
	if _, ok := h.requireAdminPermission(c, permissionAdminAgentsStatus); !ok {
		return
	}

	limit := 20
	if raw := strings.TrimSpace(c.Query("limit")); raw != "" {
		if parsed, err := strconv.Atoi(raw); err == nil && parsed > 0 && parsed <= 200 {
			limit = parsed
		}
	}

	decisions, err := h.store.ListRecentSchedulerDecisions(c.Request.Context(), limit)
	if err != nil {
		respondError(c, http.StatusInternalServerError, "scheduler_status_unavailable", "failed to load scheduler decisions")
		return
	}

	c.JSON(http.StatusOK, gin.H{"decisions": decisions})
}

func (h *handler) internalAccountPolicy(c *gin.Context) {
	accountUUID := strings.TrimSpace(c.Param("accountUUID"))
	if accountUUID == "" {
		respondError(c, http.StatusBadRequest, "account_uuid_required", "account uuid is required")
		return
	}

	policy, err := h.store.GetLatestAccountPolicySnapshot(c.Request.Context(), accountUUID)
	if err != nil {
		respondError(c, http.StatusNotFound, "policy_not_found", "account policy snapshot is not available")
		return
	}

	c.JSON(http.StatusOK, policy)
}

func (h *handler) internalNodeHeartbeat(c *gin.Context) {
	var req nodeHeartbeatRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		respondError(c, http.StatusBadRequest, "invalid_request", "invalid heartbeat payload")
		return
	}

	nodeID := strings.TrimSpace(req.NodeID)
	if nodeID == "" {
		respondError(c, http.StatusBadRequest, "node_id_required", "node id is required")
		return
	}

	sampledAt, err := parseOptionalTime(req.SampledAt)
	if err != nil {
		respondError(c, http.StatusBadRequest, "invalid_sampled_at", "sampledAt must be RFC3339")
		return
	}
	if sampledAt.IsZero() {
		sampledAt = time.Now().UTC()
	}

	if err := h.store.UpsertNodeHealthSnapshot(c.Request.Context(), &store.NodeHealthSnapshot{
		NodeID:            nodeID,
		Region:            strings.TrimSpace(req.Region),
		LineCode:          strings.TrimSpace(req.LineCode),
		PricingGroup:      strings.TrimSpace(req.PricingGroup),
		StatsEnabled:      req.StatsEnabled,
		XrayRevision:      strings.TrimSpace(req.XrayRevision),
		Healthy:           req.Healthy,
		LatencyMS:         req.LatencyMS,
		ErrorRate:         req.ErrorRate,
		ActiveConnections: req.ActiveConnections,
		HealthScore:       req.HealthScore,
		SampledAt:         sampledAt,
	}); err != nil {
		respondError(c, http.StatusInternalServerError, "heartbeat_persist_failed", "failed to persist node heartbeat")
		return
	}

	c.Status(http.StatusNoContent)
}

// networkAccessPresentation describes the account-level gate shared by usage
// and operations. Node eligibility and live reachability are evaluated separately.
func networkAccessPresentation(user *store.User, profile *store.AccountBillingProfile, quota *store.AccountQuotaState) (string, string) {
	if !user.Active {
		return "paused", "account_inactive"
	}
	if store.ReviewAccessDisabled(user) {
		return "paused", "review_disabled"
	}
	if store.HasReviewAccess(user) {
		return "active", ""
	}
	if quota != nil && quota.SuspendState == "suspended" {
		return "paused", "billing_suspended"
	}
	if quota != nil && quota.OperatorPaused {
		return "paused", "operator_paused"
	}
	if profile != nil && strings.EqualFold(strings.TrimSpace(profile.PackageName), "paused") {
		return "paused", "subscription_required"
	}
	trial := store.IsOneTimeTrialMember(user) && !store.IsWhitelistFreeMember(user)
	if quota == nil {
		return "", ""
	}
	exhausted := profile != nil && profile.IncludedQuotaBytes > 0 &&
		store.IsMonthlyQuotaLimitMember(user) && quota.RemainingIncludedQuota <= 0
	if exhausted && !trial && dualBucketProGateEnabled() && profile.HighSpeedQuotaBytes > 0 {
		exhausted = quota.RemainingHighSpeedQuota <= 0
	}
	if exhausted || (quota.ProxyPaused() && (quota.QuotaExhaustedPause || trial)) {
		if trial {
			return "paused", "trial_exhausted"
		}
		return "paused", "quota_exhausted"
	}
	if quota.ProxyPaused() {
		return "paused", "unknown"
	}
	return "active", ""
}
