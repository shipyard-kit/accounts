package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"account/internal/agentproto"
	"account/internal/agentserver"
	"account/internal/overlay"
	"account/internal/routingpolicy"
	"account/internal/store"
	"account/internal/xrayconfig"
)

const agentIDHeader = "X-Agent-ID"

func (h *handler) listAgentUsers(c *gin.Context) {
	if h.agentRegistry == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "agent_registry_unavailable"})
		return
	}

	token := extractToken(c.GetHeader("Authorization"))
	if token == "" {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "missing_token"})
		return
	}

	credIdentity, ok := h.agentRegistry.Authenticate(token)
	if !ok || credIdentity == nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid_token"})
		return
	}

	identity, ok := h.resolveScopedAgent(c, *credIdentity, "")
	if !ok {
		return
	}
	scope, valid := agentResourceScope(identity.Groups)
	if !valid {
		c.JSON(http.StatusForbidden, gin.H{"error": "agent_scope_invalid"})
		return
	}

	clients, policy, revision, err := h.authorizedAgentClientsForIdentityWithPolicy(c.Request.Context(), identity, c.GetHeader("X-Agent-Allowed-Emails"))
	if err != nil {
		if errors.Is(err, errCustomEmailsRequired) {
			c.JSON(http.StatusBadRequest, gin.H{"error": "custom_emails_required"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": "list_users_failed"})
		return
	}
	c.Header("ETag", `"`+revision+`"`)
	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusOK, agentproto.ClientListResponse{
		AgentID:       identity.ID,
		NodeID:        identity.NodeID,
		Scope:         &scope,
		RoutingPolicy: policy,
		Clients:       clients,
		Total:         len(clients),
		Revision:      revision,
		GeneratedAt:   time.Now().UTC(),
	})
}

func agentRoutingPolicyForScope(scope agentproto.UserScope, policy routingpolicy.Policy) *agentproto.RoutingPolicy {
	poolName := policy.PoolForResourceClass(scope.ResourceClass)
	poolCfg, _ := policy.Pool(poolName)
	return &agentproto.RoutingPolicy{
		Version:             policy.Version,
		Revision:            policy.Revision,
		Pool:                poolName,
		PublicResource:      policy.IsPublicPool(poolName),
		MediaOnProAction:    policy.MediaOnProActionFor(poolName),
		FallbackDefault:     poolCfg.FallbackDefault,
		Unlimited:           poolCfg.Unlimited,
		PricingGroups:       append([]string(nil), poolCfg.PricingGroups...),
		SubPoolTags:         append([]string(nil), poolCfg.SubPoolTags...),
		DirectDomains:       append([]string(nil), policy.Tiers.DirectCNPrivate.XrayDomains...),
		DirectIPs:           append([]string(nil), policy.Tiers.DirectCNPrivate.XrayIPs...),
		MediaDomains:        append([]string(nil), policy.Tiers.MediaPoolPriority.XrayDomains...),
		ProWhitelistDomains: append([]string(nil), policy.Tiers.ProEC2Whitelist.XrayDomains...),
	}
}

// groups must come from the authenticated credential or an approved persisted
// assignment, never directly from node request metadata.
// Requiring the argument prevents a caller from silently defaulting to public.
func (h *handler) authorizedAgentClients(ctx context.Context, groups []string) ([]xrayconfig.Client, string, error) {
	clients, _, revision, err := h.authorizedAgentClientsWithPolicy(ctx, groups, "")
	return clients, revision, err
}

func (h *handler) authorizedAgentClientsWithPolicy(ctx context.Context, groups []string, nodeID string) ([]xrayconfig.Client, *agentproto.RoutingPolicy, string, error) {
	if _, valid := agentNetworkScope(groups); !valid {
		return nil, nil, "", errors.New("invalid agent network scope")
	}
	clients := make([]xrayconfig.Client, 0, 16)
	scope, valid := agentResourceScope(groups)
	if !valid {
		return nil, nil, "", errors.New("invalid agent resource scope")
	}
	routingPolicy := agentRoutingPolicyForScope(scope, routingpolicy.DefaultPolicy())
	users, err := h.store.ListUsers(ctx)
	if err != nil {
		return nil, nil, "", err
	}

	for _, u := range users {
		if err := h.archiveInactiveFreeUser(ctx, &u); err != nil {
			return nil, nil, "", err
		}
		if err := h.ensureExpiredSubscriptionDowngrade(ctx, &u); err != nil {
			return nil, nil, "", err
		}
	}

	// Read access pauses after reconciliation. Remaining quota may be negative,
	// but quota exhaustion alone must not withhold otherwise authorized clients.
	blocked, err := h.proxyBlockedIDs(ctx)
	if err != nil {
		return nil, nil, "", err
	}

	emails, err := h.store.ListBlacklist(ctx)
	if err != nil {
		return nil, nil, "", err
	}
	blockedEmails := make(map[string]bool, len(emails))
	for _, email := range emails {
		blockedEmails[strings.ToLower(strings.TrimSpace(email))] = true
	}

	for i := range users {
		u := users[i]
		if store.IsReviewTarget(&u) && (!store.HasReviewAccess(&u) || !reviewNodeAllowed(nodeID, scope.ResourceClass)) {
			continue
		}
		access := networkAccess{AccountID: u.ID, Mode: "personal", Allowed: true}
		if !networkScopeAllows(access, groups) {
			continue
		}
		packageName, err := h.billingPackageName(ctx, &u)
		if err != nil {
			return nil, nil, "", err
		}
		publicEmailOverride := agentproto.PublicResourceClass(scope.ResourceClass) && publicUnionEmailMatches(groups, &u)
		if !agentResourceScopeAllowsUser(scope, access, &u, packageName) && !publicEmailOverride {
			continue
		}
		if !u.Active {
			continue
		}
		// Every class, including demo accounts, honors the operator/billing blacklist,
		// except the protected review account while its Review window is active.
		if !store.HasReviewAccess(&u) && (blocked[strings.TrimSpace(u.ID)] || blockedEmails[strings.ToLower(strings.TrimSpace(u.Email))]) {
			continue
		}

		if exhausted, err := h.quotaExhaustedForAgentScope(ctx, &u, scope, groups); err != nil {
			return nil, nil, "", err
		} else if exhausted {
			continue
		}

		// Full proxy access requires a verified email (which also activates the
		// one-time trial or whitelist entitlement). OAuth users are Active immediately
		// until they complete verification if required.
		if !store.AccountAccessVerified(&u) {
			continue
		}
		if err := h.ensureReviewProxyUUID(ctx, &u); err != nil {
			return nil, nil, "", err
		}

		id := strings.TrimSpace(u.ProxyUUID)
		if id == "" {
			continue
		}
		clients = append(clients, xrayconfig.Client{
			ID:    id,
			Email: strings.ToLower(strings.TrimSpace(u.Email)),
			Flow:  xrayconfig.DefaultFlow,
		})
	}

	sort.Slice(clients, func(i, j int) bool { return clients[i].ID < clients[j].ID })
	payload, err := json.Marshal(struct {
		Scope         agentproto.UserScope      `json:"scope"`
		RoutingPolicy *agentproto.RoutingPolicy `json:"routingPolicy,omitempty"`
		Clients       []xrayconfig.Client       `json:"clients"`
	}{Scope: scope, RoutingPolicy: routingPolicy, Clients: clients})
	if err != nil {
		return nil, nil, "", err
	}
	sum := sha256.Sum256(payload)
	return clients, routingPolicy, hex.EncodeToString(sum[:]), nil
}

var errCustomEmailsRequired = errors.New("invalid custom emails")

type cachedAgentUsersEntry struct {
	clients   []xrayconfig.Client
	policy    *agentproto.RoutingPolicy
	revision  string
	expiresAt time.Time
}

func cloneAgentClients(src []xrayconfig.Client) []xrayconfig.Client {
	if len(src) == 0 {
		return nil
	}
	out := make([]xrayconfig.Client, len(src))
	for i, c := range src {
		if c.ExpiresAt != nil {
			exp := *c.ExpiresAt
			c.ExpiresAt = &exp
		}
		out[i] = c
	}
	return out
}

func cloneRoutingPolicy(src *agentproto.RoutingPolicy) *agentproto.RoutingPolicy {
	if src == nil {
		return nil
	}
	cp := *src
	cp.PricingGroups = append([]string(nil), src.PricingGroups...)
	cp.SubPoolTags = append([]string(nil), src.SubPoolTags...)
	cp.DirectDomains = append([]string(nil), src.DirectDomains...)
	cp.DirectIPs = append([]string(nil), src.DirectIPs...)
	cp.MediaDomains = append([]string(nil), src.MediaDomains...)
	cp.ProWhitelistDomains = append([]string(nil), src.ProWhitelistDomains...)
	return &cp
}

func (h *handler) authorizedAgentClientsForIdentity(ctx context.Context, identity agentserver.Identity, rawAllowedEmails string) ([]xrayconfig.Client, string, error) {
	clients, _, revision, err := h.authorizedAgentClientsForIdentityWithPolicy(ctx, identity, rawAllowedEmails)
	return clients, revision, err
}

func (h *handler) invalidateAgentUsersCache() {
	h.agentUsersCacheMu.Lock()
	clear(h.agentUsersCache)
	h.agentUsersCacheMu.Unlock()
}

func (h *handler) authorizedAgentClientsForIdentityWithPolicy(ctx context.Context, identity agentserver.Identity, rawAllowedEmails string) ([]xrayconfig.Client, *agentproto.RoutingPolicy, string, error) {
	// Recheck review membership on each US node pull, including across replicas.
	if h.agentUsersCacheTTL > 0 && reviewNodeKey(identity.NodeID, identity.ID) != reviewEntry {
		key := identity.ID + "\x00" + identity.NodeID + "\x00" + strings.Join(identity.Groups, ",") + "\x00" + rawAllowedEmails
		now := time.Now()
		h.agentUsersCacheMu.Lock()
		if entry, ok := h.agentUsersCache[key]; ok && now.Before(entry.expiresAt) {
			clients := cloneAgentClients(entry.clients)
			policy := cloneRoutingPolicy(entry.policy)
			revision := entry.revision
			h.agentUsersCacheMu.Unlock()
			return clients, policy, revision, nil
		}
		h.agentUsersCacheMu.Unlock()

		clients, policy, revision, err := h.computeAgentClientsForIdentityWithPolicy(ctx, identity, rawAllowedEmails)
		if err != nil {
			return nil, nil, "", err
		}
		h.agentUsersCacheMu.Lock()
		if h.agentUsersCache == nil {
			h.agentUsersCache = make(map[string]cachedAgentUsersEntry)
		} else if len(h.agentUsersCache) >= 256 {
			for k, v := range h.agentUsersCache {
				if !now.Before(v.expiresAt) {
					delete(h.agentUsersCache, k)
				}
			}
		}
		h.agentUsersCache[key] = cachedAgentUsersEntry{
			clients:   cloneAgentClients(clients),
			policy:    cloneRoutingPolicy(policy),
			revision:  revision,
			expiresAt: time.Now().Add(h.agentUsersCacheTTL),
		}
		h.agentUsersCacheMu.Unlock()
		return clients, policy, revision, nil
	}
	return h.computeAgentClientsForIdentityWithPolicy(ctx, identity, rawAllowedEmails)
}

func (h *handler) computeAgentClientsForIdentityWithPolicy(ctx context.Context, identity agentserver.Identity, rawAllowedEmails string) ([]xrayconfig.Client, *agentproto.RoutingPolicy, string, error) {
	scope, valid := agentResourceScope(identity.Groups)
	if !valid {
		return nil, nil, "", errors.New("invalid agent resource scope")
	}
	baseClients, routingPolicy, baseRevision, err := h.authorizedAgentClientsWithPolicy(ctx, identity.Groups, reviewNodeKey(identity.NodeID, identity.ID))
	if err != nil {
		return nil, nil, "", err
	}
	if scope.ResourceClass != agentResourceCustom {
		return baseClients, routingPolicy, baseRevision, nil
	}
	var allowed []string
	if err := json.Unmarshal([]byte(rawAllowedEmails), &allowed); err != nil || len(allowed) == 0 || len(allowed) > 256 {
		return nil, nil, "", errCustomEmailsRequired
	}
	filtered := make([]xrayconfig.Client, 0, len(baseClients))
	staticIDs := make(map[string]bool, len(baseClients))
	for _, client := range baseClients {
		if agentEmailAllowed(allowed, &store.User{Email: client.Email}) {
			filtered = append(filtered, client)
			staticIDs[client.ID] = true
		}
	}
	if strings.TrimSpace(identity.NodeID) != "" {
		tempClients, err := h.authorizedCustomTempFreeClients(ctx, identity, staticIDs)
		if err != nil {
			return nil, nil, "", err
		}
		filtered = append(filtered, tempClients...)
		sort.Slice(filtered, func(i, j int) bool { return filtered[i].ID < filtered[j].ID })
	}
	data, err := json.Marshal(struct {
		Revision      string
		RoutingPolicy *agentproto.RoutingPolicy
		Clients       []xrayconfig.Client
	}{baseRevision, routingPolicy, filtered})
	if err != nil {
		return nil, nil, "", err
	}
	sum := sha256.Sum256(data)
	return filtered, routingPolicy, hex.EncodeToString(sum[:]), nil
}

func (h *handler) authorizedCustomTempFreeClients(ctx context.Context, identity agentserver.Identity, staticIDs map[string]bool) ([]xrayconfig.Client, error) {
	nodeID := strings.TrimSpace(identity.NodeID)
	if !store.ValidAgentFreeGrantNodeID(nodeID) {
		return nil, nil
	}
	users, err := h.store.ListUsers(ctx)
	if err != nil {
		return nil, err
	}
	blocked, err := h.proxyBlockedIDs(ctx)
	if err != nil {
		return nil, err
	}
	emails, err := h.store.ListBlacklist(ctx)
	if err != nil {
		return nil, err
	}
	blockedEmails := make(map[string]bool, len(emails))
	for _, email := range emails {
		blockedEmails[strings.ToLower(strings.TrimSpace(email))] = true
	}
	now := time.Now().UTC()
	out := make([]xrayconfig.Client, 0)
	for _, u := range users {
		if store.IsReviewTarget(&u) {
			continue
		}
		grant, ok := store.ActiveAgentFreeGrant(&u, nodeID, now)
		if !ok {
			continue
		}
		if !u.Active || u.ArchivedAt != nil {
			continue
		}
		if blocked[strings.TrimSpace(u.ID)] || blockedEmails[strings.ToLower(strings.TrimSpace(u.Email))] {
			continue
		}
		access := networkAccess{AccountID: u.ID, Mode: "personal", Allowed: true}
		if !networkScopeAllows(access, identity.Groups) {
			continue
		}
		packageName, err := h.billingPackageName(ctx, &u)
		if err != nil {
			return nil, err
		}
		// Only Free users whose admission to this custom node depends on the
		// temporary grant receive expiresAt. Users with independent admission
		// remain in staticIDs without expiresAt.
		if effectiveAgentResourceClass(access, &u, packageName) != agentResourceFree {
			continue
		}
		if exhausted, err := h.quotaExhaustedForUser(ctx, &u); err != nil {
			return nil, err
		} else if exhausted {
			continue
		}
		if !store.AccountAccessVerified(&u) {
			continue
		}
		id := strings.TrimSpace(u.ProxyUUID)
		if id == "" || staticIDs[id] {
			continue
		}
		exp := grant.ExpiresAt.UTC()
		out = append(out, xrayconfig.Client{
			ID:        id,
			Email:     strings.ToLower(strings.TrimSpace(u.Email)),
			Flow:      xrayconfig.DefaultFlow,
			ExpiresAt: &exp,
		})
	}
	return out, nil
}

// The node-supplied list can only narrow the credential's authorized client set.
func filterCustomAgentClients(scope agentproto.UserScope, raw string, clients []xrayconfig.Client, revision string) ([]xrayconfig.Client, string, error) {
	if scope.ResourceClass != agentResourceCustom {
		return clients, revision, nil
	}
	var allowed []string
	if err := json.Unmarshal([]byte(raw), &allowed); err != nil || len(allowed) == 0 || len(allowed) > 256 {
		return nil, "", errCustomEmailsRequired
	}
	filtered := make([]xrayconfig.Client, 0, len(clients))
	for _, client := range clients {
		if agentEmailAllowed(allowed, &store.User{Email: client.Email}) {
			filtered = append(filtered, client)
		}
	}
	data, err := json.Marshal(struct {
		Revision string
		Clients  []xrayconfig.Client
	}{revision, filtered})
	if err != nil {
		return nil, "", err
	}
	sum := sha256.Sum256(data)
	return filtered, hex.EncodeToString(sum[:]), nil
}

func (h *handler) watchAgentUsers(c *gin.Context) {
	if h.agentRegistry == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "agent_registry_unavailable"})
		return
	}
	token := extractToken(c.GetHeader("Authorization"))
	if token == "" {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "missing_token"})
		return
	}
	credIdentity, ok := h.agentRegistry.Authenticate(token)
	if !ok || credIdentity == nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid_token"})
		return
	}

	identity, ok := h.resolveScopedAgent(c, *credIdentity, "")
	if !ok {
		return
	}

	scope, valid := agentResourceScope(identity.Groups)
	if !valid {
		respondError(c, 403, "agent_scope_invalid", "invalid agent scope")
		return
	}
	if _, _, err := filterCustomAgentClients(scope, c.GetHeader("X-Agent-Allowed-Emails"), nil, ""); err != nil {
		respondError(c, 400, "custom_emails_required", "custom emails required")
		return
	}

	// The server's finite WriteTimeout protects ordinary API requests, but it
	// must not expire an authenticated SSE stream while it waits for changes.
	controller := http.NewResponseController(c.Writer)
	if err := controller.SetWriteDeadline(time.Time{}); err != nil && !errors.Is(err, http.ErrNotSupported) {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "event_stream_unavailable"})
		return
	}

	c.Header("Content-Type", "text/event-stream")
	c.Header("Cache-Control", "no-cache, no-transform")
	c.Header("Connection", "keep-alive")
	c.Header("X-Accel-Buffering", "no")

	lastRevision := strings.Trim(strings.TrimSpace(c.GetHeader("Last-Event-ID")), `"`)
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	heartbeats := 0

	for {
		_, revision, err := h.authorizedAgentClientsForIdentity(c.Request.Context(), identity, c.GetHeader("X-Agent-Allowed-Emails"))
		if err != nil {
			return
		}
		if revision != lastRevision {
			if _, err := c.Writer.WriteString("id: " + revision + "\nevent: users-changed\ndata: " + revision + "\n\n"); err != nil {
				return
			}
			if err := controller.Flush(); err != nil {
				return
			}
			lastRevision = revision
		}

		select {
		case <-c.Request.Context().Done():
			return
		case <-ticker.C:
			heartbeats++
			if heartbeats%3 == 0 {
				if _, err := c.Writer.WriteString(": keepalive\n\n"); err != nil {
					return
				}
				if err := controller.Flush(); err != nil {
					return
				}
			}
		}
	}
}

func (h *handler) reportAgentStatus(c *gin.Context) {
	if h.agentRegistry == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "agent_registry_unavailable"})
		return
	}

	token := extractToken(c.GetHeader("Authorization"))
	if token == "" {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "missing_token"})
		return
	}

	credIdentity, ok := h.agentRegistry.Authenticate(token)
	if !ok || credIdentity == nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid_token"})
		return
	}

	var report agentproto.StatusReport
	if err := c.ShouldBindJSON(&report); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request", "message": err.Error()})
		return
	}

	identity, ok := h.resolveScopedAgent(c, *credIdentity, report.AgentID)
	if !ok {
		return
	}

	if identity.NodeID != "" && strings.TrimSpace(report.Xray.NodeID) != identity.NodeID {
		respondError(c, 403, "agent_node_mismatch", "node ID is bound to credential")
		return
	}
	if report.Overlay != nil && (len(report.Overlay.Paths) > 256 || len(report.Overlay.Capabilities) > 8 || len(report.Overlay.DeviceID) > 128 || len(report.Overlay.NetworkID) > 128) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_overlay_status"})
		return
	}
	if report.GatewayTelemetry != nil && (len(report.GatewayTelemetry.Peers) > 512 || len(report.GatewayTelemetry.TopApps) > 64 || len(report.GatewayTelemetry.GatewayID) > 128 || len(report.GatewayTelemetry.NetworkID) > 128) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_gateway_telemetry"})
		return
	}
	scope, _ := agentResourceScope(identity.Groups)
	report.Xray.CustomAllowFree = scope.CustomAllowFree
	if agentproto.PublicResourceClass(scope.ResourceClass) {
		report.Xray.AllowedEmails = publicUnionEmails(identity.Groups)
	} else if identity.NodeID != "" {
		report.Xray.AllowedEmails = append([]string(nil), identity.AllowedEmails...)
	}
	// Ensure report uses the resolved agent id.
	report.AgentID = identity.ID
	h.agentRegistry.ReportStatus(identity, report)
	// A Gateway/One control agent may only refresh liveness for a device which
	// already exists through signed enrollment. This deliberately never creates
	// or reassigns an overlay device, so generic Agent telemetry cannot bypass
	// Zero ownership or tenant isolation.
	if h.overlayService != nil && (report.Role == overlay.RoleGateway || report.Role == overlay.RoleOne) {
		if err := h.overlayService.RecordRuntimeObservation(c.Request.Context(), overlay.RuntimeObservationRequest{
			NetworkID:        report.Xray.NetworkID,
			DeviceID:         report.Xray.NodeID,
			Role:             report.Role,
			Healthy:          report.Healthy,
			Overlay:          report.Overlay,
			GatewayTelemetry: report.GatewayTelemetry,
		}); err != nil {
			if !errors.Is(err, overlay.ErrNotFound) && !errors.Is(err, overlay.ErrInvalidInput) {
				c.Error(err)
			}
		}
	}
	if h.store != nil {
		nodeID := strings.TrimSpace(report.Xray.NodeID)
		if nodeID == "" {
			nodeID = identity.ID
		}
		_ = h.store.UpsertNodeHealthSnapshot(c.Request.Context(), &store.NodeHealthSnapshot{
			NodeID:       nodeID,
			Region:       strings.TrimSpace(report.Xray.Region),
			LineCode:     strings.TrimSpace(report.Xray.LineCode),
			PricingGroup: strings.TrimSpace(report.Xray.PricingGroup),
			StatsEnabled: report.Xray.StatsEnabled,
			XrayRevision: strings.TrimSpace(report.Xray.XrayRevision),
			Healthy:      report.Healthy,
			SampledAt:    time.Now().UTC(),
		})
	}

	c.Status(http.StatusNoContent)
}

var _ = agentserver.Identity{}

const reviewEntry = "us-xconnect-01.svc.plus"

func reviewNodeKey(nodeID, agentID string) string {
	if id := strings.TrimSpace(nodeID); id != "" {
		return id
	}
	return strings.TrimSpace(agentID)
}

func reviewNodeAllowed(id, class string) bool {
	return id == reviewEntry && agentproto.PublicResourceClass(class)
}
