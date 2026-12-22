package api

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"

	"account/internal/agentproto"
	"account/internal/agentserver"
	"account/internal/store"
	"github.com/gin-gonic/gin"
)

const (
	agentResourceGroupPrefix = "resource:"
	agentResourceShared      = "shared"
	agentResourceFree        = "free"
	agentResourcePlus        = "plus"
	agentResourcePro         = "pro"
	agentResourceCustom      = "custom"
)

func isCustomDedicatedUser(user *store.User, packageName string) bool {
	if strings.EqualFold(strings.TrimSpace(packageName), agentResourceCustom) {
		return true
	}
	if user == nil {
		return false
	}
	for _, group := range user.Groups {
		switch strings.ToLower(strings.TrimSpace(group)) {
		case "resource:custom", "segment:custom", "access:custom", "access:custom-dedicated", "pool:custom-dedicated":
			return true
		}
	}
	return false
}

// agentResourceScope resolves the pool entitlement from the enrolled
// credential. A team marker remains the source of tenant isolation; a
// resource marker selects a public pool (or non-public custom pool). Conflicting
// markers and public-management markers combined with custom fail closed.
func agentResourceScope(groups []string) (agentproto.UserScope, bool) {
	scope := agentproto.UserScope{ResourceClass: agentResourceShared}
	if hasPublicUnionPolicy(groups) {
		scope.EmailPolicy = agentproto.PublicEmailUnionPolicy
		scope.EmailDigest = agentproto.NodeEmailDigest(publicUnionEmails(groups))
	}
	for _, group := range groups {
		if group == "custom:allow-free" {
			scope.CustomAllowFree = true
		}
	}
	seen := ""
	hasConfigurePublic := false
	if _, valid := agentNetworkScope(groups); !valid {
		return agentproto.UserScope{}, false
	}
	for _, group := range groups {
		group = strings.TrimSpace(group)
		if group == "agent:configure-public" {
			hasConfigurePublic = true
			continue
		}
		if !strings.HasPrefix(group, agentResourceGroupPrefix) {
			continue
		}
		class := strings.TrimPrefix(group, agentResourceGroupPrefix)
		if class != agentResourceShared && class != agentResourceFree && class != agentResourcePlus && class != agentResourcePro && class != agentResourceCustom {
			return agentproto.UserScope{}, false
		}
		if seen != "" && seen != class {
			return agentproto.UserScope{}, false
		}
		seen = class
		scope.ResourceClass = class
	}
	if hasConfigurePublic && scope.ResourceClass == agentResourceCustom {
		return agentproto.UserScope{}, false
	}
	return scope, true
}

func agentResourceScopeAllowsUser(scope agentproto.UserScope, access networkAccess, user *store.User, packageName string) bool {
	class := effectiveAgentResourceClass(access, user, packageName)
	if scope.ResourceClass == agentResourceCustom {
		if store.IsOneTimeTrialMember(user) || strings.EqualFold(strings.TrimSpace(packageName), "trial") {
			return false
		}
		return class == agentResourceCustom || class == agentResourcePlus || class == agentResourcePro || (scope.CustomAllowFree && class == agentResourceFree)
	}
	return publicAgentResourceClassAllows(scope.ResourceClass, class)
}

// Public tiers inherit the lower-tier pools. Team resources never participate
// in this hierarchy; membership is checked separately by the caller.
func publicAgentResourceClassAllows(poolClass, userClass string) bool {
	if poolClass == agentResourceShared && userClass == agentResourceCustom {
		return true
	}
	rank := map[string]int{agentResourceFree: 1, agentResourcePlus: 2, agentResourcePro: 3}
	userRank, known := rank[userClass]
	if !known {
		return false
	}
	if poolClass == agentResourceShared {
		return true
	}
	poolRank, known := rank[poolClass]
	return known && userRank >= poolRank
}

type networkAccess struct {
	AccountID  string `json:"accountId,omitempty"`
	Configured bool   `json:"-"`
	Mode       string `json:"mode"`
	TeamID     string `json:"teamId,omitempty"`
	Role       string `json:"role,omitempty"`
	Allowed    bool   `json:"allowed"`
}

func (h *handler) networkAccessFor(_ context.Context, userID string) (networkAccess, error) {
	return networkAccess{AccountID: userID, Mode: "personal", Allowed: true}, nil
}

// Only credential-owned groups confer a node scope. Legacy team/dedicated
// markers remain closed so retired team nodes cannot leak into personal pools.
func agentNetworkScope(groups []string) (string, bool) {
	for _, g := range groups {
		g = strings.TrimSpace(g)
		lower := strings.ToLower(g)
		if strings.HasPrefix(lower, "team-admin:") || strings.HasPrefix(lower, "team:") || lower == "access:dedicated-only" || g == managedTeamMarker {
			return "", false
		}
	}
	return "", true
}

func networkScopeAllows(access networkAccess, groups []string) bool {
	_, valid := agentNetworkScope(groups)
	return valid && access.Allowed
}

type scopedAgentStatuses struct{ snapshots []agentserver.StatusSnapshot }

func (r scopedAgentStatuses) Statuses() []agentserver.StatusSnapshot { return r.snapshots }

func (h *handler) networkStatusReader(access networkAccess) agentStatusReader {
	result := scopedAgentStatuses{}
	if h.agentStatusReader != nil {
		for _, snapshot := range h.agentStatusReader.Statuses() {
			if networkScopeAllows(access, snapshot.Agent.Groups) {
				result.snapshots = append(result.snapshots, snapshot)
			}
		}
	}
	return result
}

func (h *handler) getNetworkAccess(c *gin.Context) {
	user, ok := h.requireAuthenticatedUser(c)
	if !ok {
		return
	}
	access, err := h.networkAccessForUser(c.Request.Context(), user)
	if err != nil {
		respondError(c, 503, "network_access_unavailable", "network access is unavailable")
		return
	}
	c.Header("Cache-Control", "no-store")
	c.JSON(200, access)
}

func respondNetworkTeamsRetired(c *gin.Context) {
	respondError(c, http.StatusGone, "network_teams_retired", "legacy dedicated team memberships are retired; use custom node allowedEmails whitelist")
}

func (h *handler) getNetworkTeam(c *gin.Context) {
	if _, ok := h.requireAuthenticatedUser(c); !ok {
		return
	}
	respondNetworkTeamsRetired(c)
}

func (h *handler) addNetworkTeamMember(c *gin.Context) {
	if _, ok := h.requireAuthenticatedUser(c); !ok {
		return
	}
	respondNetworkTeamsRetired(c)
}

func (h *handler) updateNetworkTeamMember(c *gin.Context) {
	if _, ok := h.requireAuthenticatedUser(c); !ok {
		return
	}
	respondNetworkTeamsRetired(c)
}

func (h *handler) removeNetworkTeamMember(c *gin.Context) {
	if _, ok := h.requireAuthenticatedUser(c); !ok {
		return
	}
	respondNetworkTeamsRetired(c)
}

func (h *handler) adminGetNetworkMembership(c *gin.Context) {
	if _, ok := h.requireAdminPermission(c, permissionAdminUsersRoleWrite); !ok {
		return
	}
	respondNetworkTeamsRetired(c)
}

func (h *handler) adminListNetworkTeams(c *gin.Context) {
	if _, ok := h.requireAdminPermission(c, permissionAdminSettingsRead); !ok {
		return
	}
	respondNetworkTeamsRetired(c)
}

func (h *handler) adminPutNetworkTeam(c *gin.Context) {
	if _, ok := h.requireAdminPermission(c, permissionAdminSettingsWrite); !ok {
		return
	}
	respondNetworkTeamsRetired(c)
}

func (h *handler) adminPutNetworkMembership(c *gin.Context) {
	if _, ok := h.requireAdminPermission(c, permissionAdminUsersRoleWrite); !ok {
		return
	}
	respondNetworkTeamsRetired(c)
}

// Dedicated credentials cannot alias another ID. Legacy shared public
// credentials may still register public aliases, but cannot overwrite a team ID.
// The node's declared class selects a public pool only when its authenticated
// deployment credential can manage public pools. Team and restricted credentials
// remain bound to their enrolled scope; pool names never authorize a scope.
// resolveScopedAgent admits the optional Free audience only to public-pool managers.
func (h *handler) resolveScopedAgentLegacy(c *gin.Context, credential agentserver.Identity, requested string) (agentserver.Identity, bool) {
	identity, ok := h.resolveScopedAgentBase(c, credential, requested)
	if !ok {
		return identity, false
	}
	raw := c.GetHeader("X-Agent-Custom-Allow-Free")
	if raw != "" && raw != "true" && raw != "false" {
		respondError(c, 400, "agent_scope_invalid", "custom allow free must be true or false")
		return identity, false
	}
	// Never retain an old opt-in when the flag is turned off or omitted.
	groups := make([]string, 0, len(identity.Groups))
	for _, g := range identity.Groups {
		if g != "custom:allow-free" {
			groups = append(groups, g)
		}
	}
	identity.Groups = groups
	if raw != "true" {
		return identity, true
	}
	_, valid := agentResourceScope(groups)
	cs, cv := agentResourceScope(credential.Groups)
	manager := false
	for _, g := range credential.Groups {
		if g == "agent:configure-public" || (g == "internal" && credential.ID == "*" && cs.ResourceClass == agentResourceShared) {
			manager = true
		}
	}
	publicManager := valid && cv && manager && (credential.ID == "*" || credential.ID == identity.ID)
	if !valid || !cv || !publicManager {
		respondError(c, 403, "agent_scope_mismatch", "Free audience requires public pool management")
		return identity, false
	}
	identity.Groups = append(groups, "custom:allow-free")
	return identity, true
}

func (h *handler) resolveNodeBoundAgent(c *gin.Context, credential agentserver.Identity, requested string) (agentserver.Identity, bool) {
	// All selectors must agree, even when the status body supplies an ID.
	for _, id := range []string{requested, c.GetHeader(agentIDHeader), c.Query("agentId")} {
		if id != "" && strings.TrimSpace(id) != credential.ID {
			respondError(c, 403, "agent_scope_mismatch", "node credential cannot select another agent")
			return credential, false
		}
	}
	scope, valid := agentResourceScope(credential.Groups)
	if !valid {
		respondError(c, 403, "agent_scope_invalid", "invalid enrolled node scope")
		return credential, false
	}
	if class := c.GetHeader("X-Agent-Resource-Class"); class != "" && class != scope.ResourceClass {
		respondError(c, 403, "agent_scope_mismatch", "node scope is bound to credential")
		return credential, false
	}
	if strings.TrimSpace(c.GetHeader("X-Agent-Team-ID")) != "" {
		respondError(c, 400, "agent_scope_invalid", "legacy team scope is retired; use custom node allowedEmails whitelist")
		return credential, false
	}
	raw := c.GetHeader("X-Agent-Custom-Allow-Free")
	if raw != "" && raw != "true" && raw != "false" {
		respondError(c, 400, "agent_scope_invalid", "invalid custom Free flag")
		return credential, false
	}
	if raw == "true" && !scope.CustomAllowFree {
		respondError(c, 403, "agent_scope_mismatch", "custom Free audience is not enrolled")
		return credential, false
	}
	if scope.ResourceClass == agentResourceCustom {
		if len(credential.AllowedEmails) == 0 {
			respondError(c, 403, "agent_scope_invalid", "custom node has no enrolled audience")
			return credential, false
		}
		// Request headers cannot replace or expand the enrolled audience.
		encoded, _ := json.Marshal(credential.AllowedEmails)
		c.Request.Header.Set("X-Agent-Allowed-Emails", string(encoded))
	}
	return credential, true
}

func (h *handler) resolveScopedAgentBase(c *gin.Context, credential agentserver.Identity, requested string) (agentserver.Identity, bool) {
	identity, ok := h.resolveAgentIdentity(c, credential, requested)
	if !ok {
		return identity, false
	}
	class := strings.TrimSpace(c.GetHeader("X-Agent-Resource-Class"))
	teamID := strings.TrimSpace(c.GetHeader("X-Agent-Team-ID"))
	if teamID != "" {
		respondError(c, 400, "agent_scope_invalid", "legacy team scope is retired; use custom node allowedEmails whitelist")
		return identity, false
	}
	if class == "" {
		return identity, true
	}
	if class != agentResourceShared && class != agentResourceFree && class != agentResourcePlus && class != agentResourcePro && class != agentResourceCustom {
		respondError(c, 400, "agent_scope_invalid", "resource class must be shared, free, plus, pro or custom")
		return identity, false
	}
	scope, valid := agentResourceScope(identity.Groups)
	if !valid {
		respondError(c, 403, "agent_scope_invalid", "invalid registered agent scope")
		return identity, false
	}
	credentialScope, valid := agentResourceScope(credential.Groups)
	if !valid {
		respondError(c, 403, "agent_scope_invalid", "invalid credential scope")
		return identity, false
	}
	managePublic := false
	hasConfigurePublic := false
	for _, group := range credential.Groups {
		if group == "agent:configure-public" {
			hasConfigurePublic = true
		}
		if group == "agent:configure-public" || (group == "internal" && credential.ID == "*" && credentialScope.ResourceClass == agentResourceShared) {
			managePublic = true
		}
	}
	if class == agentResourceCustom && hasConfigurePublic {
		respondError(c, 403, "agent_scope_mismatch", "agent:configure-public credentials cannot claim resource:custom")
		return identity, false
	}
	managePublic = managePublic && (credential.ID == "*" || credential.ID == identity.ID)
	if managePublic && credentialScope.ResourceClass != agentResourceCustom && (class != agentResourceCustom || !hasConfigurePublic) {
		groups := make([]string, 0, len(identity.Groups)+1)
		for _, group := range identity.Groups {
			if !strings.HasPrefix(strings.TrimSpace(group), agentResourceGroupPrefix) {
				groups = append(groups, group)
			}
		}
		identity.Groups = append(groups, agentResourceGroupPrefix+class)
		return identity, true
	}
	if scope.ResourceClass != class || (!managePublic && scope != credentialScope) {
		respondError(c, 403, "agent_scope_mismatch", "requested class requires matching enrolled scope or public pool management permission")
		return identity, false
	}
	return identity, true
}

func (h *handler) resolveAgentIdentity(c *gin.Context, credential agentserver.Identity, requested string) (agentserver.Identity, bool) {
	if _, valid := agentNetworkScope(credential.Groups); !valid {
		respondError(c, http.StatusForbidden, "agent_scope_invalid", "agent credential has an invalid network scope")
		return credential, false
	}
	if requested == "" {
		requested = strings.TrimSpace(c.GetHeader(agentIDHeader))
	}
	if requested == "" {
		requested = strings.TrimSpace(c.Query("agentId"))
	}
	if requested == "" || requested == credential.ID {
		return credential, true
	}
	inspector, canInspect := h.agentRegistry.(interface{ Agents() []agentserver.Identity })
	if !canInspect {
		respondError(c, 403, "agent_scope_mismatch", "agent alias requires a credential registry")
		return credential, false
	}
	for _, identity := range inspector.Agents() {
		if identity.ID == requested {
			if _, ok := agentNetworkScope(identity.Groups); !ok || identity.NodeID != "" {
				respondError(c, 403, "agent_scope_mismatch", "agent identity is bound to its credential")
				return credential, false
			}
		}
	}
	return h.agentRegistry.RegisterAgent(requested, credential.Groups), true
}

func (h *handler) networkAccessForUser(ctx context.Context, user *store.User) (networkAccess, error) {
	access, err := h.networkAccessFor(ctx, user.ID)
	if err != nil {
		return access, err
	}
	if store.ReviewAccessDisabled(user) || !user.Active || !store.AccountAccessVerified(user) {
		access.Allowed = false
		return access, nil
	}
	if store.HasReviewAccess(user) {
		return networkAccess{AccountID: user.ID, Mode: "personal", Allowed: true}, nil
	}
	blocked, err := h.proxyBlockedIDs(ctx)
	if err != nil {
		return access, err
	}
	if blocked[user.ID] {
		access.Allowed = false
	}
	return access, nil
}

func (h *handler) reservedDedicatedHost(host string) bool {
	if h.agentStatusReader == nil {
		return false
	}
	for _, snapshot := range h.agentStatusReader.Statuses() {
		_, valid := agentNetworkScope(snapshot.Agent.Groups)
		scope, scopeValid := agentResourceScope(snapshot.Agent.Groups)
		dedicated := !valid || !scopeValid || scope.ResourceClass == agentResourceCustom
		if dedicated && (normalizeHost(snapshot.Agent.ID) == host || regionalEntryHost(snapshot.Report.Xray.EntryPoint) == host) {
			return true
		}
	}
	return false
}
