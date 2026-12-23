package api

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"account/internal/store"
)

const (
	coreV1RequestIDContextKey = "core_v1_request_id"
	coreV1ActorContextKey     = "core_v1_actor_id"
	coreV1RolesContextKey     = "core_v1_roles"
	coreV1DefaultProductID    = "xconnect"
)

var (
	coreV1ProductIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	coreV1ValidSources     = map[string]bool{
		"subscription": true,
		"trial":        true,
		"whitelist":    true,
		"admin_grant":  true,
		"self_hosted":  true,
		"system":       true,
	}
	coreV1ValidGrantStatuses = map[string]bool{
		"active":   true,
		"trialing": true,
		"grace":    true,
	}
	coreV1ValidRevocationStatuses = map[string]bool{
		"revoked":   true,
		"suspended": true,
		"paused":    true,
	}
)

type coreV1ErrorEnvelope struct {
	Error store.CoreErrorDetail `json:"error"`
}

func coreV1RequestIDMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		reqID := strings.TrimSpace(c.GetHeader("X-Request-Id"))
		if reqID == "" || len(reqID) > 128 {
			reqID = "req_" + uuid.NewString()
		}
		c.Set(coreV1RequestIDContextKey, reqID)
		c.Header("X-Request-Id", reqID)
		c.Next()
	}
}

func coreV1RequestID(c *gin.Context) string {
	if v, ok := c.Get(coreV1RequestIDContextKey); ok {
		if s, ok := v.(string); ok && s != "" {
			return s
		}
	}
	reqID := "req_" + uuid.NewString()
	c.Set(coreV1RequestIDContextKey, reqID)
	c.Header("X-Request-Id", reqID)
	return reqID
}

func respondCoreV1Error(c *gin.Context, status int, code, message string, retryable bool, details map[string]any) {
	if details == nil {
		details = map[string]any{}
	}
	reqID := coreV1RequestID(c)
	c.Header("X-Request-Id", reqID)
	c.JSON(status, coreV1ErrorEnvelope{
		Error: store.CoreErrorDetail{
			Code:      code,
			Message:   message,
			Retryable: retryable,
			RequestID: reqID,
			Details:   details,
		},
	})
}

func (h *handler) coreV1Store(c *gin.Context) (store.CoreV1Store, bool) {
	cs, ok := h.store.(store.CoreV1Store)
	if !ok {
		respondCoreV1Error(c, http.StatusInternalServerError, "core_store_unavailable", "store does not implement Core API v1 durable operations", false, nil)
		return nil, false
	}
	return cs, true
}

func (h *handler) coreV1BearerAuth() gin.HandlerFunc {
	return func(c *gin.Context) {
		authHeader := strings.TrimSpace(c.GetHeader("Authorization"))
		if !strings.HasPrefix(authHeader, "Bearer ") {
			respondCoreV1Error(c, http.StatusUnauthorized, "unauthorized", "missing bearer token", false, nil)
			c.Abort()
			return
		}
		token := strings.TrimSpace(strings.TrimPrefix(authHeader, "Bearer "))
		if token == "" || h.tokenService == nil {
			respondCoreV1Error(c, http.StatusUnauthorized, "unauthorized", "invalid bearer token", false, nil)
			c.Abort()
			return
		}
		claims, err := h.tokenService.ValidateAccessToken(token)
		if err != nil {
			respondCoreV1Error(c, http.StatusUnauthorized, "unauthorized", "invalid or expired bearer token", false, nil)
			c.Abort()
			return
		}
		c.Set(coreV1ActorContextKey, claims.UserID)
		c.Set(coreV1RolesContextKey, append([]string(nil), claims.Roles...))
		c.Next()
	}
}

func coreV1InternalAuth() gin.HandlerFunc {
	return func(c *gin.Context) {
		expected := strings.TrimSpace(os.Getenv("INTERNAL_SERVICE_TOKEN"))
		if expected == "" {
			respondCoreV1Error(c, http.StatusInternalServerError, "internal_auth_not_configured", "internal service token not configured", false, nil)
			c.Abort()
			return
		}
		var presented string
		if authHeader := strings.TrimSpace(c.GetHeader("Authorization")); strings.HasPrefix(authHeader, "Bearer ") {
			presented = strings.TrimSpace(strings.TrimPrefix(authHeader, "Bearer "))
		}
		if presented == "" {
			presented = strings.TrimSpace(c.GetHeader("X-Service-Token"))
		}
		if presented == "" {
			respondCoreV1Error(c, http.StatusUnauthorized, "unauthorized", "missing internal service credential", false, nil)
			c.Abort()
			return
		}
		if subtle.ConstantTimeCompare([]byte(presented), []byte(expected)) != 1 {
			respondCoreV1Error(c, http.StatusUnauthorized, "unauthorized", "invalid internal service credential", false, nil)
			c.Abort()
			return
		}
		c.Set(coreV1ActorContextKey, "system")
		c.Set(coreV1RolesContextKey, []string{"internal_service"})
		c.Next()
	}
}

func (h *handler) coreV1AuthorizeTenant(c *gin.Context, tenantID string) bool {
	actorID := c.GetString(coreV1ActorContextKey)
	if actorID == "" {
		respondCoreV1Error(c, http.StatusUnauthorized, "unauthorized", "missing caller identity", false, nil)
		return false
	}
	if rolesRaw, ok := c.Get(coreV1RolesContextKey); ok {
		if roles, ok := rolesRaw.([]string); ok {
			for _, role := range roles {
				r := strings.ToLower(strings.TrimSpace(role))
				if r == store.RoleRoot || r == store.RoleAdmin || r == store.RoleOperator || r == "internal_service" {
					return true
				}
			}
		}
	}
	if actorID == tenantID {
		return true
	}
	if h.store != nil {
		if m, err := h.store.GetTenantMembership(c.Request.Context(), tenantID, actorID); err == nil && m != nil {
			return true
		}
	}
	respondCoreV1Error(c, http.StatusForbidden, "forbidden", "caller lacks access to target tenant", false, map[string]any{"tenant_id": tenantID})
	return false
}

func requireCoreV1IdempotencyKey(c *gin.Context) (string, bool) {
	key := strings.TrimSpace(c.GetHeader("Idempotency-Key"))
	n := utf8.RuneCountInString(key)
	if n < 8 || n > 128 {
		respondCoreV1Error(c, http.StatusBadRequest, "invalid_idempotency_key", "Idempotency-Key header is required and must be 8..128 characters", false, nil)
		return "", false
	}
	return key, true
}

func decodeStrictCoreV1JSON(c *gin.Context, dst any) ([]byte, bool) {
	raw, err := io.ReadAll(io.LimitReader(c.Request.Body, 4*1024*1024))
	if err != nil {
		respondCoreV1Error(c, http.StatusBadRequest, "invalid_request", "failed to read request body", false, nil)
		return nil, false
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		respondCoreV1Error(c, http.StatusBadRequest, "invalid_request", "request body is required", false, nil)
		return nil, false
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		respondCoreV1Error(c, http.StatusBadRequest, "invalid_request", "invalid request payload: "+err.Error(), false, nil)
		return nil, false
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		respondCoreV1Error(c, http.StatusBadRequest, "invalid_request", "request body must contain a single JSON object", false, nil)
		return nil, false
	}
	return raw, true
}

func coreV1PayloadDigest(v any) string {
	b, _ := json.Marshal(v)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func validateCoreV1Quotas(quotas map[string]store.CoreQuotaAllowance) string {
	for k, q := range quotas {
		if strings.TrimSpace(k) == "" {
			return "quota key must not be empty"
		}
		if strings.TrimSpace(q.Unit) == "" {
			return "quota unit is required for " + k
		}
		if q.Limit != nil && *q.Limit < 0 {
			return "quota limit must be >= 0 for " + k
		}
		if q.Remaining != nil && *q.Remaining < 0 {
			return "quota remaining must be >= 0 for " + k
		}
	}
	return ""
}

func validateCoreV1TenantID(c *gin.Context, tid string) (string, bool) {
	trimmed := strings.TrimSpace(tid)
	n := utf8.RuneCountInString(trimmed)
	if n < 1 || n > 128 {
		respondCoreV1Error(c, http.StatusBadRequest, "invalid_tenant_id", "tenant id must be 1..128 characters", false, nil)
		return "", false
	}
	return trimmed, true
}

type coreV1TenantEntitlementResponse struct {
	TenantID        string                              `json:"tenant_id"`
	ProductID       *string                             `json:"product_id,omitempty"`
	Status          string                              `json:"status"`
	AllowedActions  []string                            `json:"allowed_actions"`
	Quotas          map[string]store.CoreQuotaAllowance `json:"quotas"`
	ValidUntil      *time.Time                          `json:"valid_until"`
	Source          string                              `json:"source"`
	DecisionVersion int64                               `json:"decision_version"`
	EvaluatedAt     time.Time                           `json:"evaluated_at"`
}

type coreV1EntitlementCheckRequest struct {
	ProductID         string         `json:"product_id"`
	Action            string         `json:"action"`
	ResourceID        string         `json:"resource_id,omitempty"`
	QuotaKey          string         `json:"quota_key,omitempty"`
	RequestedQuantity *int64         `json:"requested_quantity,omitempty"`
	Context           map[string]any `json:"context,omitempty"`
}

type coreV1EntitlementCheckResponse struct {
	Allowed         bool                                `json:"allowed"`
	ReasonCode      string                              `json:"reason_code"`
	TenantID        string                              `json:"tenant_id"`
	ProductID       string                              `json:"product_id"`
	Action          string                              `json:"action"`
	Status          string                              `json:"status"`
	AllowedActions  []string                            `json:"allowed_actions"`
	Quotas          map[string]store.CoreQuotaAllowance `json:"quotas"`
	ValidUntil      *time.Time                          `json:"valid_until"`
	Source          string                              `json:"source"`
	DecisionVersion int64                               `json:"decision_version"`
}

type coreV1EntitlementGrantRequest struct {
	TenantID                   string                              `json:"tenant_id"`
	ProductID                  string                              `json:"product_id"`
	Source                     string                              `json:"source"`
	Status                     string                              `json:"status,omitempty"`
	AllowedActions             []string                            `json:"allowed_actions"`
	Quotas                     map[string]store.CoreQuotaAllowance `json:"quotas,omitempty"`
	ValidUntil                 *time.Time                          `json:"valid_until,omitempty"`
	ExpectedMinDecisionVersion int64                               `json:"expected_min_decision_version,omitempty"`
	ActorID                    string                              `json:"actor_id"`
	Reason                     string                              `json:"reason"`
	RequestID                  string                              `json:"request_id"`
}

type coreV1EntitlementRevocationRequest struct {
	TenantID                   string     `json:"tenant_id"`
	ProductID                  string     `json:"product_id"`
	Source                     string     `json:"source"`
	TargetStatus               string     `json:"target_status,omitempty"`
	ExpectedMinDecisionVersion int64      `json:"expected_min_decision_version,omitempty"`
	EffectiveAt                *time.Time `json:"effective_at,omitempty"`
	ActorID                    string     `json:"actor_id"`
	Reason                     string     `json:"reason"`
	RequestID                  string     `json:"request_id"`
}

type coreV1UsageEventBatchRequest struct {
	Events []store.CoreUsageEvent `json:"events"`
}

type coreV1AuditEventCreateRequest struct {
	EventID    string         `json:"event_id"`
	TenantID   string         `json:"tenant_id"`
	ProductID  string         `json:"product_id"`
	ActorID    string         `json:"actor_id"`
	Source     string         `json:"source"`
	Action     string         `json:"action,omitempty"`
	TargetID   string         `json:"target_id,omitempty"`
	Reason     string         `json:"reason,omitempty"`
	OccurredAt time.Time      `json:"occurred_at"`
	RequestID  string         `json:"request_id"`
	Before     map[string]any `json:"before,omitempty"`
	After      map[string]any `json:"after,omitempty"`
	Metadata   map[string]any `json:"metadata,omitempty"`
}

func (h *handler) registerCoreV1Routes(r *gin.Engine) {
	v1 := r.Group("/v1")
	v1.Use(coreV1RequestIDMiddleware())

	// Layer 2: Client / Product BearerOIDC routes.
	v1Auth := v1.Group("")
	v1Auth.Use(h.coreV1BearerAuth())
	v1Auth.GET("/tenants/:tid/entitlements", h.coreV1GetTenantEntitlements)
	v1Auth.POST("/tenants/:tid/entitlements:check", h.coreV1CheckTenantEntitlement)
	v1Auth.GET("/tenants/:tid/audit-events", h.coreV1ListTenantAuditEvents)

	// Layer 3: Internal S2S routes (ServiceToken / MutualTLS).
	v1Internal := v1.Group("/internal")
	v1Internal.Use(coreV1InternalAuth())
	v1Internal.POST("/entitlements/grants", h.coreV1GrantEntitlement)
	v1Internal.POST("/entitlements/revocations", h.coreV1RevokeEntitlement)
	v1Internal.POST("/usage/events", h.coreV1IngestUsageEvents)
	v1Internal.POST("/audit/events", h.coreV1RecordAuditEvent)
}

func (h *handler) coreV1GetTenantEntitlements(c *gin.Context) {
	tid, ok := validateCoreV1TenantID(c, c.Param("tid"))
	if !ok || !h.coreV1AuthorizeTenant(c, tid) {
		return
	}
	productID := strings.TrimSpace(c.Query("product_id"))
	if productID != "" {
		if !coreV1ProductIDPattern.MatchString(productID) {
			respondCoreV1Error(c, http.StatusBadRequest, "invalid_product_id", "product_id does not match required pattern", false, nil)
			return
		}
	} else {
		productID = coreV1DefaultProductID
	}

	cs, ok := h.coreV1Store(c)
	if !ok {
		return
	}
	dec, err := cs.GetCoreEntitlement(c.Request.Context(), tid, productID)
	if errors.Is(err, store.ErrCoreEntitlementNotFound) {
		respondCoreV1Error(c, http.StatusNotFound, "entitlement_not_found", "no entitlement decision found for tenant and product", false, map[string]any{"tenant_id": tid, "product_id": productID})
		return
	}
	if err != nil {
		respondCoreV1Error(c, http.StatusInternalServerError, "entitlement_read_failed", "failed to read entitlement decision", true, nil)
		return
	}
	pid := dec.ProductID
	c.JSON(http.StatusOK, coreV1TenantEntitlementResponse{
		TenantID:        dec.TenantID,
		ProductID:       &pid,
		Status:          dec.Status,
		AllowedActions:  dec.AllowedActions,
		Quotas:          dec.Quotas,
		ValidUntil:      dec.ValidUntil,
		Source:          dec.Source,
		DecisionVersion: dec.DecisionVersion,
		EvaluatedAt:     time.Now().UTC(),
	})
}

func (h *handler) coreV1CheckTenantEntitlement(c *gin.Context) {
	tid, ok := validateCoreV1TenantID(c, c.Param("tid"))
	if !ok || !h.coreV1AuthorizeTenant(c, tid) {
		return
	}
	var req coreV1EntitlementCheckRequest
	if _, ok := decodeStrictCoreV1JSON(c, &req); !ok {
		return
	}
	if !coreV1ProductIDPattern.MatchString(req.ProductID) {
		respondCoreV1Error(c, http.StatusBadRequest, "invalid_product_id", "product_id does not match required pattern", false, nil)
		return
	}
	actionLen := utf8.RuneCountInString(strings.TrimSpace(req.Action))
	if actionLen < 1 || actionLen > 128 {
		respondCoreV1Error(c, http.StatusBadRequest, "invalid_action", "action must be 1..128 characters", false, nil)
		return
	}
	if req.RequestedQuantity != nil && *req.RequestedQuantity < 0 {
		respondCoreV1Error(c, http.StatusBadRequest, "invalid_requested_quantity", "requested_quantity must be >= 0", false, nil)
		return
	}

	cs, ok := h.coreV1Store(c)
	if !ok {
		return
	}
	dec, err := cs.GetCoreEntitlement(c.Request.Context(), tid, req.ProductID)
	if errors.Is(err, store.ErrCoreEntitlementNotFound) {
		respondCoreV1Error(c, http.StatusNotFound, "entitlement_not_found", "no entitlement decision found for tenant and product", false, map[string]any{"tenant_id": tid, "product_id": req.ProductID})
		return
	}
	if err != nil {
		respondCoreV1Error(c, http.StatusInternalServerError, "entitlement_check_failed", "failed to evaluate entitlement", true, nil)
		return
	}

	allowed, reasonCode := evaluateCoreV1Entitlement(dec, strings.TrimSpace(req.Action), strings.TrimSpace(req.QuotaKey), req.RequestedQuantity, time.Now().UTC())
	c.JSON(http.StatusOK, coreV1EntitlementCheckResponse{
		Allowed:         allowed,
		ReasonCode:      reasonCode,
		TenantID:        dec.TenantID,
		ProductID:       dec.ProductID,
		Action:          strings.TrimSpace(req.Action),
		Status:          dec.Status,
		AllowedActions:  dec.AllowedActions,
		Quotas:          dec.Quotas,
		ValidUntil:      dec.ValidUntil,
		Source:          dec.Source,
		DecisionVersion: dec.DecisionVersion,
	})
}

func evaluateCoreV1Entitlement(dec *store.CoreEntitlementDecision, action, quotaKey string, requestedQty *int64, now time.Time) (bool, string) {
	switch dec.Status {
	case "revoked":
		return false, "entitlement_revoked"
	case "active", "trialing", "grace":
	default:
		return false, "entitlement_inactive"
	}
	if dec.ValidUntil != nil && now.After(dec.ValidUntil.UTC()) {
		return false, "entitlement_expired"
	}
	actionAllowed := false
	for _, a := range dec.AllowedActions {
		if a == action || a == "*" {
			actionAllowed = true
			break
		}
	}
	if !actionAllowed {
		return false, "action_not_allowed"
	}
	if quotaKey != "" && requestedQty != nil {
		if q, ok := dec.Quotas[quotaKey]; ok && q.Remaining != nil && *q.Remaining < *requestedQty {
			return false, "quota_exceeded"
		}
	}
	return true, "allowed"
}

func (h *handler) coreV1GrantEntitlement(c *gin.Context) {
	idemKey, ok := requireCoreV1IdempotencyKey(c)
	if !ok {
		return
	}
	var req coreV1EntitlementGrantRequest
	if _, ok := decodeStrictCoreV1JSON(c, &req); !ok {
		return
	}
	if utf8.RuneCountInString(strings.TrimSpace(req.TenantID)) < 1 || utf8.RuneCountInString(strings.TrimSpace(req.TenantID)) > 128 {
		respondCoreV1Error(c, http.StatusBadRequest, "invalid_tenant_id", "tenant_id is required (1..128 chars)", false, nil)
		return
	}
	if !coreV1ProductIDPattern.MatchString(req.ProductID) {
		respondCoreV1Error(c, http.StatusBadRequest, "invalid_product_id", "product_id does not match required pattern", false, nil)
		return
	}
	if !coreV1ValidSources[req.Source] {
		respondCoreV1Error(c, http.StatusBadRequest, "invalid_source", "invalid entitlement source", false, nil)
		return
	}
	status := strings.TrimSpace(req.Status)
	if status == "" {
		status = "active"
	}
	if !coreV1ValidGrantStatuses[status] {
		respondCoreV1Error(c, http.StatusBadRequest, "invalid_status", "grant status must be active, trialing, or grace", false, nil)
		return
	}
	if req.AllowedActions == nil {
		respondCoreV1Error(c, http.StatusBadRequest, "invalid_allowed_actions", "allowed_actions is required", false, nil)
		return
	}
	if msg := validateCoreV1Quotas(req.Quotas); msg != "" {
		respondCoreV1Error(c, http.StatusBadRequest, "invalid_quotas", msg, false, nil)
		return
	}
	if req.ExpectedMinDecisionVersion < 0 {
		respondCoreV1Error(c, http.StatusBadRequest, "invalid_expected_version", "expected_min_decision_version must be >= 0", false, nil)
		return
	}
	if strings.TrimSpace(req.ActorID) == "" || strings.TrimSpace(req.Reason) == "" || strings.TrimSpace(req.RequestID) == "" {
		respondCoreV1Error(c, http.StatusBadRequest, "invalid_request", "actor_id, reason, and request_id are required", false, nil)
		return
	}
	if utf8.RuneCountInString(req.Reason) > auditReasonMaxLen {
		respondCoreV1Error(c, http.StatusBadRequest, "invalid_reason", "reason must be at most 500 characters", false, nil)
		return
	}

	req.Status = status
	digest := coreV1PayloadDigest(struct {
		Op string `json:"op"`
		coreV1EntitlementGrantRequest
	}{Op: "entitlement.grant", coreV1EntitlementGrantRequest: req})

	cs, ok := h.coreV1Store(c)
	if !ok {
		return
	}
	dec, replayed, err := cs.MutateCoreEntitlement(c.Request.Context(), store.CoreEntitlementMutationRequest{
		Operation:                  "entitlement.grant",
		IdempotencyKey:             idemKey,
		PayloadDigest:              digest,
		TenantID:                   req.TenantID,
		ProductID:                  req.ProductID,
		Source:                     req.Source,
		Status:                     status,
		AllowedActions:             req.AllowedActions,
		Quotas:                     req.Quotas,
		ValidUntil:                 req.ValidUntil,
		ExpectedMinDecisionVersion: req.ExpectedMinDecisionVersion,
		ActorID:                    req.ActorID,
		Reason:                     req.Reason,
		RequestID:                  req.RequestID,
		AuditAction:                "entitlement.grant",
	})
	if errors.Is(err, store.ErrCoreIdempotencyConflict) {
		respondCoreV1Error(c, http.StatusConflict, "idempotency_conflict", "Idempotency-Key was reused with a different payload", false, map[string]any{"idempotency_key": idemKey})
		return
	}
	if errors.Is(err, store.ErrCoreStaleDecisionVersion) {
		respondCoreV1Error(c, http.StatusConflict, "stale_decision_version", "mutation precondition is older than current decision_version", false, map[string]any{"expected_min_decision_version": req.ExpectedMinDecisionVersion})
		return
	}
	if err != nil {
		respondCoreV1Error(c, http.StatusInternalServerError, "entitlement_grant_failed", "failed to persist entitlement grant", true, nil)
		return
	}
	c.Header("Idempotency-Replayed", strconv.FormatBool(replayed))
	c.JSON(http.StatusOK, dec)
}

func (h *handler) coreV1RevokeEntitlement(c *gin.Context) {
	idemKey, ok := requireCoreV1IdempotencyKey(c)
	if !ok {
		return
	}
	var req coreV1EntitlementRevocationRequest
	if _, ok := decodeStrictCoreV1JSON(c, &req); !ok {
		return
	}
	if utf8.RuneCountInString(strings.TrimSpace(req.TenantID)) < 1 || utf8.RuneCountInString(strings.TrimSpace(req.TenantID)) > 128 {
		respondCoreV1Error(c, http.StatusBadRequest, "invalid_tenant_id", "tenant_id is required (1..128 chars)", false, nil)
		return
	}
	if !coreV1ProductIDPattern.MatchString(req.ProductID) {
		respondCoreV1Error(c, http.StatusBadRequest, "invalid_product_id", "product_id does not match required pattern", false, nil)
		return
	}
	if !coreV1ValidSources[req.Source] {
		respondCoreV1Error(c, http.StatusBadRequest, "invalid_source", "invalid entitlement source", false, nil)
		return
	}
	targetStatus := strings.TrimSpace(req.TargetStatus)
	if targetStatus == "" {
		targetStatus = "revoked"
	}
	if !coreV1ValidRevocationStatuses[targetStatus] {
		respondCoreV1Error(c, http.StatusBadRequest, "invalid_target_status", "target_status must be revoked, suspended, or paused", false, nil)
		return
	}
	if req.ExpectedMinDecisionVersion < 0 {
		respondCoreV1Error(c, http.StatusBadRequest, "invalid_expected_version", "expected_min_decision_version must be >= 0", false, nil)
		return
	}
	if strings.TrimSpace(req.ActorID) == "" || strings.TrimSpace(req.Reason) == "" || strings.TrimSpace(req.RequestID) == "" {
		respondCoreV1Error(c, http.StatusBadRequest, "invalid_request", "actor_id, reason, and request_id are required", false, nil)
		return
	}
	if utf8.RuneCountInString(req.Reason) > auditReasonMaxLen {
		respondCoreV1Error(c, http.StatusBadRequest, "invalid_reason", "reason must be at most 500 characters", false, nil)
		return
	}

	req.TargetStatus = targetStatus
	digest := coreV1PayloadDigest(struct {
		Op string `json:"op"`
		coreV1EntitlementRevocationRequest
	}{Op: "entitlement.revoke", coreV1EntitlementRevocationRequest: req})

	var effective time.Time
	if req.EffectiveAt != nil {
		effective = req.EffectiveAt.UTC()
	}

	cs, ok := h.coreV1Store(c)
	if !ok {
		return
	}
	dec, replayed, err := cs.MutateCoreEntitlement(c.Request.Context(), store.CoreEntitlementMutationRequest{
		Operation:                  "entitlement.revoke",
		IdempotencyKey:             idemKey,
		PayloadDigest:              digest,
		TenantID:                   req.TenantID,
		ProductID:                  req.ProductID,
		Source:                     req.Source,
		Status:                     targetStatus,
		AllowedActions:             []string{},
		Quotas:                     map[string]store.CoreQuotaAllowance{},
		ExpectedMinDecisionVersion: req.ExpectedMinDecisionVersion,
		ActorID:                    req.ActorID,
		Reason:                     req.Reason,
		RequestID:                  req.RequestID,
		AuditAction:                "entitlement.revoke",
		EffectiveAt:                effective,
	})
	if errors.Is(err, store.ErrCoreIdempotencyConflict) {
		respondCoreV1Error(c, http.StatusConflict, "idempotency_conflict", "Idempotency-Key was reused with a different payload", false, map[string]any{"idempotency_key": idemKey})
		return
	}
	if errors.Is(err, store.ErrCoreStaleDecisionVersion) {
		respondCoreV1Error(c, http.StatusConflict, "stale_decision_version", "mutation precondition is older than current decision_version", false, map[string]any{"expected_min_decision_version": req.ExpectedMinDecisionVersion})
		return
	}
	if err != nil {
		respondCoreV1Error(c, http.StatusInternalServerError, "entitlement_revocation_failed", "failed to persist entitlement revocation", true, nil)
		return
	}
	c.Header("Idempotency-Replayed", strconv.FormatBool(replayed))
	c.JSON(http.StatusOK, dec)
}

func (h *handler) coreV1IngestUsageEvents(c *gin.Context) {
	idemKey, ok := requireCoreV1IdempotencyKey(c)
	if !ok {
		return
	}
	var req coreV1UsageEventBatchRequest
	if _, ok := decodeStrictCoreV1JSON(c, &req); !ok {
		return
	}
	if len(req.Events) < 1 || len(req.Events) > 500 {
		respondCoreV1Error(c, http.StatusBadRequest, "invalid_batch_size", "events must contain between 1 and 500 items", false, nil)
		return
	}

	digest := coreV1PayloadDigest(req)
	cs, ok := h.coreV1Store(c)
	if !ok {
		return
	}
	res, replayed, err := cs.IngestCoreUsageEvents(c.Request.Context(), idemKey, digest, coreV1RequestID(c), req.Events)
	if errors.Is(err, store.ErrCoreIdempotencyConflict) {
		respondCoreV1Error(c, http.StatusConflict, "idempotency_conflict", "Idempotency-Key was reused with a different payload", false, map[string]any{"idempotency_key": idemKey})
		return
	}
	if err != nil {
		respondCoreV1Error(c, http.StatusInternalServerError, "usage_ingest_failed", "failed to ingest usage events", true, nil)
		return
	}
	status := res.StatusCode
	if status == 0 {
		if res.RejectedCount > 0 {
			status = http.StatusMultiStatus
		} else {
			status = http.StatusOK
		}
	}
	c.Header("Idempotency-Replayed", strconv.FormatBool(replayed))
	c.JSON(status, res)
}

func (h *handler) coreV1RecordAuditEvent(c *gin.Context) {
	idemKey, ok := requireCoreV1IdempotencyKey(c)
	if !ok {
		return
	}
	var req coreV1AuditEventCreateRequest
	if _, ok := decodeStrictCoreV1JSON(c, &req); !ok {
		return
	}
	if strings.TrimSpace(req.EventID) == "" || utf8.RuneCountInString(req.EventID) > 128 ||
		strings.TrimSpace(req.TenantID) == "" || utf8.RuneCountInString(req.TenantID) > 128 ||
		!coreV1ProductIDPattern.MatchString(req.ProductID) ||
		strings.TrimSpace(req.ActorID) == "" || utf8.RuneCountInString(req.ActorID) > 128 ||
		strings.TrimSpace(req.Source) == "" || utf8.RuneCountInString(req.Source) > 128 ||
		req.OccurredAt.IsZero() ||
		strings.TrimSpace(req.RequestID) == "" || utf8.RuneCountInString(req.RequestID) > 128 {
		respondCoreV1Error(c, http.StatusBadRequest, "invalid_audit_event", "event_id, tenant_id, product_id, actor_id, source, occurred_at, and request_id are required and must satisfy schema bounds", false, nil)
		return
	}
	if utf8.RuneCountInString(req.Reason) > auditReasonMaxLen {
		respondCoreV1Error(c, http.StatusBadRequest, "invalid_reason", "reason must be at most 500 characters", false, nil)
		return
	}

	digest := coreV1PayloadDigest(req)
	cs, ok := h.coreV1Store(c)
	if !ok {
		return
	}
	res, replayed, err := cs.RecordCoreAuditEvent(c.Request.Context(), idemKey, digest, &store.CoreAuditEvent{
		EventID:    req.EventID,
		TenantID:   req.TenantID,
		ProductID:  req.ProductID,
		ActorID:    req.ActorID,
		Source:     req.Source,
		Action:     req.Action,
		TargetID:   req.TargetID,
		Reason:     req.Reason,
		OccurredAt: req.OccurredAt.UTC(),
		RequestID:  req.RequestID,
		Before:     req.Before,
		After:      req.After,
		Metadata:   req.Metadata,
	})
	if errors.Is(err, store.ErrCoreIdempotencyConflict) {
		respondCoreV1Error(c, http.StatusConflict, "idempotency_conflict", "Idempotency-Key was reused with a different payload", false, map[string]any{"idempotency_key": idemKey})
		return
	}
	if err != nil {
		respondCoreV1Error(c, http.StatusInternalServerError, "audit_write_failed", "failed to persist audit event", true, nil)
		return
	}
	c.Header("Idempotency-Replayed", strconv.FormatBool(replayed))
	c.JSON(http.StatusCreated, res)
}

func (h *handler) coreV1ListTenantAuditEvents(c *gin.Context) {
	tid, ok := validateCoreV1TenantID(c, c.Param("tid"))
	if !ok || !h.coreV1AuthorizeTenant(c, tid) {
		return
	}
	if _, hasOffset := c.Request.URL.Query()["offset"]; hasOffset {
		respondCoreV1Error(c, http.StatusBadRequest, "offset_pagination_forbidden", "offset pagination is forbidden; use cursor pagination", false, nil)
		return
	}
	productID := strings.TrimSpace(c.Query("product_id"))
	if productID != "" && !coreV1ProductIDPattern.MatchString(productID) {
		respondCoreV1Error(c, http.StatusBadRequest, "invalid_product_id", "product_id does not match required pattern", false, nil)
		return
	}
	limit := store.CoreAuditDefaultLimit
	if raw := strings.TrimSpace(c.Query("limit")); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 1 || parsed > store.CoreAuditMaxLimit {
			respondCoreV1Error(c, http.StatusBadRequest, "invalid_limit", "limit must be an integer between 1 and 200", false, nil)
			return
		}
		limit = parsed
	}
	var fromTime, toTime *time.Time
	if raw := strings.TrimSpace(c.Query("from")); raw != "" {
		parsed, err := time.Parse(time.RFC3339Nano, raw)
		if err != nil {
			respondCoreV1Error(c, http.StatusBadRequest, "invalid_from", "from must be an RFC 3339 timestamp", false, nil)
			return
		}
		utc := parsed.UTC()
		fromTime = &utc
	}
	if raw := strings.TrimSpace(c.Query("to")); raw != "" {
		parsed, err := time.Parse(time.RFC3339Nano, raw)
		if err != nil {
			respondCoreV1Error(c, http.StatusBadRequest, "invalid_to", "to must be an RFC 3339 timestamp", false, nil)
			return
		}
		utc := parsed.UTC()
		toTime = &utc
	}
	cursor := strings.TrimSpace(c.Query("cursor"))
	if utf8.RuneCountInString(cursor) > 512 {
		respondCoreV1Error(c, http.StatusBadRequest, "invalid_cursor", "cursor must be at most 512 characters", false, nil)
		return
	}

	cs, ok := h.coreV1Store(c)
	if !ok {
		return
	}
	res, err := cs.ListCoreAuditEvents(c.Request.Context(), store.CoreAuditListFilter{
		TenantID:     tid,
		ProductID:    productID,
		ActorID:      strings.TrimSpace(c.Query("actor_id")),
		ActionPrefix: strings.TrimSpace(c.Query("action")),
		From:         fromTime,
		To:           toTime,
		Cursor:       cursor,
		Limit:        limit,
	})
	if errors.Is(err, store.ErrCoreInvalidCursor) {
		respondCoreV1Error(c, http.StatusBadRequest, "invalid_cursor", err.Error(), false, nil)
		return
	}
	if err != nil {
		respondCoreV1Error(c, http.StatusInternalServerError, "audit_list_failed", "failed to list audit events", true, nil)
		return
	}
	c.JSON(http.StatusOK, res)
}
