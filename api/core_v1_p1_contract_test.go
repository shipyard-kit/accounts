package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

// Core API v1 P1 Contract Compatibility & decision_version Shadow Verification.
//
// Strictly test-only: verifies byte-compatible JSON field shapes, recursive
// nested schemas, JSON Schema constraints, response headers, idempotency
// semantics, and monotonic `decision_version` progression against
// `api/openapi/core-v1.yaml`.

type coreV1QuotaAllowance struct {
	Limit     *int64     `json:"limit"`
	Remaining *int64     `json:"remaining,omitempty"`
	Unit      string     `json:"unit"`
	ResetAt   *time.Time `json:"reset_at,omitempty"`
}

type coreV1EntitlementDecision struct {
	TenantID        string                          `json:"tenant_id"`
	ProductID       string                          `json:"product_id"`
	Status          string                          `json:"status"`
	AllowedActions  []string                        `json:"allowed_actions"`
	Quotas          map[string]coreV1QuotaAllowance `json:"quotas"`
	ValidUntil      *time.Time                      `json:"valid_until"`
	Source          string                          `json:"source"`
	DecisionVersion int64                           `json:"decision_version"`
	UpdatedAt       time.Time                       `json:"updated_at"`
}

type coreV1UsageEvent struct {
	EventID    string            `json:"event_id"`
	TenantID   string            `json:"tenant_id"`
	ProductID  string            `json:"product_id"`
	ActorID    string            `json:"actor_id"`
	Source     string            `json:"source"`
	Unit       string            `json:"unit"`
	Quantity   float64           `json:"quantity"`
	OccurredAt time.Time         `json:"occurred_at"`
	RequestID  string            `json:"request_id"`
	Dimensions map[string]string `json:"dimensions,omitempty"`
}

type coreV1AuditEvent struct {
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
}

type shadowMutation struct {
	Op                 string
	TenantID           string
	ProductID          string
	Source             string
	TargetStatus       string
	AllowedActions     []string
	Quotas             map[string]coreV1QuotaAllowance
	ValidUntil         *time.Time
	ExpectedMinVersion int64
	IdempotencyKey     string
	Timestamp          time.Time
}

var (
	errShadowStaleVersion    = errors.New("stale_decision_version")
	errShadowIdempotencyDiff = errors.New("idempotency_payload_mismatch")
)

type entitlementShadowLedger struct {
	state map[string]coreV1EntitlementDecision
	idem  map[string]struct {
		payload  string
		response coreV1EntitlementDecision
	}
}

func newEntitlementShadowLedger() *entitlementShadowLedger {
	return &entitlementShadowLedger{
		state: make(map[string]coreV1EntitlementDecision),
		idem: make(map[string]struct {
			payload  string
			response coreV1EntitlementDecision
		}),
	}
}

func (l *entitlementShadowLedger) apply(m shadowMutation) (coreV1EntitlementDecision, bool, error) {
	if strings.TrimSpace(m.IdempotencyKey) == "" {
		return coreV1EntitlementDecision{}, false, errors.New("missing_idempotency_key")
	}
	payloadBytes, _ := json.Marshal(struct {
		Op             string
		TenantID       string
		ProductID      string
		Source         string
		TargetStatus   string
		AllowedActions []string
		Quotas         map[string]coreV1QuotaAllowance
		ValidUntil     *time.Time
		MinVer         int64
	}{
		Op: m.Op, TenantID: m.TenantID, ProductID: m.ProductID,
		Source: m.Source, TargetStatus: m.TargetStatus,
		AllowedActions: m.AllowedActions, Quotas: m.Quotas,
		ValidUntil: m.ValidUntil, MinVer: m.ExpectedMinVersion,
	})
	payloadStr := string(payloadBytes)
	idemKey := m.TenantID + "|" + m.Op + "|" + m.IdempotencyKey

	if prev, ok := l.idem[idemKey]; ok {
		if prev.payload != payloadStr {
			return coreV1EntitlementDecision{}, false, errShadowIdempotencyDiff
		}
		return prev.response, true, nil
	}

	key := m.TenantID + "|" + m.ProductID
	cur := l.state[key]
	// Reject late events trying to overwrite a newer decision/revocation,
	// including un-preconditioned events (ExpectedMinVersion == 0) once a
	// decision already exists.
	if cur.DecisionVersion > 0 && m.ExpectedMinVersion < cur.DecisionVersion {
		return coreV1EntitlementDecision{}, false, errShadowStaleVersion
	}

	next := coreV1EntitlementDecision{
		TenantID:        m.TenantID,
		ProductID:       m.ProductID,
		Status:          m.TargetStatus,
		AllowedActions:  append([]string(nil), m.AllowedActions...),
		Quotas:          m.Quotas,
		ValidUntil:      m.ValidUntil,
		Source:          m.Source,
		DecisionVersion: cur.DecisionVersion + 1,
		UpdatedAt:       m.Timestamp.UTC(),
	}
	if next.AllowedActions == nil {
		next.AllowedActions = []string{}
	}
	if next.Quotas == nil {
		next.Quotas = map[string]coreV1QuotaAllowance{}
	}
	l.state[key] = next
	l.idem[idemKey] = struct {
		payload  string
		response coreV1EntitlementDecision
	}{payload: payloadStr, response: next}
	return next, false, nil
}

func loadCoreV1Doc(t *testing.T) openAPIDoc {
	t.Helper()
	var doc openAPIDoc
	if err := yaml.Unmarshal(coreOpenAPIV1YAML, &doc); err != nil {
		t.Fatalf("unmarshal core-v1.yaml: %v", err)
	}
	return doc
}

func resolveSchemaRef(doc openAPIDoc, schema map[string]any) (map[string]any, error) {
	ref, ok := schema["$ref"].(string)
	if !ok {
		return schema, nil
	}
	const prefix = "#/components/schemas/"
	if !strings.HasPrefix(ref, prefix) {
		return nil, fmt.Errorf("unsupported $ref %q", ref)
	}
	name := strings.TrimPrefix(ref, prefix)
	target, ok := doc.Components["schemas"][name].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("schema %q not found", name)
	}
	return target, nil
}

func schemaAllowedTypes(raw any) []string {
	switch typed := raw.(type) {
	case string:
		return []string{typed}
	case []any:
		out := make([]string, 0, len(typed))
		for _, item := range typed {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	default:
		return nil
	}
}

func jsonValueMatchesType(val any, want string) bool {
	switch want {
	case "null":
		return val == nil
	case "boolean":
		_, ok := val.(bool)
		return ok
	case "string":
		_, ok := val.(string)
		return ok
	case "array":
		_, ok := val.([]any)
		return ok
	case "object":
		_, ok := val.(map[string]any)
		return ok
	case "number":
		switch val.(type) {
		case json.Number, float64, int, int64:
			return true
		}
		return false
	case "integer":
		num, ok := val.(json.Number)
		if !ok {
			return false
		}
		_, err := num.Int64()
		return err == nil
	default:
		return false
	}
}

func toFloat64(raw any) (float64, bool) {
	switch v := raw.(type) {
	case int:
		return float64(v), true
	case int64:
		return float64(v), true
	case float64:
		return v, true
	case json.Number:
		f, err := v.Float64()
		return f, err == nil
	default:
		return 0, false
	}
}

func validateValueAgainstSchema(doc openAPIDoc, schema map[string]any, val any, path string) []string {
	resolved, err := resolveSchemaRef(doc, schema)
	if err != nil {
		return []string{fmt.Sprintf("%s: %v", path, err)}
	}
	schema = resolved

	// Handle oneOf combinator.
	if oneOfRaw, ok := schema["oneOf"].([]any); ok {
		matched := 0
		var branchErrs []string
		for _, item := range oneOfRaw {
			branch, ok := item.(map[string]any)
			if !ok {
				continue
			}
			errs := validateValueAgainstSchema(doc, branch, val, path)
			if len(errs) == 0 {
				matched++
			} else {
				branchErrs = append(branchErrs, strings.Join(errs, "; "))
			}
		}
		if matched == 0 {
			return []string{fmt.Sprintf("%s: value %v matched none of oneOf branches (%s)", path, val, strings.Join(branchErrs, " | "))}
		}
		return nil
	}

	// Validate type (including OpenAPI 3.1 type arrays like ["string", "null"]).
	if allowed := schemaAllowedTypes(schema["type"]); len(allowed) > 0 {
		ok := false
		for _, want := range allowed {
			if jsonValueMatchesType(val, want) {
				ok = true
				break
			}
		}
		if !ok {
			return []string{fmt.Sprintf("%s: value %T (%v) does not match allowed types %v", path, val, val, allowed)}
		}
	}

	if val == nil {
		return nil
	}

	// Validate const.
	if c, hasConst := schema["const"]; hasConst {
		if !reflect.DeepEqual(val, c) {
			return []string{fmt.Sprintf("%s: value %v does not equal const %v", path, val, c)}
		}
	}

	// Validate enum.
	if enumRaw, ok := schema["enum"].([]any); ok {
		found := false
		for _, e := range enumRaw {
			if fmt.Sprint(val) == fmt.Sprint(e) {
				found = true
				break
			}
		}
		if !found {
			return []string{fmt.Sprintf("%s: value %v not in enum %v", path, val, enumRaw)}
		}
	}

	var errs []string
	switch typed := val.(type) {
	case string:
		runeLen := utf8.RuneCountInString(typed)
		if minLen, ok := toFloat64(schema["minLength"]); ok && runeLen < int(minLen) {
			errs = append(errs, fmt.Sprintf("%s: string length %d < minLength %d", path, runeLen, int(minLen)))
		}
		if maxLen, ok := toFloat64(schema["maxLength"]); ok && runeLen > int(maxLen) {
			errs = append(errs, fmt.Sprintf("%s: string length %d > maxLength %d", path, runeLen, int(maxLen)))
		}
		if pat, ok := schema["pattern"].(string); ok && pat != "" {
			re, err := regexp.Compile(pat)
			if err != nil {
				errs = append(errs, fmt.Sprintf("%s: invalid schema regex %q: %v", path, pat, err))
			} else if !re.MatchString(typed) {
				errs = append(errs, fmt.Sprintf("%s: string %q does not match pattern %q", path, typed, pat))
			}
		}
		if format, ok := schema["format"].(string); ok && format == "date-time" {
			if _, err := time.Parse(time.RFC3339Nano, typed); err != nil {
				errs = append(errs, fmt.Sprintf("%s: string %q is not valid RFC 3339 date-time", path, typed))
			}
		}

	case json.Number:
		f, _ := typed.Float64()
		if minVal, ok := toFloat64(schema["minimum"]); ok && f < minVal {
			errs = append(errs, fmt.Sprintf("%s: number %v < minimum %v", path, typed, minVal))
		}
		if maxVal, ok := toFloat64(schema["maximum"]); ok && f > maxVal {
			errs = append(errs, fmt.Sprintf("%s: number %v > maximum %v", path, typed, maxVal))
		}

	case []any:
		if minItems, ok := toFloat64(schema["minItems"]); ok && len(typed) < int(minItems) {
			errs = append(errs, fmt.Sprintf("%s: array length %d < minItems %d", path, len(typed), int(minItems)))
		}
		if maxItems, ok := toFloat64(schema["maxItems"]); ok && len(typed) > int(maxItems) {
			errs = append(errs, fmt.Sprintf("%s: array length %d > maxItems %d", path, len(typed), int(maxItems)))
		}
		if itemSchema, ok := schema["items"].(map[string]any); ok {
			for i, item := range typed {
				errs = append(errs, validateValueAgainstSchema(doc, itemSchema, item, fmt.Sprintf("%s[%d]", path, i))...)
			}
		}

	case map[string]any:
		if reqRaw, ok := schema["required"].([]any); ok {
			for _, r := range reqRaw {
				field := r.(string)
				if _, exists := typed[field]; !exists {
					errs = append(errs, fmt.Sprintf("%s: missing required field %q", path, field))
				}
			}
		}
		props, _ := schema["properties"].(map[string]any)
		addPropsBool, hasAddPropsBool := schema["additionalProperties"].(bool)
		addPropsSchema, hasAddPropsSchema := schema["additionalProperties"].(map[string]any)

		for k, propVal := range typed {
			if propSchemaRaw, ok := props[k]; ok {
				if propSchema, ok := propSchemaRaw.(map[string]any); ok {
					errs = append(errs, validateValueAgainstSchema(doc, propSchema, propVal, path+"."+k)...)
				}
				continue
			}
			if hasAddPropsBool && !addPropsBool {
				errs = append(errs, fmt.Sprintf("%s: unexpected field %q disallowed by additionalProperties:false", path, k))
				continue
			}
			if hasAddPropsSchema {
				errs = append(errs, validateValueAgainstSchema(doc, addPropsSchema, propVal, path+"."+k)...)
			}
		}
	}
	return errs
}

func validateJSONMatchesCoreV1Schema(doc openAPIDoc, schemaName string, v any) []string {
	schema, ok := doc.Components["schemas"][schemaName].(map[string]any)
	if !ok {
		return []string{fmt.Sprintf("schema %q not found in core-v1.yaml", schemaName)}
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return []string{fmt.Sprintf("marshal %s: %v", schemaName, err)}
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var decoded any
	if err := dec.Decode(&decoded); err != nil {
		return []string{fmt.Sprintf("decode %s: %v", schemaName, err)}
	}
	return validateValueAgainstSchema(doc, schema, decoded, schemaName)
}

func assertJSONMatchesCoreV1Schema(t *testing.T, schemaName string, v any) {
	t.Helper()
	doc := loadCoreV1Doc(t)
	if errs := validateJSONMatchesCoreV1Schema(doc, schemaName, v); len(errs) > 0 {
		raw, _ := json.Marshal(v)
		t.Errorf("%s failed Core API v1 validation:\n  %s\n  json=%s", schemaName, strings.Join(errs, "\n  "), string(raw))
	}
}

func validateCoreV1ResponseHeaders(t *testing.T, path, method string, statusCode int, headers http.Header) []string {
	t.Helper()
	doc := loadCoreV1Doc(t)
	op := getOperation(t, doc, path, method)
	responses, _ := op["responses"].(map[string]any)
	respDef, ok := responses[strconv.Itoa(statusCode)].(map[string]any)
	if !ok {
		return []string{fmt.Sprintf("%s %s status %d not documented in core-v1.yaml", strings.ToUpper(method), path, statusCode)}
	}
	if ref, ok := respDef["$ref"].(string); ok {
		respDef = resolveComponentRef(t, doc, ref)
	}
	declaredHeaders, _ := respDef["headers"].(map[string]any)
	var errs []string
	if _, wantsReqID := declaredHeaders["X-Request-Id"]; wantsReqID {
		if strings.TrimSpace(headers.Get("X-Request-Id")) == "" {
			errs = append(errs, "missing required response header X-Request-Id")
		}
	}
	if _, wantsReplay := declaredHeaders["Idempotency-Replayed"]; wantsReplay {
		val := strings.TrimSpace(headers.Get("Idempotency-Replayed"))
		if val != "true" && val != "false" {
			errs = append(errs, fmt.Sprintf("Idempotency-Replayed header must be boolean string (true/false), got %q", val))
		}
	}
	return errs
}

func assertCoreV1ResponseHeaders(t *testing.T, path, method string, statusCode int, headers http.Header) {
	t.Helper()
	if errs := validateCoreV1ResponseHeaders(t, path, method, statusCode, headers); len(errs) > 0 {
		t.Errorf("%s %s (%d) header validation failed: %s", strings.ToUpper(method), path, statusCode, strings.Join(errs, "; "))
	}
}

func TestCoreV1P1AccountsEntitlementSchemaAndDecisionVersionShadow(t *testing.T) {
	t0 := time.Date(2026, 12, 23, 9, 0, 0, 0, time.UTC)
	quotaLimit := int64(5 * 1024 * 1024 * 1024)
	validUntil := t0.Add(30 * 24 * time.Hour)

	ledger := newEntitlementShadowLedger()

	// 1. Grant v1 (initial write with ExpectedMinVersion == 0 allowed when cur == 0)
	grant1, replayed, err := ledger.apply(shadowMutation{
		Op:             "grant",
		TenantID:       "tenant_01",
		ProductID:      "xconnect",
		Source:         "subscription",
		TargetStatus:   "active",
		AllowedActions: []string{"connect", "download"},
		Quotas: map[string]coreV1QuotaAllowance{
			"traffic": {Limit: &quotaLimit, Remaining: &quotaLimit, Unit: "bytes"},
		},
		ValidUntil:     &validUntil,
		IdempotencyKey: "idem-grant-1",
		Timestamp:      t0,
	})
	if err != nil || replayed || grant1.DecisionVersion != 1 {
		t.Fatalf("grant1 unexpected: res=%+v replayed=%v err=%v", grant1, replayed, err)
	}
	assertJSONMatchesCoreV1Schema(t, "EntitlementMutationResponse", grant1)

	// 2. Exact idempotent replay preserves decision_version=1 even with ExpectedMinVersion == 0
	grant1Replay, replayed, err := ledger.apply(shadowMutation{
		Op:             "grant",
		TenantID:       "tenant_01",
		ProductID:      "xconnect",
		Source:         "subscription",
		TargetStatus:   "active",
		AllowedActions: []string{"connect", "download"},
		Quotas: map[string]coreV1QuotaAllowance{
			"traffic": {Limit: &quotaLimit, Remaining: &quotaLimit, Unit: "bytes"},
		},
		ValidUntil:     &validUntil,
		IdempotencyKey: "idem-grant-1",
		Timestamp:      t0.Add(5 * time.Second),
	})
	if err != nil || !replayed || !reflect.DeepEqual(grant1, grant1Replay) {
		t.Fatalf("grant1 replay mismatch: res=%+v replayed=%v err=%v", grant1Replay, replayed, err)
	}

	// 3. Same idempotency key with different payload -> conflict
	_, _, err = ledger.apply(shadowMutation{
		Op:             "grant",
		TenantID:       "tenant_01",
		ProductID:      "xconnect",
		Source:         "subscription",
		TargetStatus:   "trialing",
		AllowedActions: []string{"connect"},
		Quotas:         map[string]coreV1QuotaAllowance{},
		IdempotencyKey: "idem-grant-1",
		Timestamp:      t0.Add(6 * time.Second),
	})
	if !errors.Is(err, errShadowIdempotencyDiff) {
		t.Fatalf("expected idempotency conflict, got %v", err)
	}

	// 4. Revoke advances decision_version to 2
	revoke2, replayed, err := ledger.apply(shadowMutation{
		Op:                 "revoke",
		TenantID:           "tenant_01",
		ProductID:          "xconnect",
		Source:             "system",
		TargetStatus:       "revoked",
		AllowedActions:     []string{},
		Quotas:             map[string]coreV1QuotaAllowance{},
		ExpectedMinVersion: 1,
		IdempotencyKey:     "idem-revoke-2",
		Timestamp:          t0.Add(1 * time.Minute),
	})
	if err != nil || replayed || revoke2.DecisionVersion != 2 || revoke2.Status != "revoked" {
		t.Fatalf("revoke2 unexpected: res=%+v replayed=%v err=%v", revoke2, replayed, err)
	}
	assertJSONMatchesCoreV1Schema(t, "EntitlementMutationResponse", revoke2)

	// 5. Late grant referencing stale version 1 cannot overwrite revocation v2
	_, _, err = ledger.apply(shadowMutation{
		Op:                 "grant",
		TenantID:           "tenant_01",
		ProductID:          "xconnect",
		Source:             "subscription",
		TargetStatus:       "active",
		AllowedActions:     []string{"connect"},
		Quotas:             map[string]coreV1QuotaAllowance{},
		ExpectedMinVersion: 1,
		IdempotencyKey:     "idem-late-grant-1",
		Timestamp:          t0.Add(2 * time.Minute),
	})
	if !errors.Is(err, errShadowStaleVersion) {
		t.Fatalf("expected stale version rejection for ExpectedMinVersion=1, got %v", err)
	}

	// 6. Late grant with NO precondition (ExpectedMinVersion == 0) MUST NOT overwrite revocation v2
	_, _, err = ledger.apply(shadowMutation{
		Op:                 "grant",
		TenantID:           "tenant_01",
		ProductID:          "xconnect",
		Source:             "subscription",
		TargetStatus:       "active",
		AllowedActions:     []string{"connect"},
		Quotas:             map[string]coreV1QuotaAllowance{},
		ExpectedMinVersion: 0,
		IdempotencyKey:     "idem-late-unpreconditioned-grant",
		Timestamp:          t0.Add(3 * time.Minute),
	})
	if !errors.Is(err, errShadowStaleVersion) {
		t.Fatalf("expected stale version rejection for un-preconditioned ExpectedMinVersion=0, got %v", err)
	}

	// Verify TenantEntitlementResponse shape
	snapshot := struct {
		TenantID        string                          `json:"tenant_id"`
		ProductID       *string                         `json:"product_id"`
		Status          string                          `json:"status"`
		AllowedActions  []string                        `json:"allowed_actions"`
		Quotas          map[string]coreV1QuotaAllowance `json:"quotas"`
		ValidUntil      *time.Time                      `json:"valid_until"`
		Source          string                          `json:"source"`
		DecisionVersion int64                           `json:"decision_version"`
		EvaluatedAt     time.Time                       `json:"evaluated_at"`
	}{
		TenantID:        revoke2.TenantID,
		ProductID:       &revoke2.ProductID,
		Status:          revoke2.Status,
		AllowedActions:  revoke2.AllowedActions,
		Quotas:          revoke2.Quotas,
		ValidUntil:      revoke2.ValidUntil,
		Source:          revoke2.Source,
		DecisionVersion: revoke2.DecisionVersion,
		EvaluatedAt:     revoke2.UpdatedAt,
	}
	assertJSONMatchesCoreV1Schema(t, "TenantEntitlementResponse", snapshot)
}

func TestCoreV1P1AccountsUsageAndAuditEventSchemaAndAuditDetails(t *testing.T) {
	now := time.Date(2026, 12, 23, 9, 10, 0, 0, time.UTC)

	usage := coreV1UsageEvent{
		EventID:    "evt_usage_01",
		TenantID:   "tenant_01",
		ProductID:  "xconnect",
		ActorID:    "acct_01",
		Source:     "billing-service",
		Unit:       "bytes",
		Quantity:   1048576,
		OccurredAt: now,
		RequestID:  "req_01",
		Dimensions: map[string]string{"pool": "public"},
	}
	assertJSONMatchesCoreV1Schema(t, "UsageEvent", usage)

	details := auditDetails("acct_01", "shadow verification grant", map[string]any{"status": "inactive"}, map[string]any{"status": "active"})
	if details["target_uuid"] != "acct_01" || details["reason"] != "shadow verification grant" {
		t.Fatalf("unexpected auditDetails output: %+v", details)
	}

	audit := coreV1AuditEvent{
		EventID:    "evt_audit_01",
		TenantID:   "tenant_01",
		ProductID:  "xconnect",
		ActorID:    "admin_01",
		Source:     "accounts",
		Action:     "entitlement.grant",
		TargetID:   details["target_uuid"].(string),
		Reason:     details["reason"].(string),
		OccurredAt: now,
		RequestID:  "req_02",
		Before:     details["before"].(map[string]any),
		After:      details["after"].(map[string]any),
	}
	assertJSONMatchesCoreV1Schema(t, "AuditEventCreateRequest", audit)
	assertJSONMatchesCoreV1Schema(t, "AuditEvent", audit)
}

func TestCoreV1P1ExtendedSchemasAndPartialFailure(t *testing.T) {
	now := time.Date(2026, 12, 23, 9, 15, 0, 0, time.UTC)
	limit := int64(100)
	rem := int64(42)

	assertJSONMatchesCoreV1Schema(t, "EntitlementCheckRequest", map[string]any{
		"product_id":         "xconnect",
		"action":             "connect",
		"quota_key":          "traffic",
		"requested_quantity": 10,
	})
	assertJSONMatchesCoreV1Schema(t, "EntitlementCheckResponse", map[string]any{
		"allowed":          true,
		"reason_code":      "allowed",
		"tenant_id":        "tenant_01",
		"product_id":       "xconnect",
		"action":           "connect",
		"status":           "active",
		"allowed_actions":  []string{"connect"},
		"quotas":           map[string]any{"traffic": map[string]any{"limit": limit, "remaining": rem, "unit": "bytes"}},
		"valid_until":      now.Add(24 * time.Hour),
		"source":           "subscription",
		"decision_version": 1,
	})
	assertJSONMatchesCoreV1Schema(t, "EntitlementGrantRequest", map[string]any{
		"tenant_id":                     "tenant_01",
		"product_id":                    "xconnect",
		"source":                        "subscription",
		"status":                        "active",
		"allowed_actions":               []string{"connect"},
		"quotas":                        map[string]any{"traffic": map[string]any{"limit": limit, "remaining": rem, "unit": "bytes"}},
		"expected_min_decision_version": 0,
		"actor_id":                      "admin_01",
		"reason":                        "initial grant",
		"request_id":                    "req_grant_01",
	})
	assertJSONMatchesCoreV1Schema(t, "EntitlementRevocationRequest", map[string]any{
		"tenant_id":                     "tenant_01",
		"product_id":                    "xconnect",
		"source":                        "system",
		"target_status":                 "revoked",
		"expected_min_decision_version": 1,
		"effective_at":                  now,
		"actor_id":                      "system",
		"reason":                        "refund",
		"request_id":                    "req_rev_01",
	})
	assertJSONMatchesCoreV1Schema(t, "UsageEventBatchRequest", map[string]any{
		"events": []any{
			map[string]any{
				"event_id":    "evt_1",
				"tenant_id":   "tenant_01",
				"product_id":  "xconnect",
				"actor_id":    "acct_01",
				"source":      "gateway",
				"unit":        "bytes",
				"quantity":    128,
				"occurred_at": now,
				"request_id":  "req_u1",
			},
		},
	})
	// 207 partial failure response with ErrorDetail
	assertJSONMatchesCoreV1Schema(t, "UsageEventBatchResponse", map[string]any{
		"accepted_count":  1,
		"duplicate_count": 1,
		"rejected_count":  1,
		"results": []any{
			map[string]any{"event_id": "evt_1", "status": "accepted"},
			map[string]any{"event_id": "evt_2", "status": "duplicate", "error": nil},
			map[string]any{
				"event_id": "evt_3",
				"status":   "rejected",
				"error": map[string]any{
					"code":       "invalid_quantity",
					"message":    "quantity must be >= 0",
					"retryable":  false,
					"request_id": "req_batch_207",
					"details":    map[string]any{},
				},
			},
		},
	})
	assertJSONMatchesCoreV1Schema(t, "AuditEventWriteResponse", map[string]any{
		"event_id":    "evt_audit_01",
		"tenant_id":   "tenant_01",
		"status":      "recorded",
		"recorded_at": now,
	})
	cursor := "MTIzNDU2Nzg5fHV1aWQ"
	assertJSONMatchesCoreV1Schema(t, "AuditEventListResponse", map[string]any{
		"items": []any{
			map[string]any{
				"event_id":    "evt_audit_01",
				"tenant_id":   "tenant_01",
				"product_id":  "xconnect",
				"actor_id":    "admin_01",
				"source":      "accounts",
				"occurred_at": now,
				"request_id":  "req_02",
			},
		},
		"next_cursor": cursor,
		"has_more":    true,
	})
	// 409 Conflict ErrorEnvelope / ErrorDetail
	assertJSONMatchesCoreV1Schema(t, "ErrorEnvelope", map[string]any{
		"error": map[string]any{
			"code":       "idempotency_conflict",
			"message":    "Idempotency-Key reused with different payload digest",
			"retryable":  false,
			"request_id": "req_conflict_01",
			"details":    map[string]any{"idempotency_key": "idem-key-01"},
		},
	})
}

func TestCoreV1P1ValidatorNegativeCasesAndHeaders(t *testing.T) {
	doc := loadCoreV1Doc(t)
	now := time.Date(2026, 12, 23, 9, 20, 0, 0, time.UTC)

	negCases := []struct {
		name       string
		schema     string
		payload    any
		wantSubstr string
	}{
		{
			name:   "disallowed additional property",
			schema: "ErrorEnvelope",
			payload: map[string]any{
				"error": map[string]any{
					"code": "x", "message": "m", "retryable": false, "request_id": "r", "details": map[string]any{},
				},
				"extra": true,
			},
			wantSubstr: "additionalProperties:false",
		},
		{
			name:   "nested QuotaAllowance missing required unit",
			schema: "EntitlementMutationResponse",
			payload: map[string]any{
				"tenant_id":        "tenant_01",
				"product_id":       "xconnect",
				"status":           "active",
				"allowed_actions":  []string{"connect"},
				"quotas":           map[string]any{"traffic": map[string]any{"limit": 10}},
				"valid_until":      now,
				"source":           "subscription",
				"decision_version": 1,
				"updated_at":       now,
			},
			wantSubstr: `missing required field "unit"`,
		},
		{
			name:   "nested QuotaAllowance negative limit violates minimum",
			schema: "QuotaAllowance",
			payload: map[string]any{
				"unit":  "bytes",
				"limit": -5,
			},
			wantSubstr: "< minimum",
		},
		{
			name:   "bad product_id pattern",
			schema: "EntitlementCheckRequest",
			payload: map[string]any{
				"product_id": "INVALID UPPERCASE!",
				"action":     "connect",
			},
			wantSubstr: "does not match pattern",
		},
		{
			name:   "invalid enum status",
			schema: "EntitlementCheckResponse",
			payload: map[string]any{
				"allowed":          true,
				"reason_code":      "not_a_real_reason",
				"tenant_id":        "tenant_01",
				"product_id":       "xconnect",
				"action":           "connect",
				"status":           "active",
				"allowed_actions":  []string{},
				"quotas":           map[string]any{},
				"valid_until":      nil,
				"source":           "subscription",
				"decision_version": 1,
			},
			wantSubstr: "not in enum",
		},
		{
			name:   "decision_version below minimum 1",
			schema: "TenantEntitlementResponse",
			payload: map[string]any{
				"tenant_id":        "tenant_01",
				"product_id":       "xconnect",
				"status":           "active",
				"allowed_actions":  []string{},
				"quotas":           map[string]any{},
				"valid_until":      nil,
				"source":           "subscription",
				"decision_version": 0,
			},
			wantSubstr: "< minimum",
		},
		{
			name:   "empty action violates minLength",
			schema: "EntitlementCheckRequest",
			payload: map[string]any{
				"product_id": "xconnect",
				"action":     "",
			},
			wantSubstr: "< minLength",
		},
		{
			name:   "overlong reason violates maxLength",
			schema: "EntitlementGrantRequest",
			payload: map[string]any{
				"tenant_id":       "tenant_01",
				"product_id":      "xconnect",
				"source":          "subscription",
				"allowed_actions": []string{"connect"},
				"actor_id":        "admin_01",
				"reason":          strings.Repeat("x", 501),
				"request_id":      "req_01",
			},
			wantSubstr: "> maxLength",
		},
		{
			name:   "wrong JSON type on retryable",
			schema: "ErrorDetail",
			payload: map[string]any{
				"code":       "err",
				"message":    "bad",
				"retryable":  "false",
				"request_id": "req_01",
				"details":    map[string]any{},
			},
			wantSubstr: "does not match allowed types",
		},
	}

	for _, tc := range negCases {
		t.Run(tc.name, func(t *testing.T) {
			errs := validateJSONMatchesCoreV1Schema(doc, tc.schema, tc.payload)
			if len(errs) == 0 {
				t.Fatalf("expected validation error containing %q, got none", tc.wantSubstr)
			}
			joined := strings.Join(errs, "; ")
			if !strings.Contains(joined, tc.wantSubstr) {
				t.Fatalf("expected error containing %q, got %q", tc.wantSubstr, joined)
			}
		})
	}

	// Response header negative checks.
	missingHeaders := http.Header{}
	if errs := validateCoreV1ResponseHeaders(t, "/v1/internal/entitlements/grants", "post", 200, missingHeaders); len(errs) != 2 {
		t.Fatalf("expected 2 missing header errors (X-Request-Id + Idempotency-Replayed), got %v", errs)
	}
	badReplay := http.Header{
		"X-Request-Id":         []string{"req_123"},
		"Idempotency-Replayed": []string{"maybe"},
	}
	if errs := validateCoreV1ResponseHeaders(t, "/v1/internal/entitlements/grants", "post", 200, badReplay); len(errs) != 1 || !strings.Contains(errs[0], "Idempotency-Replayed") {
		t.Fatalf("expected Idempotency-Replayed header error, got %v", errs)
	}
}
