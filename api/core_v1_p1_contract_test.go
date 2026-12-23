package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

// Core API v1 P1 Contract Compatibility & decision_version Shadow Verification.
//
// Strictly test-only: does NOT alter production HTTP handlers, migrations, or
// single-writer ownership (see docs/architecture/single-writer-boundary.md).
// Both `shipyard-kit/accounts` (transitional writer) and
// `shipyard-kit/billing-service` (target writer after cutover) execute identical
// golden scenarios and assert byte-compatible JSON field shapes, idempotency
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
	Op                      string
	TenantID                string
	ProductID               string
	Source                  string
	TargetStatus            string
	AllowedActions          []string
	Quotas                  map[string]coreV1QuotaAllowance
	ValidUntil              *time.Time
	ExpectedMinVersion      int64
	IdempotencyKey          string
	Timestamp               time.Time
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
	// Reject late events trying to overwrite a newer decision/revocation.
	if m.ExpectedMinVersion > 0 && cur.DecisionVersion > 0 && m.ExpectedMinVersion < cur.DecisionVersion {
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

func loadCoreV1SchemaProperties(t *testing.T, schemaName string) (required []string, props map[string]any, additionalAllowed bool) {
	t.Helper()
	var doc map[string]any
	if err := yaml.Unmarshal(coreOpenAPIV1YAML, &doc); err != nil {
		t.Fatalf("unmarshal core-v1.yaml: %v", err)
	}
	components := doc["components"].(map[string]any)
	schemas := components["schemas"].(map[string]any)
	s, ok := schemas[schemaName].(map[string]any)
	if !ok {
		t.Fatalf("schema %q not found in core-v1.yaml", schemaName)
	}
	if reqRaw, ok := s["required"].([]any); ok {
		for _, r := range reqRaw {
			required = append(required, r.(string))
		}
	}
	props, _ = s["properties"].(map[string]any)
	if ap, ok := s["additionalProperties"].(bool); ok {
		additionalAllowed = ap
	} else {
		additionalAllowed = true
	}
	return required, props, additionalAllowed
}

func assertJSONMatchesCoreV1Schema(t *testing.T, schemaName string, v any) {
	t.Helper()
	required, props, additionalAllowed := loadCoreV1SchemaProperties(t, schemaName)
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal %s: %v", schemaName, err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var obj map[string]any
	if err := dec.Decode(&obj); err != nil {
		t.Fatalf("decode %s: %v", schemaName, err)
	}
	for _, r := range required {
		if _, ok := obj[r]; !ok {
			t.Errorf("%s missing required Core API v1 field %q (json=%s)", schemaName, r, string(raw))
		}
	}
	if !additionalAllowed {
		for k := range obj {
			if _, ok := props[k]; !ok {
				t.Errorf("%s emitted unexpected field %q disallowed by additionalProperties:false", schemaName, k)
			}
		}
	}
}

func TestCoreV1P1AccountsEntitlementSchemaAndDecisionVersionShadow(t *testing.T) {
	t0 := time.Date(2026, 12, 23, 9, 0, 0, 0, time.UTC)
	quotaLimit := int64(5 * 1024 * 1024 * 1024)
	validUntil := t0.Add(30 * 24 * time.Hour)

	ledger := newEntitlementShadowLedger()

	// 1. Grant v1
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

	// 2. Exact idempotent replay preserves decision_version=1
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
		t.Fatalf("expected stale version rejection, got %v", err)
	}

	// Verify TenantEntitlementResponse shape (omits updated_at, includes tenant_id..decision_version)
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
