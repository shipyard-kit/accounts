package store

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	CoreAuditDefaultLimit = 50
	CoreAuditMaxLimit     = 200
)

var (
	ErrCoreEntitlementNotFound  = errors.New("core entitlement not found")
	ErrCoreStaleDecisionVersion = errors.New("stale decision_version")
	ErrCoreIdempotencyConflict  = errors.New("idempotency key reused with different payload digest")
	ErrCoreInvalidCursor        = errors.New("invalid pagination cursor")
)

// CoreQuotaAllowance mirrors components.schemas.QuotaAllowance in api/openapi/core-v1.yaml.
type CoreQuotaAllowance struct {
	Limit     *int64     `json:"limit"`
	Remaining *int64     `json:"remaining,omitempty"`
	Unit      string     `json:"unit"`
	ResetAt   *time.Time `json:"reset_at,omitempty"`
}

// CoreEntitlementDecision mirrors components.schemas.EntitlementMutationResponse
// and backs TenantEntitlementResponse reads.
type CoreEntitlementDecision struct {
	TenantID        string                        `json:"tenant_id"`
	ProductID       string                        `json:"product_id"`
	Status          string                        `json:"status"`
	AllowedActions  []string                      `json:"allowed_actions"`
	Quotas          map[string]CoreQuotaAllowance `json:"quotas"`
	ValidUntil      *time.Time                    `json:"valid_until"`
	Source          string                        `json:"source"`
	DecisionVersion int64                         `json:"decision_version"`
	UpdatedAt       time.Time                     `json:"updated_at"`
}

// CoreEntitlementMutationRequest describes an atomic grant or revocation mutation.
type CoreEntitlementMutationRequest struct {
	Operation                  string
	IdempotencyKey             string
	PayloadDigest              string
	TenantID                   string
	ProductID                  string
	Source                     string
	Status                     string
	AllowedActions             []string
	Quotas                     map[string]CoreQuotaAllowance
	ValidUntil                 *time.Time
	ExpectedMinDecisionVersion int64
	ActorID                    string
	Reason                     string
	RequestID                  string
	AuditAction                string
	EffectiveAt                time.Time
}

// CoreUsageEvent mirrors components.schemas.UsageEvent in core-v1.yaml.
type CoreUsageEvent struct {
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

// CoreErrorDetail mirrors components.schemas.ErrorDetail in core-v1.yaml.
type CoreErrorDetail struct {
	Code      string         `json:"code"`
	Message   string         `json:"message"`
	Retryable bool           `json:"retryable"`
	RequestID string         `json:"request_id"`
	Details   map[string]any `json:"details"`
}

// CoreUsageEventItemResult mirrors components.schemas.UsageEventItemResult.
type CoreUsageEventItemResult struct {
	EventID string           `json:"event_id"`
	Status  string           `json:"status"`
	Error   *CoreErrorDetail `json:"error,omitempty"`
}

// CoreUsageBatchResult mirrors components.schemas.UsageEventBatchResponse.
type CoreUsageBatchResult struct {
	AcceptedCount  int                        `json:"accepted_count"`
	DuplicateCount int                        `json:"duplicate_count"`
	RejectedCount  int                        `json:"rejected_count"`
	Results        []CoreUsageEventItemResult `json:"results"`
	StatusCode     int                        `json:"-"`
}

// CoreAuditEvent mirrors components.schemas.AuditEvent in core-v1.yaml.
type CoreAuditEvent struct {
	EventID    string         `json:"event_id"`
	TenantID   string         `json:"tenant_id"`
	ProductID  string         `json:"product_id"`
	ActorID    string         `json:"actor_id"`
	Source     string         `json:"source"`
	Action     string         `json:"action,omitempty"`
	TargetID   string         `json:"target_id,omitempty"`
	Reason     string         `json:"reason,omitempty"`
	OccurredAt time.Time      `json:"occurred_at"`
	RecordedAt time.Time      `json:"recorded_at"`
	RequestID  string         `json:"request_id"`
	Before     map[string]any `json:"before,omitempty"`
	After      map[string]any `json:"after,omitempty"`
	Metadata   map[string]any `json:"metadata,omitempty"`
}

// CoreAuditWriteResult mirrors components.schemas.AuditEventWriteResponse.
type CoreAuditWriteResult struct {
	EventID    string    `json:"event_id"`
	TenantID   string    `json:"tenant_id"`
	Status     string    `json:"status"`
	RecordedAt time.Time `json:"recorded_at"`
}

// CoreAuditListFilter filters tenant-scoped cursor-paginated audit trails.
type CoreAuditListFilter struct {
	TenantID     string
	ProductID    string
	ActorID      string
	ActionPrefix string
	From         *time.Time
	To           *time.Time
	Cursor       string
	Limit        int
}

// CoreAuditListResult mirrors components.schemas.AuditEventListResponse.
type CoreAuditListResult struct {
	Items      []CoreAuditEvent `json:"items"`
	NextCursor *string          `json:"next_cursor"`
	HasMore    bool             `json:"has_more"`
}

// CoreIdempotencyRecord represents one persisted row in core_idempotency_keys.
type CoreIdempotencyRecord struct {
	TenantID       string
	Operation      string
	IdempotencyKey string
	PayloadDigest  string
	StatusCode     int
	ResponseBody   json.RawMessage
	CreatedAt      time.Time
}

// CoreV1Store is optionally implemented by stores backing Core API v1 durable
// entitlements, idempotency replay keys, usage event deduplication, and
// cursor-paginated audit events.
type CoreV1Store interface {
	GetCoreEntitlement(ctx context.Context, tenantID, productID string) (*CoreEntitlementDecision, error)
	MutateCoreEntitlement(ctx context.Context, req CoreEntitlementMutationRequest) (*CoreEntitlementDecision, bool, error)
	IngestCoreUsageEvents(ctx context.Context, idempotencyKey, payloadDigest string, requestID string, events []CoreUsageEvent) (*CoreUsageBatchResult, bool, error)
	RecordCoreAuditEvent(ctx context.Context, idempotencyKey, payloadDigest string, event *CoreAuditEvent) (*CoreAuditWriteResult, bool, error)
	ListCoreAuditEvents(ctx context.Context, filter CoreAuditListFilter) (*CoreAuditListResult, error)
	GetCoreIdempotencyKey(ctx context.Context, tenantID, operation, key string) (*CoreIdempotencyRecord, error)
}

func cloneCoreEntitlement(in *CoreEntitlementDecision) *CoreEntitlementDecision {
	if in == nil {
		return nil
	}
	out := *in
	if in.AllowedActions != nil {
		out.AllowedActions = append([]string(nil), in.AllowedActions...)
	} else {
		out.AllowedActions = []string{}
	}
	out.Quotas = make(map[string]CoreQuotaAllowance, len(in.Quotas))
	for k, q := range in.Quotas {
		qc := q
		if q.Limit != nil {
			v := *q.Limit
			qc.Limit = &v
		}
		if q.Remaining != nil {
			v := *q.Remaining
			qc.Remaining = &v
		}
		if q.ResetAt != nil {
			v := q.ResetAt.UTC()
			qc.ResetAt = &v
		}
		out.Quotas[k] = qc
	}
	if in.ValidUntil != nil {
		v := in.ValidUntil.UTC()
		out.ValidUntil = &v
	}
	out.UpdatedAt = in.UpdatedAt.UTC()
	return &out
}

func cloneMapAny(in map[string]any) map[string]any {
	if in == nil {
		return nil
	}
	out := make(map[string]any, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func coreUsageBatchTenantScope(events []CoreUsageEvent) string {
	seen := make(map[string]struct{})
	var tenants []string
	for _, ev := range events {
		t := strings.TrimSpace(ev.TenantID)
		if t == "" {
			continue
		}
		if _, ok := seen[t]; !ok {
			seen[t] = struct{}{}
			tenants = append(tenants, t)
		}
	}
	if len(tenants) == 1 {
		return tenants[0]
	}
	if len(tenants) == 0 {
		return "_batch:empty"
	}
	sort.Strings(tenants)
	sum := sha256.Sum256([]byte(strings.Join(tenants, "|")))
	return "_batch:" + hex.EncodeToString(sum[:8])
}

func encodeCoreAuditCursor(ts time.Time, id string) string {
	raw := strconv.FormatInt(ts.UTC().UnixNano(), 10) + "|" + id
	return base64.RawURLEncoding.EncodeToString([]byte(raw))
}

func decodeCoreAuditCursor(cursor string) (time.Time, string, error) {
	trimmed := strings.TrimSpace(cursor)
	if trimmed == "" {
		return time.Time{}, "", nil
	}
	decoded, err := base64.RawURLEncoding.DecodeString(trimmed)
	if err != nil {
		return time.Time{}, "", fmt.Errorf("%w: invalid base64 encoding", ErrCoreInvalidCursor)
	}
	parts := strings.SplitN(string(decoded), "|", 2)
	if len(parts) != 2 || strings.TrimSpace(parts[1]) == "" {
		return time.Time{}, "", fmt.Errorf("%w: malformed cursor payload", ErrCoreInvalidCursor)
	}
	nanos, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil {
		return time.Time{}, "", fmt.Errorf("%w: invalid cursor timestamp", ErrCoreInvalidCursor)
	}
	return time.Unix(0, nanos).UTC(), parts[1], nil
}

var coreProductIDRegexp = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

func validateCoreUsageEventItem(ev CoreUsageEvent, requestID string) *CoreErrorDetail {
	if strings.TrimSpace(ev.EventID) == "" || len(ev.EventID) > 128 {
		return &CoreErrorDetail{Code: "invalid_event_id", Message: "event_id must be between 1 and 128 characters", Retryable: false, RequestID: requestID, Details: map[string]any{}}
	}
	if strings.TrimSpace(ev.TenantID) == "" || len(ev.TenantID) > 128 {
		return &CoreErrorDetail{Code: "invalid_tenant_id", Message: "tenant_id must be between 1 and 128 characters", Retryable: false, RequestID: requestID, Details: map[string]any{}}
	}
	if !coreProductIDRegexp.MatchString(ev.ProductID) {
		return &CoreErrorDetail{Code: "invalid_product_id", Message: "product_id does not match required pattern", Retryable: false, RequestID: requestID, Details: map[string]any{}}
	}
	if strings.TrimSpace(ev.ActorID) == "" || len(ev.ActorID) > 128 {
		return &CoreErrorDetail{Code: "invalid_actor_id", Message: "actor_id is required", Retryable: false, RequestID: requestID, Details: map[string]any{}}
	}
	if strings.TrimSpace(ev.Source) == "" || len(ev.Source) > 128 {
		return &CoreErrorDetail{Code: "invalid_source", Message: "source is required", Retryable: false, RequestID: requestID, Details: map[string]any{}}
	}
	if strings.TrimSpace(ev.Unit) == "" || len(ev.Unit) > 64 {
		return &CoreErrorDetail{Code: "invalid_unit", Message: "unit is required", Retryable: false, RequestID: requestID, Details: map[string]any{}}
	}
	if ev.Quantity < 0 {
		return &CoreErrorDetail{Code: "invalid_quantity", Message: "quantity must be >= 0", Retryable: false, RequestID: requestID, Details: map[string]any{}}
	}
	if ev.OccurredAt.IsZero() {
		return &CoreErrorDetail{Code: "invalid_occurred_at", Message: "occurred_at is required", Retryable: false, RequestID: requestID, Details: map[string]any{}}
	}
	if strings.TrimSpace(ev.RequestID) == "" || len(ev.RequestID) > 128 {
		return &CoreErrorDetail{Code: "invalid_request_id", Message: "request_id is required", Retryable: false, RequestID: requestID, Details: map[string]any{}}
	}
	return nil
}

func auditLogToCoreEvent(entry *AuditLog) CoreAuditEvent {
	occurred := entry.CreatedAt.UTC()
	if entry.OccurredAt != nil && !entry.OccurredAt.IsZero() {
		occurred = entry.OccurredAt.UTC()
	}
	ev := CoreAuditEvent{
		EventID:    entry.EventID,
		TenantID:   entry.TenantID,
		ProductID:  entry.ProductID,
		ActorID:    entry.ActorID,
		Source:     entry.Source,
		Action:     entry.Action,
		OccurredAt: occurred,
		RecordedAt: entry.CreatedAt.UTC(),
		RequestID:  entry.RequestID,
	}
	if ev.ActorID == "" {
		ev.ActorID = entry.ActorUUID
	}
	if ev.EventID == "" {
		ev.EventID = entry.UUID
	}
	if entry.Details != nil {
		if target, ok := entry.Details["target_id"].(string); ok && target != "" {
			ev.TargetID = target
		} else if target, ok := entry.Details["target_uuid"].(string); ok && target != "" {
			ev.TargetID = target
		}
		if reason, ok := entry.Details["reason"].(string); ok && reason != "" {
			ev.Reason = reason
		}
		if before, ok := entry.Details["before"].(map[string]any); ok {
			ev.Before = cloneMapAny(before)
		}
		if after, ok := entry.Details["after"].(map[string]any); ok {
			ev.After = cloneMapAny(after)
		}
		if meta, ok := entry.Details["metadata"].(map[string]any); ok {
			ev.Metadata = cloneMapAny(meta)
		}
	}
	return ev
}
