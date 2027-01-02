package ofrep

import "context"

// BackendID identifies a pluggable feature-flag evaluation backend.
type BackendID string

const (
	BackendSelfHosted BackendID = "selfhosted"
	BackendCloudflare BackendID = "cloudflare"
	BackendGuance     BackendID = "guance"
)

// Reason constants align with OFREP v1 / OpenFeature evaluation reasons.
const (
	ReasonStatic         = "STATIC"
	ReasonDefault        = "DEFAULT"
	ReasonTargetingMatch = "TARGETING_MATCH"
	ReasonSplit          = "SPLIT"
	ReasonDisabled       = "DISABLED"
	ReasonCached         = "CACHED"
	ReasonError          = "ERROR"
)

// ErrorCode constants align with OFREP v1 error responses.
const (
	ErrorCodeFlagNotFound     = "FLAG_NOT_FOUND"
	ErrorCodeTypeMismatch     = "TYPE_MISMATCH"
	ErrorCodeInvalidContext   = "INVALID_CONTEXT"
	ErrorCodeProviderNotReady = "PROVIDER_NOT_READY"
	ErrorCodeGeneral          = "GENERAL"
)

// TrustedContext holds server-verified identity merged with allowlisted
// non-sensitive client attributes. Untrusted callers cannot forge UserID,
// TenantID, Role, Plan, or IsInternal.
type TrustedContext struct {
	TargetingKey  string            `json:"targetingKey"`
	Authenticated bool              `json:"authenticated"`
	UserID        string            `json:"userId,omitempty"`
	TenantID      string            `json:"tenantId,omitempty"`
	Email         string            `json:"email,omitempty"`
	EmailDomain   string            `json:"email_domain,omitempty"`
	Role          string            `json:"role"`
	Plan          string            `json:"plan,omitempty"`
	IsInternal    bool              `json:"isInternal"`
	Environment   string            `json:"environment"`
	ClientAttrs   map[string]string `json:"clientAttrs,omitempty"`
}

// EvaluationResult is the canonical OFREP v1 flag evaluation result.
type EvaluationResult struct {
	Key       string         `json:"key"`
	Value     any            `json:"value"`
	Variant   string         `json:"variant,omitempty"`
	Reason    string         `json:"reason"`
	ErrorCode string         `json:"errorCode,omitempty"`
	Metadata  map[string]any `json:"metadata,omitempty"`
}

// BulkEvaluationResult wraps a batch evaluation result and optional backend revision.
type BulkEvaluationResult struct {
	Flags           []EvaluationResult
	BackendRevision string
}

// BackendHealth describes backend liveness without exposing tokens or internal URLs.
type BackendHealth struct {
	Backend   BackendID `json:"backend"`
	Healthy   bool      `json:"healthy"`
	LatencyMs int64     `json:"latencyMs"`
	Revision  string    `json:"revision,omitempty"`
	Message   string    `json:"message,omitempty"`
}

// FlagBackendAdapter is implemented by every pluggable feature-flag backend.
type FlagBackendAdapter interface {
	ID() BackendID
	EvaluateFlag(ctx context.Context, entry FlagDefinition, tc TrustedContext) (EvaluationResult, error)
	EvaluateAllPublicFlags(ctx context.Context, entries []FlagDefinition, tc TrustedContext) (BulkEvaluationResult, error)
	HealthCheck(ctx context.Context) BackendHealth
}

// Identity describes the verified caller identity resolved by the host HTTP service.
type Identity struct {
	Authenticated bool
	UserID        string
	TenantID      string
	Role          string // "admin" | "operator" | "tenant" | "anonymous"
	Plan          string
	IsInternal    bool
}
