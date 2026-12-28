package ofrep

import (
	"context"
	"log/slog"
	"os"
	"strconv"
	"strings"
	"time"
)

// DefaultUpstreamTimeout is the hard fail-safe ceiling for backend evaluation calls.
const DefaultUpstreamTimeout = 450 * time.Millisecond

// ResolveUpstreamTimeoutFromEnv parses FLAG_UPSTREAM_TIMEOUT_MS in milliseconds.
// Returns 0 when unset or invalid so NewStaticRouter falls back to schema/default timeout.
func ResolveUpstreamTimeoutFromEnv() time.Duration {
	raw := strings.TrimSpace(os.Getenv("FLAG_UPSTREAM_TIMEOUT_MS"))
	if raw == "" {
		return 0
	}
	ms, err := strconv.Atoi(raw)
	if err != nil || ms <= 0 {
		return 0
	}
	return time.Duration(ms) * time.Millisecond
}

// StaticRouter deterministically routes each flag evaluation to exactly one
// configured backend with NO implicit multi-backend cascade. Failures or
// timeouts return schema defaultValue with reason="ERROR".
type StaticRouter struct {
	schema             *Schema
	defaultBackend     BackendID
	usePrefixOverrides bool
	timeout            time.Duration
	adapters           map[BackendID]FlagBackendAdapter
	observer           Observer
}

// RouterConfig configures StaticRouter.
type RouterConfig struct {
	Schema             *Schema
	DefaultBackend     BackendID
	UsePrefixOverrides bool
	Timeout            time.Duration
	Adapters           map[BackendID]FlagBackendAdapter
	Observer           Observer
}

// NewStaticRouter creates a StaticRouter.
func NewStaticRouter(cfg RouterConfig) *StaticRouter {
	backend := cfg.DefaultBackend
	if !isValidBackendID(backend) && cfg.Schema != nil {
		backend = cfg.Schema.Routing.DefaultBackend
	}
	if !isValidBackendID(backend) {
		backend = BackendSelfHosted
	}
	timeout := cfg.Timeout
	if timeout <= 0 && cfg.Schema != nil && cfg.Schema.Routing.UpstreamTimeoutMs > 0 {
		timeout = time.Duration(cfg.Schema.Routing.UpstreamTimeoutMs) * time.Millisecond
	}
	if timeout <= 0 {
		timeout = DefaultUpstreamTimeout
	}
	adapters := make(map[BackendID]FlagBackendAdapter, len(cfg.Adapters))
	for k, v := range cfg.Adapters {
		adapters[k] = v
	}
	return &StaticRouter{
		schema:             cfg.Schema,
		defaultBackend:     backend,
		usePrefixOverrides: cfg.UsePrefixOverrides,
		timeout:            timeout,
		adapters:           adapters,
		observer:           cfg.Observer,
	}
}

// ResolveBackend returns the single backend selected for flagKey.
func (r *StaticRouter) ResolveBackend(flagKey string) BackendID {
	if r.usePrefixOverrides && r.schema != nil {
		for prefix, backend := range r.schema.Routing.PrefixOverrides {
			if strings.HasPrefix(flagKey, prefix) && isValidBackendID(backend) {
				return backend
			}
		}
	}
	return r.defaultBackend
}

// EvaluateFlag evaluates one public flag through its statically routed backend
// with a hard timeout fail-safe. When fallback occurs, fallbackReason contains
// the sanitized upstream error description.
func (r *StaticRouter) EvaluateFlag(ctx context.Context, entry FlagDefinition, tc TrustedContext) (EvaluationResult, BackendID, string) {
	backendID := r.ResolveBackend(entry.Key)
	adapter, ok := r.adapters[backendID]
	if !ok {
		reason := "adapter not registered"
		slog.WarnContext(ctx, "ofrep_upstream_fallback", "backend", string(backendID), "flag", entry.Key, "err", reason)
		return failSafeResult(entry), backendID, reason
	}

	callCtx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()

	res, err := adapter.EvaluateFlag(callCtx, entry, tc)
	if err != nil {
		reason := err.Error()
		slog.WarnContext(ctx, "ofrep_upstream_fallback", "backend", string(backendID), "flag", entry.Key, "err", reason)
		return failSafeResult(entry), backendID, reason
	}
	return res, backendID, ""
}

// EvaluateAllPublicFlags groups public flags by statically routed backend and
// evaluates each group with a hard timeout fail-safe (zero cross-backend fallback).
// When any backend falls back, fallbackReason contains the sanitized upstream error.
func (r *StaticRouter) EvaluateAllPublicFlags(ctx context.Context, entries []FlagDefinition, tc TrustedContext) ([]EvaluationResult, string) {
	groups := make(map[BackendID][]FlagDefinition)
	order := make([]BackendID, 0, 3)
	for _, entry := range entries {
		bid := r.ResolveBackend(entry.Key)
		if _, seen := groups[bid]; !seen {
			order = append(order, bid)
		}
		groups[bid] = append(groups[bid], entry)
	}

	byKey := make(map[string]EvaluationResult, len(entries))
	fallbackReason := ""

	for _, bid := range order {
		groupEntries := groups[bid]
		adapter, ok := r.adapters[bid]
		if !ok {
			reason := "adapter not registered"
			if fallbackReason == "" {
				fallbackReason = reason
			}
			slog.WarnContext(ctx, "ofrep_upstream_fallback", "backend", string(bid), "scope", "bulk", "err", reason)
			for _, e := range groupEntries {
				byKey[e.Key] = failSafeResult(e)
			}
			continue
		}

		callCtx, cancel := context.WithTimeout(ctx, r.timeout)
		res, err := adapter.EvaluateAllPublicFlags(callCtx, groupEntries, tc)
		cancel()
		if err != nil {
			reason := err.Error()
			if fallbackReason == "" {
				fallbackReason = reason
			}
			slog.WarnContext(ctx, "ofrep_upstream_fallback", "backend", string(bid), "scope", "bulk", "err", reason)
			for _, e := range groupEntries {
				byKey[e.Key] = failSafeResult(e)
			}
			continue
		}
		resMap := make(map[string]EvaluationResult, len(res.Flags))
		for _, f := range res.Flags {
			resMap[f.Key] = f
		}
		for _, e := range groupEntries {
			if f, ok := resMap[e.Key]; ok {
				byKey[e.Key] = f
			} else {
				byKey[e.Key] = EvaluationResult{Key: e.Key, Value: e.DefaultValue, Reason: ReasonDefault}
			}
		}
	}

	out := make([]EvaluationResult, 0, len(entries))
	for _, e := range entries {
		out = append(out, byKey[e.Key])
	}
	return out, fallbackReason
}

func failSafeResult(entry FlagDefinition) EvaluationResult {
	return EvaluationResult{
		Key:       entry.Key,
		Value:     entry.DefaultValue,
		Reason:    ReasonError,
		ErrorCode: ErrorCodeGeneral,
	}
}
