package ofrep

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"log/slog"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"
)

// EvaluationEvent captures sanitized evaluation telemetry with zero PII or tokens.
type EvaluationEvent struct {
	FlagKey          string
	Variant          string
	Reason           string
	Backend          BackendID
	CacheStatus      string // "MISS" | "304" | "FALLBACK"
	LatencyMs        int64
	TargetingKeyHash string
}

// Observer receives sanitized evaluation and fallback events.
// Implementations must depend only on standard OpenTelemetry APIs / slog.
type Observer interface {
	RecordEvaluation(ctx context.Context, evt EvaluationEvent)
	RecordFallback(ctx context.Context, backend BackendID, reason string)
}

// OTelObserver emits standard OpenTelemetry span events (zero proprietary APM SDKs)
// plus structured JSON logs via log/slog.
type OTelObserver struct {
	tracer trace.Tracer
	logger *slog.Logger
}

// NewOTelObserver creates an OTelObserver.
func NewOTelObserver(logger *slog.Logger) *OTelObserver {
	if logger == nil {
		logger = slog.Default()
	}
	return &OTelObserver{
		tracer: otel.Tracer("shipyard-kit/accounts/ofrep"),
		logger: logger,
	}
}

func (o *OTelObserver) RecordEvaluation(ctx context.Context, evt EvaluationEvent) {
	if span := trace.SpanFromContext(ctx); span.IsRecording() {
		span.AddEvent("feature_flag.evaluation", trace.WithAttributes(
			attribute.String("feature_flag.key", evt.FlagKey),
			attribute.String("feature_flag.result.variant", evt.Variant),
			attribute.String("feature_flag.result.reason", evt.Reason),
			attribute.String("feature_flag.provider.name", string(evt.Backend)),
			attribute.String("ofrep.cache_status", evt.CacheStatus),
			attribute.Int64("ofrep.latency_ms", evt.LatencyMs),
			attribute.String("ofrep.targeting_key_hash", evt.TargetingKeyHash),
		))
	}
	o.logger.InfoContext(ctx, "ofrep_evaluation",
		"feature_flag.key", evt.FlagKey,
		"variant", evt.Variant,
		"reason", evt.Reason,
		"backend", string(evt.Backend),
		"cache_status", evt.CacheStatus,
		"latency_ms", evt.LatencyMs,
		"targetingKey_hash", evt.TargetingKeyHash,
	)
}

func (o *OTelObserver) RecordFallback(ctx context.Context, backend BackendID, reason string) {
	if span := trace.SpanFromContext(ctx); span.IsRecording() {
		span.AddEvent("feature_flag.fallback", trace.WithAttributes(
			attribute.String("feature_flag.provider.name", string(backend)),
			attribute.String("ofrep.fallback_reason", reason),
		))
	}
	o.logger.WarnContext(ctx, "ofrep_fallback",
		"backend", string(backend),
		"reason", reason,
	)
}

func hashTargetingKey(key string) string {
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:8])
}
