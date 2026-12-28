package ofrep

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"log/slog"
	"strings"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/trace"
)

const otelInstrumentationScope = "shipyard-kit/accounts/ofrep"

// EvaluationEvent captures sanitized evaluation telemetry with zero PII or tokens.
type EvaluationEvent struct {
	FlagKey          string
	Variant          string
	Reason           string
	Version          string
	ErrorType        string
	Backend          BackendID
	CacheStatus      string // "MISS" | "304" | "FALLBACK"
	LatencyMs        int64
	DurationMs       float64
	TargetingKeyHash string
}

// Observer receives sanitized evaluation and fallback events.
// Implementations must depend only on standard OpenTelemetry APIs / slog.
type Observer interface {
	RecordEvaluation(ctx context.Context, evt EvaluationEvent)
	RecordFallback(ctx context.Context, backend BackendID, reason string)
}

// OTelObserver emits standard OpenTelemetry metrics, child gfeature.evaluate
// spans, parent span events (zero proprietary APM SDKs), and structured JSON
// logs via log/slog.
type OTelObserver struct {
	tracer           trace.Tracer
	evalCounter      metric.Int64Counter
	evalDurationHist metric.Float64Histogram
	fallbackCounter  metric.Int64Counter
	logger           *slog.Logger
}

// NewOTelObserver creates an OTelObserver backed by the global OTel providers.
func NewOTelObserver(logger *slog.Logger) *OTelObserver {
	return NewOTelObserverWithProviders(logger, nil, nil)
}

// NewOTelObserverWithProviders creates an OTelObserver using explicit TracerProvider
// and MeterProvider when supplied (falling back to global OTel providers).
func NewOTelObserverWithProviders(logger *slog.Logger, tp trace.TracerProvider, mp metric.MeterProvider) *OTelObserver {
	if logger == nil {
		logger = slog.Default()
	}
	var tracer trace.Tracer
	if tp != nil {
		tracer = tp.Tracer(otelInstrumentationScope)
	} else {
		tracer = otel.Tracer(otelInstrumentationScope)
	}
	var meter metric.Meter
	if mp != nil {
		meter = mp.Meter(otelInstrumentationScope)
	} else {
		meter = otel.Meter(otelInstrumentationScope)
	}
	evalCounter, _ := meter.Int64Counter(
		"ofrep_evaluations_total",
		metric.WithUnit("{evaluation}"),
		metric.WithDescription("Total OFREP v1 feature flag evaluations"),
	)
	evalDurationHist, _ := meter.Float64Histogram(
		"ofrep_evaluation_duration_ms",
		metric.WithUnit("ms"),
		metric.WithDescription("OFREP v1 feature flag evaluation latency in milliseconds"),
	)
	fallbackCounter, _ := meter.Int64Counter(
		"ofrep_fallback_total",
		metric.WithDescription("Total OFREP v1 fail-safe fallback evaluations"),
	)
	return &OTelObserver{
		tracer:           tracer,
		evalCounter:      evalCounter,
		evalDurationHist: evalDurationHist,
		fallbackCounter:  fallbackCounter,
		logger:           logger,
	}
}

func (o *OTelObserver) RecordEvaluation(ctx context.Context, evt EvaluationEvent) {
	isError := evt.Reason == ReasonError || strings.TrimSpace(evt.ErrorType) != ""
	errType := strings.TrimSpace(evt.ErrorType)
	if isError && errType == "" {
		errType = ErrorCodeGeneral
	}

	metricAttrs := []attribute.KeyValue{
		attribute.String("feature_flag.key", evt.FlagKey),
		attribute.String("feature_flag.result.variant", evt.Variant),
		attribute.String("feature_flag.result.reason", evt.Reason),
		attribute.String("feature_flag.provider.name", string(evt.Backend)),
		attribute.String("cache_status", evt.CacheStatus),
	}
	if v := strings.TrimSpace(evt.Version); v != "" {
		metricAttrs = append(metricAttrs, attribute.String("feature_flag.version", v))
	}
	if errType != "" {
		metricAttrs = append(metricAttrs, attribute.String("error.type", errType))
	}

	durationMs := evt.DurationMs
	if durationMs <= 0 && evt.LatencyMs > 0 {
		durationMs = float64(evt.LatencyMs)
	}

	if o.evalCounter != nil {
		o.evalCounter.Add(ctx, 1, metric.WithAttributes(metricAttrs...))
	}
	if o.evalDurationHist != nil {
		o.evalDurationHist.Record(ctx, durationMs, metric.WithAttributes(metricAttrs...))
	}

	// Emit child gfeature.evaluate span linked to the incoming HTTP/Gin span.
	if o.tracer != nil && evt.CacheStatus != "304" {
		outcome := "success"
		if isError {
			outcome = "error"
		}
		spanAttrs := []attribute.KeyValue{
			attribute.String("feature_flag.key", evt.FlagKey),
			attribute.String("feature_flag.result.variant", evt.Variant),
			attribute.String("feature_flag.result.reason", evt.Reason),
			attribute.String("feature_flag.provider.name", string(evt.Backend)),
			attribute.String("gfeature.outcome", outcome),
		}
		if v := strings.TrimSpace(evt.Version); v != "" {
			spanAttrs = append(spanAttrs, attribute.String("feature_flag.version", v))
		}
		if errType != "" {
			spanAttrs = append(spanAttrs, attribute.String("error.type", errType))
		}
		_, childSpan := o.tracer.Start(ctx, "gfeature.evaluate", trace.WithAttributes(spanAttrs...))
		if isError {
			childSpan.SetStatus(codes.Error, errType)
		}
		childSpan.End()
	}

	if span := trace.SpanFromContext(ctx); span.IsRecording() {
		eventAttrs := append([]attribute.KeyValue(nil), metricAttrs...)
		eventAttrs = append(eventAttrs,
			attribute.String("ofrep.cache_status", evt.CacheStatus),
			attribute.Int64("ofrep.latency_ms", evt.LatencyMs),
			attribute.String("ofrep.targeting_key_hash", evt.TargetingKeyHash),
		)
		span.AddEvent("feature_flag.evaluation", trace.WithAttributes(eventAttrs...))
	}

	logFields := []any{
		"feature_flag.key", evt.FlagKey,
		"variant", evt.Variant,
		"reason", evt.Reason,
		"backend", string(evt.Backend),
		"cache_status", evt.CacheStatus,
		"latency_ms", evt.LatencyMs,
		"targetingKey_hash", evt.TargetingKeyHash,
	}
	if v := strings.TrimSpace(evt.Version); v != "" {
		logFields = append(logFields, "feature_flag.version", v)
	}
	if errType != "" {
		logFields = append(logFields, "error.type", errType)
	}
	o.logger.InfoContext(ctx, "ofrep_evaluation", logFields...)
}

func (o *OTelObserver) RecordFallback(ctx context.Context, backend BackendID, reason string) {
	if o.fallbackCounter != nil {
		o.fallbackCounter.Add(ctx, 1, metric.WithAttributes(
			attribute.String("feature_flag.provider.name", string(backend)),
			attribute.String("ofrep.fallback_reason", reason),
		))
	}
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
