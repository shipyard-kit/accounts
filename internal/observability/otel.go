//go:build !no_apm

package observability

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetricgrpc"
	"go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetrichttp"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracegrpc"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	"go.opentelemetry.io/otel/propagation"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/trace"
)

const defaultMetricExportInterval = 15 * time.Second

func resolveOTLPMetricsEndpoint() string {
	if explicit := strings.TrimSpace(os.Getenv("OTEL_EXPORTER_OTLP_METRICS_ENDPOINT")); explicit != "" {
		return explicit
	}
	if base := strings.TrimSpace(os.Getenv("OTEL_EXPORTER_OTLP_ENDPOINT")); base != "" {
		return strings.TrimRight(base, "/") + "/v1/metrics"
	}
	return ""
}

// Configure enables OTLP tracing and/or metrics when their respective endpoints
// are configured. The deployment selects OTLP/gRPC or HTTP via
// OTEL_EXPORTER_OTLP_PROTOCOL.
func Configure(ctx context.Context, defaultService string) (func(context.Context) error, error) {
	if strings.EqualFold(os.Getenv("OTEL_SDK_DISABLED"), "true") {
		return func(context.Context) error { return nil }, nil
	}

	traceEndpoint := strings.TrimSpace(os.Getenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT"))
	metricsEndpoint := resolveOTLPMetricsEndpoint()
	if traceEndpoint == "" && metricsEndpoint == "" {
		return func(context.Context) error { return nil }, nil
	}

	serviceName := strings.TrimSpace(os.Getenv("OTEL_SERVICE_NAME"))
	if serviceName == "" {
		serviceName = defaultService
	}
	environment := firstNonEmpty(
		os.Getenv("OTEL_ENVIRONMENT"),
		os.Getenv("DEPLOY_ENV"),
		os.Getenv("RUNTIME_ENV"),
		os.Getenv("ENVIRONMENT"),
		"unknown",
	)
	instance := firstNonEmpty(
		os.Getenv("OTEL_SERVICE_INSTANCE_ID"),
		os.Getenv("INSTANCE"),
		os.Getenv("HOSTNAME"),
		serviceName,
	)

	res := resource.NewWithAttributes("",
		attribute.String("service.name", serviceName),
		attribute.String("service.instance.id", instance),
		attribute.String("deployment.environment.name", environment),
		attribute.String("deployment.environment", environment),
		attribute.String("environment", environment),
		attribute.String("instance", instance),
	)

	useGRPC := strings.EqualFold(os.Getenv("OTEL_EXPORTER_OTLP_PROTOCOL"), "grpc")

	var shutdowns []func(context.Context) error

	if traceEndpoint != "" {
		ratio := 0.05
		if raw := strings.TrimSpace(os.Getenv("OTEL_TRACES_SAMPLER_ARG")); raw != "" {
			parsed, err := strconv.ParseFloat(raw, 64)
			if err != nil || parsed < 0 || parsed > 1 {
				return nil, fmt.Errorf("invalid OTEL_TRACES_SAMPLER_ARG %q", raw)
			}
			ratio = parsed
		}

		var exporter sdktrace.SpanExporter
		var err error
		if useGRPC {
			exporter, err = otlptracegrpc.New(ctx, otlptracegrpc.WithEndpointURL(traceEndpoint))
		} else {
			exporter, err = otlptracehttp.New(ctx, otlptracehttp.WithEndpointURL(traceEndpoint))
		}
		if err != nil {
			return nil, fmt.Errorf("create OTLP trace exporter: %w", err)
		}
		tracerProvider := sdktrace.NewTracerProvider(
			sdktrace.WithBatcher(exporter),
			sdktrace.WithSampler(sdktrace.ParentBased(sdktrace.TraceIDRatioBased(ratio))),
			sdktrace.WithResource(res),
		)
		otel.SetTracerProvider(tracerProvider)
		otel.SetTextMapPropagator(propagation.NewCompositeTextMapPropagator(
			propagation.TraceContext{},
			propagation.Baggage{},
		))
		shutdowns = append(shutdowns, tracerProvider.Shutdown)
	}

	if metricsEndpoint != "" {
		var metricExporter sdkmetric.Exporter
		var err error
		if useGRPC {
			metricExporter, err = otlpmetricgrpc.New(ctx, otlpmetricgrpc.WithEndpointURL(metricsEndpoint))
		} else {
			metricExporter, err = otlpmetrichttp.New(ctx, otlpmetrichttp.WithEndpointURL(metricsEndpoint))
		}
		if err != nil {
			for _, fn := range shutdowns {
				_ = fn(ctx)
			}
			return nil, fmt.Errorf("create OTLP metric exporter: %w", err)
		}
		meterProvider := sdkmetric.NewMeterProvider(
			sdkmetric.WithResource(res),
			sdkmetric.WithReader(sdkmetric.NewPeriodicReader(
				metricExporter,
				sdkmetric.WithInterval(defaultMetricExportInterval),
			)),
		)
		otel.SetMeterProvider(meterProvider)
		shutdowns = append(shutdowns, meterProvider.Shutdown)
	}

	return func(shutdownCtx context.Context) error {
		var errs []error
		for _, fn := range shutdowns {
			if err := fn(shutdownCtx); err != nil {
				errs = append(errs, err)
			}
		}
		return errors.Join(errs...)
	}, nil
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if trimmed := strings.TrimSpace(value); trimmed != "" {
			return trimmed
		}
	}
	return "unknown"
}

// TraceLogAttrs returns stable correlation fields for structured request logs.
// Keep both the OTel names and the short names used by VictoriaLogs/Grafana.
func TraceLogAttrs(ctx context.Context) []any {
	spanContext := trace.SpanContextFromContext(ctx)
	if !spanContext.IsValid() {
		return RuntimeLogAttrs("web-saas-accounts")
	}
	attrs := RuntimeLogAttrs("web-saas-accounts")
	return append(attrs,
		"trace_id", spanContext.TraceID().String(),
		"span_id", spanContext.SpanID().String(),
	)
}

func RuntimeLogAttrs(defaultService string) []any {
	serviceName := firstNonEmpty(os.Getenv("DD_SERVICE"), os.Getenv("OTEL_SERVICE_NAME"), defaultService)
	environment := firstNonEmpty(os.Getenv("DD_ENV"), os.Getenv("OTEL_ENVIRONMENT"), os.Getenv("DEPLOY_ENV"), os.Getenv("RUNTIME_ENV"), os.Getenv("ENVIRONMENT"))
	instance := firstNonEmpty(os.Getenv("OTEL_SERVICE_INSTANCE_ID"), os.Getenv("INSTANCE"), os.Getenv("HOSTNAME"), serviceName)
	return []any{"service.name", serviceName, "service_name", serviceName, "environment", environment, "instance", instance}
}
