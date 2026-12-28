//go:build !no_apm

package observability

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/propagation"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
)

func TestResolveTracingProvider(t *testing.T) {
	t.Run("prefers OTel when both are set", func(t *testing.T) {
		t.Setenv("TRACING_PROVIDER", "")
		t.Setenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", "http://otel:4317")
		t.Setenv("OTEL_SDK_DISABLED", "")
		t.Setenv("DD_AGENT_HOST", "datakit-service.observability-sit.svc")
		if got := ResolveTracingProvider(); got != ProviderOTel {
			t.Fatalf("got %q, want %q", got, ProviderOTel)
		}
	})

	t.Run("no implicit vendor tracer", func(t *testing.T) {
		t.Setenv("DD_AGENT_HOST", "localhost")
		t.Setenv("DD_TRACE_ENABLED", "true")
		t.Setenv("TRACING_PROVIDER", "")
		t.Setenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", "")
		if ResolveTracingProvider() != ProviderNone {
			t.Fatal("unexpected fallback")
		}
		t.Setenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", "http://localhost:4318/v1/traces")
		t.Setenv("TRACING_PROVIDER", "ddtrace")
		if ResolveTracingProvider() != ProviderNone {
			t.Fatal("unexpected vendor provider")
		}
		t.Setenv("TRACING_PROVIDER", "otel")
		t.Setenv("OTEL_SDK_DISABLED", "true")
		if ResolveTracingProvider() != ProviderNone {
			t.Fatal("disable ignored")
		}
	})
}

func TestConfigureSetsW3CPropagator(t *testing.T) {
	prevProvider := otel.GetTracerProvider()
	prevPropagator := otel.GetTextMapPropagator()
	t.Cleanup(func() {
		otel.SetTracerProvider(prevProvider)
		otel.SetTextMapPropagator(prevPropagator)
	})
	otel.SetTextMapPropagator(propagation.NewCompositeTextMapPropagator())

	t.Setenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", "http://127.0.0.1:4318/v1/traces")
	t.Setenv("OTEL_EXPORTER_OTLP_PROTOCOL", "http/protobuf")
	t.Setenv("OTEL_SDK_DISABLED", "false")
	t.Setenv("OTEL_TRACES_SAMPLER_ARG", "0.1")

	shutdown, err := Configure(context.Background(), "web-saas-accounts")
	if err != nil {
		t.Fatalf("Configure failed: %v", err)
	}
	t.Cleanup(func() { _ = shutdown(context.Background()) })

	fields := otel.GetTextMapPropagator().Fields()
	found := map[string]bool{}
	for _, f := range fields {
		found[f] = true
	}
	if !found["traceparent"] || !found["baggage"] {
		t.Fatalf("expected traceparent and baggage propagator fields, got %v", fields)
	}
}

func TestWrapHTTPClientOTelPropagation(t *testing.T) {
	prevProvider := otel.GetTracerProvider()
	prevPropagator := otel.GetTextMapPropagator()
	prevEnabled := runtimeTracingEnabled.Load()
	runtimeTracingMu.Lock()
	prevActive := runtimeActiveProvider
	runtimeTracingMu.Unlock()
	t.Cleanup(func() {
		otel.SetTracerProvider(prevProvider)
		otel.SetTextMapPropagator(prevPropagator)
		runtimeTracingEnabled.Store(prevEnabled)
		runtimeTracingMu.Lock()
		runtimeActiveProvider = prevActive
		runtimeTracingMu.Unlock()
	})

	tp := sdktrace.NewTracerProvider()
	t.Cleanup(func() { _ = tp.Shutdown(context.Background()) })
	otel.SetTracerProvider(tp)
	otel.SetTextMapPropagator(propagation.NewCompositeTextMapPropagator(
		propagation.TraceContext{},
		propagation.Baggage{},
	))
	runtimeTracingEnabled.Store(true)
	runtimeTracingMu.Lock()
	runtimeActiveProvider = ProviderOTel
	runtimeTracingMu.Unlock()

	var gotTraceparent string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotTraceparent = r.Header.Get("traceparent")
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	ctx, span := tp.Tracer("test").Start(context.Background(), "outbound")
	defer span.End()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL, nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	resp, err := WrapHTTPClient(&http.Client{}).Do(req)
	if err != nil {
		t.Fatalf("do request: %v", err)
	}
	_ = resp.Body.Close()
	if gotTraceparent == "" {
		t.Fatalf("expected traceparent header to be injected")
	}
}

func TestConfigureInitializesMeterProviderFromMetricsEndpoint(t *testing.T) {
	prevTP := otel.GetTracerProvider()
	prevMP := otel.GetMeterProvider()
	prevProp := otel.GetTextMapPropagator()
	t.Cleanup(func() {
		otel.SetTracerProvider(prevTP)
		otel.SetMeterProvider(prevMP)
		otel.SetTextMapPropagator(prevProp)
	})

	t.Setenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", "")
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "")
	t.Setenv("OTEL_EXPORTER_OTLP_METRICS_ENDPOINT", "http://127.0.0.1:4318/v1/metrics")
	t.Setenv("OTEL_EXPORTER_OTLP_PROTOCOL", "http/protobuf")
	t.Setenv("OTEL_SDK_DISABLED", "false")

	shutdown, err := Configure(context.Background(), "web-saas-accounts")
	if err != nil {
		t.Fatalf("Configure with metrics endpoint failed: %v", err)
	}
	t.Cleanup(func() { _ = shutdown(context.Background()) })

	if otel.GetMeterProvider() == prevMP {
		t.Fatalf("expected Configure to register a new MeterProvider")
	}
}

func TestResolveOTLPMetricsEndpointFallback(t *testing.T) {
	t.Setenv("OTEL_EXPORTER_OTLP_METRICS_ENDPOINT", "")
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "http://collector.observability-prod.svc:4318/")
	if got := resolveOTLPMetricsEndpoint(); got != "http://collector.observability-prod.svc:4318/v1/metrics" {
		t.Fatalf("got %q, want http://collector.observability-prod.svc:4318/v1/metrics", got)
	}

	t.Setenv("OTEL_EXPORTER_OTLP_METRICS_ENDPOINT", "http://gfeature-collector:4318/v1/metrics")
	if got := resolveOTLPMetricsEndpoint(); got != "http://gfeature-collector:4318/v1/metrics" {
		t.Fatalf("explicit metrics endpoint ignored, got %q", got)
	}
}
