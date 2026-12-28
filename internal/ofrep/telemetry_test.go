package ofrep

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"go.opentelemetry.io/otel/attribute"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

type stubGuanceMetadataAdapter struct {
	id     BackendID
	result EvaluationResult
	err    error
}

func (s *stubGuanceMetadataAdapter) ID() BackendID { return s.id }
func (s *stubGuanceMetadataAdapter) EvaluateFlag(_ context.Context, _ FlagDefinition, _ TrustedContext) (EvaluationResult, error) {
	if s.err != nil {
		return EvaluationResult{}, s.err
	}
	return s.result, nil
}
func (s *stubGuanceMetadataAdapter) EvaluateAllPublicFlags(_ context.Context, entries []FlagDefinition, _ TrustedContext) (BulkEvaluationResult, error) {
	if s.err != nil {
		return BulkEvaluationResult{}, s.err
	}
	out := make([]EvaluationResult, 0, len(entries))
	for _, e := range entries {
		r := s.result
		r.Key = e.Key
		out = append(out, r)
	}
	return BulkEvaluationResult{Flags: out}, nil
}
func (s *stubGuanceMetadataAdapter) HealthCheck(context.Context) BackendHealth {
	return BackendHealth{Backend: s.id, Healthy: s.err == nil}
}

func attrMap(set attribute.Set) map[string]string {
	out := make(map[string]string, set.Len())
	iter := set.Iter()
	for iter.Next() {
		kv := iter.Attribute()
		out[string(kv.Key)] = kv.Value.Emit()
	}
	return out
}

func spanAttrMap(attrs []attribute.KeyValue) map[string]string {
	out := make(map[string]string, len(attrs))
	for _, kv := range attrs {
		out[string(kv.Key)] = kv.Value.Emit()
	}
	return out
}

func TestOTelObserverMetricsAndGFeatureEvaluateSpan(t *testing.T) {
	reader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	t.Cleanup(func() { _ = mp.Shutdown(context.Background()) })

	spanExp := tracetest.NewInMemoryExporter()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(spanExp))
	t.Cleanup(func() { _ = tp.Shutdown(context.Background()) })

	obs := NewOTelObserverWithProviders(nil, tp, mp)

	schema, rules, err := LoadEmbeddedSchema()
	if err != nil {
		t.Fatalf("LoadEmbeddedSchema: %v", err)
	}

	adapter := &stubGuanceMetadataAdapter{
		id: BackendGuance,
		result: EvaluationResult{
			Key:     "panel-ai-workspace-cloud-web",
			Value:   true,
			Variant: "treatment",
			Reason:  ReasonTargetingMatch,
			Metadata: map[string]any{
				"gfeature.flag_version": "R4",
				"gfeature.source":       "snapshot",
			},
		},
	}

	router := NewStaticRouter(RouterConfig{
		Schema:         schema,
		DefaultBackend: BackendGuance,
		Adapters:       map[BackendID]FlagBackendAdapter{BackendGuance: adapter},
		Observer:       obs,
	})
	gw, err := NewGateway(GatewayConfig{
		Schema:   schema,
		Rules:    rules,
		Router:   router,
		Observer: obs,
	})
	if err != nil {
		t.Fatalf("NewGateway: %v", err)
	}
	engine := newTestRouterEngine(t, gw)

	// Attach an incoming HTTP parent span so feature_flag.evaluation links as child.
	parentCtx, parentSpan := tp.Tracer("test-http").Start(context.Background(), "POST /ofrep/v1/evaluate/flags/:key")
	req := httptest.NewRequest(http.MethodPost, "/ofrep/v1/evaluate/flags/panel-ai-workspace-cloud-web", bytes.NewBufferString(`{"context":{}}`)).WithContext(parentCtx)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	engine.ServeHTTP(rec, req)
	parentSpan.End()

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}

	var rm metricdata.ResourceMetrics
	if err := reader.Collect(context.Background(), &rm); err != nil {
		t.Fatalf("Collect metrics: %v", err)
	}

	foundCounter := false
	foundHist := false
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			switch m.Name {
			case "ofrep_evaluations_total":
				sum, ok := m.Data.(metricdata.Sum[int64])
				if !ok || !sum.IsMonotonic {
					t.Fatalf("ofrep_evaluations_total expected monotonic int64 sum, got %T", m.Data)
				}
				if m.Unit != "{evaluation}" {
					t.Fatalf("ofrep_evaluations_total unit = %q, want {evaluation}", m.Unit)
				}
				for _, dp := range sum.DataPoints {
					attrs := attrMap(dp.Attributes)
					if attrs["feature_flag.key"] == "panel-ai-workspace-cloud-web" &&
						attrs["feature_flag.result.variant"] == "treatment" &&
						attrs["feature_flag.result.reason"] == ReasonTargetingMatch &&
						attrs["feature_flag.provider.name"] == "guance" &&
						attrs["feature_flag.version"] == "R4" &&
						attrs["cache_status"] == "MISS" &&
						dp.Value == 1 {
						foundCounter = true
					}
				}
			case "ofrep_evaluation_duration_ms":
				hist, ok := m.Data.(metricdata.Histogram[float64])
				if !ok {
					t.Fatalf("ofrep_evaluation_duration_ms expected float64 histogram, got %T", m.Data)
				}
				if m.Unit != "ms" {
					t.Fatalf("ofrep_evaluation_duration_ms unit = %q, want ms", m.Unit)
				}
				for _, dp := range hist.DataPoints {
					attrs := attrMap(dp.Attributes)
					if attrs["feature_flag.key"] == "panel-ai-workspace-cloud-web" &&
						attrs["feature_flag.result.reason"] == ReasonTargetingMatch &&
						attrs["feature_flag.version"] == "R4" &&
						attrs["feature_flag.provider.name"] == "guance" &&
						dp.Count == 1 {
						foundHist = true
					}
				}
			}
		}
	}
	if !foundCounter {
		t.Fatalf("ofrep_evaluations_total metric with expected attributes not found in %+v", rm)
	}
	if !foundHist {
		t.Fatalf("ofrep_evaluation_duration_ms histogram with expected attributes not found in %+v", rm)
	}

	spans := spanExp.GetSpans()
	foundChildSpan := false
	for _, sp := range spans {
		if sp.Name == "feature_flag.evaluation" {
			attrs := spanAttrMap(sp.Attributes)
			if attrs["feature_flag.key"] == "panel-ai-workspace-cloud-web" &&
				attrs["feature_flag.result.variant"] == "treatment" &&
				attrs["feature_flag.result.reason"] == ReasonTargetingMatch &&
				attrs["feature_flag.provider.name"] == "guance" &&
				attrs["gfeature.outcome"] == "" && sp.EndTime.After(sp.StartTime) &&
				attrs["feature_flag.version"] == "R4" &&
				sp.Parent.SpanID() == parentSpan.SpanContext().SpanID() {
				foundChildSpan = true
			}
		}
	}
	if !foundChildSpan {
		t.Fatalf("expected child feature_flag.evaluation span with attributes linked to parent trace; spans=%+v", spans)
	}
}

func TestOTelObserverErrorRecordsFallbackCounterAndErrorSpan(t *testing.T) {
	reader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	t.Cleanup(func() { _ = mp.Shutdown(context.Background()) })

	spanExp := tracetest.NewInMemoryExporter()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(spanExp))
	t.Cleanup(func() { _ = tp.Shutdown(context.Background()) })

	obs := NewOTelObserverWithProviders(nil, tp, mp)
	schema, rules, _ := LoadEmbeddedSchema()
	failingAdapter := &countingAdapter{id: BackendGuance, err: context.DeadlineExceeded}

	router := NewStaticRouter(RouterConfig{
		Schema:         schema,
		DefaultBackend: BackendGuance,
		Adapters:       map[BackendID]FlagBackendAdapter{BackendGuance: failingAdapter},
		Observer:       obs,
	})
	gw, _ := NewGateway(GatewayConfig{Schema: schema, Rules: rules, Router: router, Observer: obs})
	engine := newTestRouterEngine(t, gw)

	req := httptest.NewRequest(http.MethodPost, "/ofrep/v1/evaluate/flags/panel-ai-workspace-cloud-web", bytes.NewBufferString(`{"context":{}}`))
	rec := httptest.NewRecorder()
	engine.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 fail-safe", rec.Code)
	}

	var rm metricdata.ResourceMetrics
	if err := reader.Collect(context.Background(), &rm); err != nil {
		t.Fatalf("Collect metrics: %v", err)
	}

	foundFallback := false
	foundErrEval := false
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if m.Name == "ofrep_fallback_total" {
				if sum, ok := m.Data.(metricdata.Sum[int64]); ok {
					for _, dp := range sum.DataPoints {
						attrs := attrMap(dp.Attributes)
						if attrs["feature_flag.provider.name"] == "guance" && dp.Value == 1 {
							foundFallback = true
						}
					}
				}
			}
			if m.Name == "ofrep_evaluations_total" {
				if sum, ok := m.Data.(metricdata.Sum[int64]); ok {
					for _, dp := range sum.DataPoints {
						attrs := attrMap(dp.Attributes)
						if attrs["feature_flag.result.reason"] == ReasonError && attrs["error.type"] == ErrorCodeGeneral {
							foundErrEval = true
						}
					}
				}
			}
		}
	}
	if !foundFallback || !foundErrEval {
		t.Fatalf("expected fallback=%v and errEval=%v metrics; rm=%+v", foundFallback, foundErrEval, rm)
	}

	foundErrSpan := false
	for _, sp := range spanExp.GetSpans() {
		if sp.Name == "feature_flag.evaluation" {
			attrs := spanAttrMap(sp.Attributes)
			if attrs["gfeature.outcome"] == "" && attrs["feature_flag.result.reason"] == ReasonError && attrs["error.type"] == ErrorCodeGeneral {
				foundErrSpan = true
			}
		}
	}
	if !foundErrSpan {
		t.Fatalf("expected error feature_flag.evaluation span with error.type=%s", ErrorCodeGeneral)
	}
}

func TestNoSyntheticLatencyOrCachedEvaluation(t *testing.T) {
	reader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	defer mp.Shutdown(context.Background())
	obs := NewOTelObserverWithProviders(nil, nil, mp)
	ctx := context.Background()
	obs.RecordEvaluation(ctx, EvaluationEvent{CacheStatus: "304", FlagKey: "cached"})
	obs.RecordEvaluation(ctx, EvaluationEvent{CacheStatus: "MISS", FlagKey: "bulk", SharedBatch: true, DurationMs: 10})
	var rm metricdata.ResourceMetrics
	if err := reader.Collect(ctx, &rm); err != nil {
		t.Fatal(err)
	}
	var count int64
	for _, scope := range rm.ScopeMetrics {
		for _, m := range scope.Metrics {
			if m.Name == "ofrep_evaluation_duration_ms" {
				t.Fatal("shared duration was attributed to one flag")
			}
			if m.Name == "ofrep_evaluations_total" {
				for _, dp := range m.Data.(metricdata.Sum[int64]).DataPoints {
					count += dp.Value
				}
			}
		}
	}
	if count != 1 {
		t.Fatalf("got %d evaluations, want one", count)
	}
}
