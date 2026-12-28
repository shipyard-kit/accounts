//go:build !no_apm

package observability

import (
	"context"
	"github.com/gin-gonic/gin"
	"go.opentelemetry.io/otel"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"net/http/httptest"
	"testing"
)

func TestRequestToAsyncTask(t *testing.T) {
	recorder := tracetest.NewSpanRecorder()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(recorder))
	prev := otel.GetTracerProvider()
	otel.SetTracerProvider(tp)
	defer otel.SetTracerProvider(prev)
	recordConfiguredTracingState(ProviderOTel, "test")
	defer recordConfiguredTracingState(ProviderNone, "test")
	r := gin.New()
	r.Use(GinMiddleware(ProviderOTel, "test"))
	r.GET("/test", func(c *gin.Context) {
		done := make(chan error, 1)
		ctx := c.Request.Context()
		go func() { done <- RunTask(ctx, "test.task", func(context.Context) error { return nil }) }()
		if err := <-done; err != nil {
			t.Error(err)
		}
		c.Status(204)
	})
	r.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/test", nil))
	spans := recorder.Ended()
	if len(spans) != 2 || spans[0].Name() != "test.task" || spans[0].Parent().SpanID() != spans[1].SpanContext().SpanID() || spans[0].SpanContext().TraceID() != spans[1].SpanContext().TraceID() {
		t.Fatalf("expected Gin parent and async child, got %d spans", len(spans))
	}
}
