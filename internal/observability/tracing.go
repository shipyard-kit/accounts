//go:build !no_apm

package observability

import (
	"context"
	"database/sql"
	"net/http"
	"os"
	"strings"

	"github.com/XSAM/otelsql"
	"github.com/gin-gonic/gin"
	_ "github.com/jackc/pgx/v5/stdlib"
	"go.opentelemetry.io/contrib/instrumentation/github.com/gin-gonic/gin/otelgin"
	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/codes"
)

const (
	ProviderNone = "none"
	ProviderOTel = "otel"
)

func ResolveTracingProvider() string {
	provider := strings.ToLower(strings.TrimSpace(os.Getenv("TRACING_PROVIDER")))
	if (provider == "" || provider == ProviderOTel) &&
		strings.TrimSpace(os.Getenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT")) != "" &&
		!strings.EqualFold(strings.TrimSpace(os.Getenv("OTEL_SDK_DISABLED")), "true") {
		return ProviderOTel
	}
	return ProviderNone
}

func ConfigureTracing(ctx context.Context, service string) (func(context.Context) error, string, error) {
	provider := ResolveTracingProvider()
	shutdown := func(context.Context) error { return nil }
	wantOTel := provider == ProviderOTel ||
		(!strings.EqualFold(strings.TrimSpace(os.Getenv("OTEL_SDK_DISABLED")), "true") && resolveOTLPMetricsEndpoint() != "")
	if wantOTel {
		var err error
		shutdown, err = Configure(ctx, service)
		if err != nil {
			recordConfiguredTracingState(ProviderNone, service)
			return nil, ProviderNone, err
		}
	}
	recordConfiguredTracingState(provider, service)
	return shutdown, provider, nil
}

func OpenPostgres(dsn string) (*sql.DB, error) {
	if ResolveTracingProvider() == ProviderOTel {
		return otelsql.Open("pgx", dsn)
	}
	return sql.Open("pgx", dsn)
}

// GinMiddleware returns Gin middleware gated by the live tracing toggle (Option C)
// and serves the internal-token-protected /internal/debug/tracing control endpoint.
func GinMiddleware(provider, defaultService string) gin.HandlerFunc {
	otelMW := otelgin.Middleware(defaultService)
	debugH := DebugTracingHandler(defaultService, "")
	return func(c *gin.Context) {
		if c.Request.URL.Path == "/internal/debug/tracing" {
			debugH.ServeHTTP(c.Writer, c.Request)
			c.Abort()
			return
		}
		if !IsTracingEnabled() {
			c.Next()
			return
		}
		runtimeTracingMu.Lock()
		active := runtimeActiveProvider
		runtimeTracingMu.Unlock()
		if active == ProviderNone {
			active = provider
		}
		switch active {
		case ProviderOTel:
			otelMW(c)
		default:
			c.Next()
		}
	}
}

type dynamicAccountsTransport struct {
	base http.RoundTripper
	otel http.RoundTripper
}

func (d *dynamicAccountsTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if !IsTracingEnabled() {
		return d.base.RoundTrip(req)
	}
	runtimeTracingMu.Lock()
	active := runtimeActiveProvider
	runtimeTracingMu.Unlock()
	if active == ProviderOTel {
		return d.otel.RoundTrip(req)
	}
	return d.base.RoundTrip(req)
}

// WrapHTTPClient instruments an outbound http.Client with OTel trace propagation
// following the live tracing toggle.
func WrapHTTPClient(client *http.Client) *http.Client {
	if client == nil {
		client = &http.Client{}
	}
	base := client.Transport
	if base == nil {
		base = http.DefaultTransport
	}
	cloned := *client
	cloned.Transport = &dynamicAccountsTransport{
		base: base,
		otel: otelhttp.NewTransport(base),
	}
	return &cloned
}

// RunTask traces one task execution. Use a fixed name, never a user identifier.
func RunTask(ctx context.Context, name string, task func(context.Context) error) error {
	if !IsTracingEnabled() {
		return task(ctx)
	}
	ctx, span := otel.Tracer("account/tasks").Start(ctx, name)
	defer span.End()
	err := task(ctx)
	if err != nil {
		span.SetStatus(codes.Error, "task failed")
	}
	return err
}
