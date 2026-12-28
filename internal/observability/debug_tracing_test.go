//go:build !no_apm

package observability

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestDebugTracingHandlerAuthAndTTLRevert(t *testing.T) {
	recordConfiguredTracingState(ProviderNone, "web-saas-accounts")
	if _, err := SetTracingDebugEnabled("web-saas-accounts", true, time.Second); err == nil {
		t.Fatal("must not start an unconfigured tracer")
	}
	recordConfiguredTracingState(ProviderOTel, "web-saas-accounts")
	defer recordConfiguredTracingState(ProviderNone, "web-saas-accounts")
	h := DebugTracingHandler("web-saas-accounts", "secret-internal-token")

	// Unauthorized request rejected.
	req := httptest.NewRequest(http.MethodGet, "/internal/debug/tracing", nil)
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", rr.Code)
	}

	// Enable with short TTL via POST query params.
	req = httptest.NewRequest(http.MethodPost, "/internal/debug/tracing?enabled=true&ttl=120ms", nil)
	req.Header.Set("Authorization", "Bearer secret-internal-token")
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on POST enable, got %d body=%s", rr.Code, rr.Body.String())
	}
	var st TracingDebugStatus
	if err := json.Unmarshal(rr.Body.Bytes(), &st); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if !st.Enabled || !IsTracingEnabled() || st.ExpiresAt == nil {
		t.Fatalf("expected enabled with TTL, got %+v", st)
	}

	// Wait for TTL auto-revert back to configured OTel.
	time.Sleep(220 * time.Millisecond)
	if !IsTracingEnabled() || GetTracingDebugStatus("web-saas-accounts").ExpiresAt != nil {
		t.Fatalf("expected runtime defaults after TTL expiry")
	}

	// Explicit disable via JSON body works cleanly.
	req = httptest.NewRequest(http.MethodPost, "/internal/debug/tracing", bytes.NewBufferString(`{"enabled":false}`))
	req.Header.Set("Authorization", "Bearer secret-internal-token")
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on POST disable, got %d", rr.Code)
	}
	if IsTracingEnabled() {
		t.Fatalf("expected tracing disabled")
	}
}
