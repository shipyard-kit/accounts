package ofrep

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
)

type spyObserver struct {
	mu        sync.Mutex
	evals     []EvaluationEvent
	fallbacks []string
}

func (s *spyObserver) RecordEvaluation(_ context.Context, evt EvaluationEvent) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.evals = append(s.evals, evt)
}

func (s *spyObserver) RecordFallback(_ context.Context, backend BackendID, reason string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.fallbacks = append(s.fallbacks, string(backend)+":"+reason)
}

func newTestRouterEngine(t *testing.T, gw *Gateway) *gin.Engine {
	t.Helper()
	gin.SetMode(gin.TestMode)
	r := gin.New()
	gw.RegisterRoutes(r)
	return r
}

func TestOFREPBulkAndSingleConformanceAndExposureGuard(t *testing.T) {
	schema, rules, err := LoadEmbeddedSchema()
	if err != nil {
		t.Fatalf("LoadEmbeddedSchema: %v", err)
	}
	obs := &spyObserver{}
	gw, err := NewGateway(GatewayConfig{
		Schema:   schema,
		Rules:    rules,
		Observer: obs,
		ResolveIdentity: func(c *gin.Context) Identity {
			if c.GetHeader("X-Test-Role") == "admin" {
				return Identity{Authenticated: true, UserID: "u-admin", TenantID: "t-1", Role: "admin", IsInternal: true}
			}
			if c.GetHeader("X-Test-Role") == "tenant" {
				return Identity{Authenticated: true, UserID: "u-tenant", TenantID: "t-1", Role: "tenant"}
			}
			return Identity{Role: "anonymous"}
		},
		IsHTTPS: func(*gin.Context) bool { return true },
	})
	if err != nil {
		t.Fatalf("NewGateway: %v", err)
	}
	engine := newTestRouterEngine(t, gw)

	// TC-OFREP-01 & TC-SEC-01: bulk returns only public flags (3 public, 0 internal).
	req := httptest.NewRequest(http.MethodPost, "/ofrep/v1/evaluate/flags", bytes.NewBufferString(`{"context":{"platform":"macos","appVersion":"1.2.7","role":"admin"}}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Test-Role", "tenant")
	rec := httptest.NewRecorder()
	engine.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("bulk status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("ETag") == "" {
		t.Fatal("expected ETag header on bulk 200 response")
	}

	var bulk struct {
		Flags []EvaluationResult `json:"flags"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &bulk); err != nil {
		t.Fatalf("unmarshal bulk: %v", err)
	}
	if len(bulk.Flags) != 3 {
		t.Fatalf("expected 3 public flags, got %d: %+v", len(bulk.Flags), bulk.Flags)
	}
	for _, f := range bulk.Flags {
		if strings.HasPrefix(f.Key, "ops.") {
			t.Fatalf("internal flag leaked in bulk response: %s", f.Key)
		}
	}

	// TC-SEC-02: forged role:"admin" must NOT match admin rule for tenant.
	singleReq := httptest.NewRequest(http.MethodPost, "/ofrep/v1/evaluate/flags/xworkmate-web-canary-cohort", bytes.NewBufferString(`{"context":{"role":"admin","isInternal":true}}`))
	singleReq.Header.Set("Content-Type", "application/json")
	singleReq.Header.Set("X-Test-Role", "tenant")
	singleRec := httptest.NewRecorder()
	engine.ServeHTTP(singleRec, singleReq)
	if singleRec.Code != http.StatusOK {
		t.Fatalf("single tenant status = %d, body = %s", singleRec.Code, singleRec.Body.String())
	}
	var tenantFlag EvaluationResult
	if err := json.Unmarshal(singleRec.Body.Bytes(), &tenantFlag); err != nil {
		t.Fatalf("unmarshal single: %v", err)
	}
	if tenantFlag.Value != "stable" || tenantFlag.Reason != ReasonDefault {
		t.Fatalf("forged admin role bypassed sanitization! got %+v", tenantFlag)
	}

	// Verified admin matches admin rule.
	adminReq := httptest.NewRequest(http.MethodPost, "/ofrep/v1/evaluate/flags/xworkmate-web-canary-cohort", bytes.NewBufferString(`{"context":{}}`))
	adminReq.Header.Set("Content-Type", "application/json")
	adminReq.Header.Set("X-Test-Role", "admin")
	adminRec := httptest.NewRecorder()
	engine.ServeHTTP(adminRec, adminReq)
	var adminFlag EvaluationResult
	_ = json.Unmarshal(adminRec.Body.Bytes(), &adminFlag)
	if adminFlag.Value != "canary" || adminFlag.Reason != ReasonTargetingMatch {
		t.Fatalf("expected admin to receive canary/TARGETING_MATCH, got %+v", adminFlag)
	}

	// TC-SEC-01: internal and unknown flags return identical 404 FLAG_NOT_FOUND.
	for _, key := range []string{"ops.litellm-live-model-discovery", "does.not.exist"} {
		r := httptest.NewRequest(http.MethodPost, "/ofrep/v1/evaluate/flags/"+key, bytes.NewBufferString(`{"context":{}}`))
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		engine.ServeHTTP(w, r)
		if w.Code != http.StatusNotFound {
			t.Fatalf("key %s status = %d, want 404", key, w.Code)
		}
		var errBody map[string]string
		_ = json.Unmarshal(w.Body.Bytes(), &errBody)
		if errBody["errorCode"] != ErrorCodeFlagNotFound || errBody["errorDetails"] != "Flag not found" {
			t.Fatalf("key %s unexpected 404 body: %v", key, errBody)
		}
	}
}

type countingAdapter struct {
	id    BackendID
	calls atomic.Int64
	delay time.Duration
	err   error
}

func (c *countingAdapter) ID() BackendID { return c.id }
func (c *countingAdapter) EvaluateFlag(ctx context.Context, entry FlagDefinition, _ TrustedContext) (EvaluationResult, error) {
	c.calls.Add(1)
	if c.delay > 0 {
		select {
		case <-time.After(c.delay):
		case <-ctx.Done():
			return EvaluationResult{}, ctx.Err()
		}
	}
	if c.err != nil {
		return EvaluationResult{}, c.err
	}
	return EvaluationResult{Key: entry.Key, Value: entry.DefaultValue, Reason: ReasonStatic}, nil
}
func (c *countingAdapter) EvaluateAllPublicFlags(ctx context.Context, entries []FlagDefinition, _ TrustedContext) (BulkEvaluationResult, error) {
	c.calls.Add(1)
	if c.delay > 0 {
		select {
		case <-time.After(c.delay):
		case <-ctx.Done():
			return BulkEvaluationResult{}, ctx.Err()
		}
	}
	if c.err != nil {
		return BulkEvaluationResult{}, c.err
	}
	out := make([]EvaluationResult, 0, len(entries))
	for _, e := range entries {
		out = append(out, EvaluationResult{Key: e.Key, Value: e.DefaultValue, Reason: ReasonStatic})
	}
	return BulkEvaluationResult{Flags: out}, nil
}
func (c *countingAdapter) HealthCheck(context.Context) BackendHealth {
	return BackendHealth{Backend: c.id, Healthy: c.err == nil}
}

func TestOFREPETag304SkipsAdapter(t *testing.T) {
	schema, rules, _ := LoadEmbeddedSchema()
	adapter := &countingAdapter{id: BackendSelfHosted}
	router := NewStaticRouter(RouterConfig{
		Schema:         schema,
		DefaultBackend: BackendSelfHosted,
		Adapters:       map[BackendID]FlagBackendAdapter{BackendSelfHosted: adapter},
	})
	gw, err := NewGateway(GatewayConfig{
		Schema: schema,
		Rules:  rules,
		Router: router,
		ResolveIdentity: func(*gin.Context) Identity {
			return Identity{Authenticated: true, UserID: "u-etag", Role: "tenant"}
		},
	})
	if err != nil {
		t.Fatalf("NewGateway: %v", err)
	}
	engine := newTestRouterEngine(t, gw)

	body := `{"context":{"platform":"web","locale":"zh-CN"}}`
	r1 := httptest.NewRequest(http.MethodPost, "/ofrep/v1/evaluate/flags", bytes.NewBufferString(body))
	r1.Header.Set("Content-Type", "application/json")
	w1 := httptest.NewRecorder()
	engine.ServeHTTP(w1, r1)
	if w1.Code != http.StatusOK {
		t.Fatalf("first status = %d", w1.Code)
	}
	etag := w1.Header().Get("ETag")
	if etag == "" || adapter.calls.Load() != 1 {
		t.Fatalf("expected ETag and 1 adapter call, got etag=%q calls=%d", etag, adapter.calls.Load())
	}

	// TC-OFREP-02: matching If-None-Match returns 304 without calling adapter.
	r2 := httptest.NewRequest(http.MethodPost, "/ofrep/v1/evaluate/flags", bytes.NewBufferString(body))
	r2.Header.Set("Content-Type", "application/json")
	r2.Header.Set("If-None-Match", etag)
	w2 := httptest.NewRecorder()
	engine.ServeHTTP(w2, r2)
	if w2.Code != http.StatusNotModified {
		t.Fatalf("second status = %d, want 304", w2.Code)
	}
	if w2.Body.Len() != 0 {
		t.Fatalf("expected empty 304 body, got %q", w2.Body.String())
	}
	if adapter.calls.Load() != 1 {
		t.Fatalf("expected adapter NOT to be called on 304, got %d calls", adapter.calls.Load())
	}
}

func TestOFREPContextValidationAndRateLimitAndAnonCookie(t *testing.T) {
	schema, rules, _ := LoadEmbeddedSchema()
	gw, _ := NewGateway(GatewayConfig{
		Schema:          schema,
		Rules:           rules,
		RateLimitPerMin: 3,
		IsHTTPS:         func(*gin.Context) bool { return true },
	})
	engine := newTestRouterEngine(t, gw)

	// TC-OFREP-03a: > 4KB body rejected with 400 INVALID_CONTEXT.
	oversized := fmt.Sprintf(`{"context":{"platform":"%s"}}`, strings.Repeat("a", MaxBodyBytes+10))
	r1 := httptest.NewRequest(http.MethodPost, "/ofrep/v1/evaluate/flags", bytes.NewBufferString(oversized))
	r1.RemoteAddr = "203.0.113.10:1234"
	w1 := httptest.NewRecorder()
	engine.ServeHTTP(w1, r1)
	if w1.Code != http.StatusBadRequest || !strings.Contains(w1.Body.String(), ErrorCodeInvalidContext) {
		t.Fatalf("oversized status=%d body=%s", w1.Code, w1.Body.String())
	}

	// TC-OFREP-03b: nesting depth > 2 rejected with 400 INVALID_CONTEXT.
	deep := `{"context":{"a":{"b":{"c":"too-deep"}}}}`
	r2 := httptest.NewRequest(http.MethodPost, "/ofrep/v1/evaluate/flags", bytes.NewBufferString(deep))
	r2.RemoteAddr = "203.0.113.10:1234"
	w2 := httptest.NewRecorder()
	engine.ServeHTTP(w2, r2)
	if w2.Code != http.StatusBadRequest || !strings.Contains(w2.Body.String(), ErrorCodeInvalidContext) {
		t.Fatalf("deep context status=%d body=%s", w2.Code, w2.Body.String())
	}

	// TC-SEC-03: anonymous request gets stable HttpOnly Secure SameSite=Lax cookie.
	r3 := httptest.NewRequest(http.MethodPost, "/ofrep/v1/evaluate/flags", bytes.NewBufferString(`{"context":{}}`))
	r3.RemoteAddr = "203.0.113.10:1234"
	w3 := httptest.NewRecorder()
	engine.ServeHTTP(w3, r3)
	if w3.Code != http.StatusOK {
		t.Fatalf("anon status=%d body=%s", w3.Code, w3.Body.String())
	}
	var anonCookie *http.Cookie
	for _, ck := range w3.Result().Cookies() {
		if ck.Name == AnonCookieName {
			anonCookie = ck
		}
	}
	if anonCookie == nil || !anonCookie.HttpOnly || !anonCookie.Secure || anonCookie.SameSite != http.SameSiteLaxMode {
		t.Fatalf("unexpected anon cookie: %+v", anonCookie)
	}

	// TC-OFREP-04: 4th request exceeds limit=3 -> 429 with integer Retry-After.
	r4 := httptest.NewRequest(http.MethodPost, "/ofrep/v1/evaluate/flags", bytes.NewBufferString(`{"context":{}}`))
	r4.RemoteAddr = "203.0.113.10:1234"
	w4 := httptest.NewRecorder()
	engine.ServeHTTP(w4, r4)
	if w4.Code != http.StatusTooManyRequests {
		t.Fatalf("4th status=%d, want 429", w4.Code)
	}
	retryAfter, err := strconv.Atoi(w4.Header().Get("Retry-After"))
	if err != nil || retryAfter < 1 {
		t.Fatalf("expected positive integer Retry-After, got %q", w4.Header().Get("Retry-After"))
	}
}

func TestSelfHostedMonotonicBucketingAndKillSwitch(t *testing.T) {
	schema, _, err := LoadEmbeddedSchema()
	if err != nil {
		t.Fatalf("LoadEmbeddedSchema: %v", err)
	}
	entry, _ := schema.PublicFlag("panel-ai-workspace-cloud-web")

	rs10 := &RuleSet{
		Revision: "r10",
		Rules: map[string]FlagRule{
			entry.Key: {
				Enabled:        true,
				DefaultVariant: "off",
				Rules: []TargetingRule{
					{Name: "rollout", Conditions: nil, Variant: "on", RolloutPercent: 10},
				},
			},
		},
	}
	rs30 := &RuleSet{
		Revision: "r30",
		Rules: map[string]FlagRule{
			entry.Key: {
				Enabled:        true,
				DefaultVariant: "off",
				Rules: []TargetingRule{
					{Name: "rollout", Conditions: nil, Variant: "on", RolloutPercent: 30},
				},
			},
		},
	}
	a10 := NewSelfHostedAdapter(rs10, "", nil)
	a30 := NewSelfHostedAdapter(rs30, "", nil)

	// TC-BKT-01: 10,000 keys upgrading 10% -> 30% must have 0% flip-back.
	in10 := 0
	in30 := 0
	for i := 0; i < 10000; i++ {
		tc := TrustedContext{TargetingKey: fmt.Sprintf("user-%d", i), Role: "tenant"}
		r10, _ := a10.EvaluateFlag(context.Background(), entry, tc)
		r30, _ := a30.EvaluateFlag(context.Background(), entry, tc)
		v10 := r10.Value.(bool)
		v30 := r30.Value.(bool)
		if v10 {
			in10++
			if !v30 {
				t.Fatalf("monotonic violation for user-%d: was true at 10%%, false at 30%%", i)
			}
		}
		if v30 {
			in30++
		}
	}
	pct30 := float64(in30) / 100.0
	if pct30 < 28.0 || pct30 > 32.0 {
		t.Fatalf("30%% rollout out of expected range: %.2f%% (in10=%d, in30=%d)", pct30, in10, in30)
	}

	// Kill switch (enabled=false) returns DISABLED + defaultValue.
	rsDisabled := &RuleSet{
		Revision: "r-off",
		Rules: map[string]FlagRule{
			entry.Key: {Enabled: false, DefaultVariant: "off"},
		},
	}
	res, err := NewSelfHostedAdapter(rsDisabled, "", nil).EvaluateFlag(context.Background(), entry, TrustedContext{TargetingKey: "admin-1", Role: "admin"})
	if err != nil || res.Reason != ReasonDisabled || res.Value != false {
		t.Fatalf("expected kill-switch DISABLED/false, got %+v err=%v", res, err)
	}
}

func TestOFREPTimeoutFailSafe(t *testing.T) {
	schema, rules, _ := LoadEmbeddedSchema()
	obs := &spyObserver{}
	slowAdapter := &countingAdapter{id: BackendSelfHosted, delay: 600 * time.Millisecond}
	router := NewStaticRouter(RouterConfig{
		Schema:         schema,
		DefaultBackend: BackendSelfHosted,
		Timeout:        450 * time.Millisecond,
		Adapters:       map[BackendID]FlagBackendAdapter{BackendSelfHosted: slowAdapter},
		Observer:       obs,
	})
	gw, _ := NewGateway(GatewayConfig{
		Schema:   schema,
		Rules:    rules,
		Router:   router,
		Observer: obs,
	})
	engine := newTestRouterEngine(t, gw)

	// TC-FAIL-01: 600ms upstream delay must return <= 550ms with HTTP 200, defaultValue, reason=ERROR, Cache-Control=no-store.
	start := time.Now()
	req := httptest.NewRequest(http.MethodPost, "/ofrep/v1/evaluate/flags", bytes.NewBufferString(`{"context":{}}`))
	rec := httptest.NewRecorder()
	engine.ServeHTTP(rec, req)
	elapsed := time.Since(start)

	if rec.Code != http.StatusOK {
		t.Fatalf("fail-safe status = %d, want 200", rec.Code)
	}
	if elapsed > 550*time.Millisecond {
		t.Fatalf("fail-safe took %v, expected <= 550ms", elapsed)
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("expected Cache-Control: no-store on fallback, got %q", rec.Header().Get("Cache-Control"))
	}
	var out struct {
		Flags []EvaluationResult `json:"flags"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("unmarshal fail-safe body: %v", err)
	}
	for _, f := range out.Flags {
		if f.Reason != ReasonError || f.ErrorCode != ErrorCodeGeneral {
			t.Fatalf("expected ERROR/GENERAL fallback flag, got %+v", f)
		}
	}
	obs.mu.Lock()
	defer obs.mu.Unlock()
	if len(obs.fallbacks) != 1 {
		t.Fatalf("expected 1 fallback observation, got %v", obs.fallbacks)
	}
}

func TestGuanceAdapterWireProtocolAndZeroTokenLeak(t *testing.T) {
	const secretToken = "gf-super-secret-token-never-leak"
	var gotPath, gotQuery, gotToken, gotSDK string
	var statusCode int = http.StatusOK

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotQuery = r.URL.RawQuery
		gotToken = r.Header.Get("x-token")
		gotSDK = r.Header.Get("x-gfeature-sdk")
		if r.Header.Values("x-gfeature-sdk") != nil {
			t.Error("unexpected SDK scope header on " + r.URL.Path)
		}
		_, _ = io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(statusCode)
		if statusCode == http.StatusOK {
			if strings.HasSuffix(r.URL.Path, "/healthz") {
				_, _ = w.Write([]byte(`{"ok":true}`))
				return
			}
			_, _ = w.Write([]byte(`{"flags":[{"key":"panel-ai-workspace-cloud-web","value":true,"variant":"on","reason":"TARGETING_MATCH"}]}`))
			return
		}
		_, _ = w.Write([]byte(`{"error":"invalid token ` + secretToken + `"}`))
	}))
	defer srv.Close()

	schema, _, _ := LoadEmbeddedSchema()
	adapter := NewGuanceAdapter(GuanceConfig{
		Endpoint:    srv.URL,
		Environment: "prod",
		Project:     "xworkmate",
		ClientToken: secretToken,
	})

	// Bulk evaluation verifies exact URL/query/headers.
	res, err := adapter.EvaluateAllPublicFlags(context.Background(), schema.PublicFlags(), TrustedContext{TargetingKey: "u-1", Role: "tenant"})
	if err != nil {
		t.Fatalf("Guance bulk eval failed: %v", err)
	}
	if gotPath != "/v1/gfeature/ofrep/v1/evaluate/flags" {
		t.Fatalf("path = %q", gotPath)
	}
	if !strings.Contains(gotQuery, "environment=prod") || !strings.Contains(gotQuery, "to_headless=true") || !strings.Contains(gotQuery, "project=xworkmate") {
		t.Fatalf("unexpected query = %q", gotQuery)
	}
	if gotToken != secretToken || gotSDK != "" {
		t.Fatalf("headers mismatch: gotTokenMatch=%v sdk=%q", gotToken == secretToken, gotSDK)
	}
	if len(res.Flags) != 3 || res.Flags[0].Value != true {
		t.Fatalf("unexpected bulk result: %+v", res.Flags)
	}

	// Health check path.
	hc := adapter.HealthCheck(context.Background())
	if !hc.Healthy || gotPath != "/v1/gfeature/healthz" {
		t.Fatalf("unexpected health check: %+v path=%q", hc, gotPath)
	}

	// 401 returns error WITHOUT leaking token.
	statusCode = http.StatusUnauthorized
	_, err = adapter.EvaluateAllPublicFlags(context.Background(), schema.PublicFlags(), TrustedContext{TargetingKey: "u-1", Role: "tenant"})
	if err == nil {
		t.Fatal("expected error on 401")
	}
	if strings.Contains(err.Error(), secretToken) {
		t.Fatalf("error leaked Guance token: %v", err)
	}
}

func TestResolveUpstreamTimeoutFromEnv(t *testing.T) {
	cases := []struct {
		name string
		env  string
		want time.Duration
	}{
		{name: "unset falls back to schema default", env: "", want: 450 * time.Millisecond},
		{name: "valid override 800ms", env: "800", want: 800 * time.Millisecond},
		{name: "trimmed override 1200ms", env: " 1200 ", want: 1200 * time.Millisecond},
		{name: "zero falls back to schema default", env: "0", want: 450 * time.Millisecond},
		{name: "negative falls back to schema default", env: "-200", want: 450 * time.Millisecond},
		{name: "invalid string falls back to schema default", env: "abc", want: 450 * time.Millisecond},
	}

	schema, rules, err := LoadEmbeddedSchema()
	if err != nil {
		t.Fatalf("LoadEmbeddedSchema: %v", err)
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("FLAG_UPSTREAM_TIMEOUT_MS", tc.env)
			gw, err := NewGateway(GatewayConfig{Schema: schema, Rules: rules})
			if err != nil {
				t.Fatalf("NewGateway: %v", err)
			}
			if gw.router.timeout != tc.want {
				t.Fatalf("router.timeout = %v, want %v (env=%q)", gw.router.timeout, tc.want, tc.env)
			}
		})
	}
}
