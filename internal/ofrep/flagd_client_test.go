package ofrep

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestZitadelSSOFlagLocalEvaluation(t *testing.T) {
	client, err := NewFlagdClient("")
	if err != nil {
		t.Fatalf("NewFlagdClient: %v", err)
	}

	// Must remain internal so public OFREP bulk endpoint does not expose it.
	if _, isPublic := client.schema.PublicFlag(FlagZitadelSSOEnabled); isPublic {
		t.Fatal("iam.zitadel_sso_enabled must be internal exposure, not public")
	}
	def, ok := client.schema.Flag(FlagZitadelSSOEnabled)
	if !ok || def.Type != "boolean" || def.DefaultValue != false {
		t.Fatalf("unexpected flag definition: ok=%v def=%+v", ok, def)
	}

	cases := []struct {
		name string
		ctx  FlagdContext
		want bool
	}{
		{name: "admin@svc.plus allowed", ctx: FlagdContext{Email: "admin@svc.plus", Role: "anonymous"}, want: true},
		{name: "dev@svc.plus allowed via domain", ctx: FlagdContext{Email: "dev@svc.plus", Role: "tenant"}, want: true},
		{name: "mixed case domain allowed", ctx: FlagdContext{Email: "OPS@SVC.PLUS", Role: "anonymous"}, want: true},
		{name: "role admin allowed", ctx: FlagdContext{Email: "ext-admin@gmail.com", Role: "admin"}, want: true},
		{name: "role operator allowed", ctx: FlagdContext{Email: "ext-op@gmail.com", Role: "operator"}, want: true},
		{name: "external tenant denied", ctx: FlagdContext{Email: "external@gmail.com", Role: "tenant"}, want: false},
		{name: "external anonymous denied", ctx: FlagdContext{Email: "external@gmail.com", Role: "anonymous"}, want: false},
		{name: "lookalike domain denied", ctx: FlagdContext{Email: "attacker@not-svc.plus", Role: "tenant"}, want: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, res := client.EvaluateBool(context.Background(), FlagZitadelSSOEnabled, tc.ctx)
			if got != tc.want {
				t.Fatalf("EvaluateBool(%+v) = %v (res=%+v), want %v", tc.ctx, got, res, tc.want)
			}
		})
	}
}

func TestFlagdClientLiveHTTPMock(t *testing.T) {
	var gotPath string
	var gotBody struct {
		Context FlagdContext `json:"context"`
	}
	var returnValue any = true

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		if r.Method != http.MethodPost {
			t.Errorf("method = %s, want POST", r.Method)
		}
		if err := json.NewDecoder(r.Body).Decode(&gotBody); err != nil {
			t.Errorf("decode body: %v", err)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"key":     FlagZitadelSSOEnabled,
			"value":   returnValue,
			"variant": "remote",
			"reason":  ReasonTargetingMatch,
		})
	}))
	defer srv.Close()

	client, err := NewFlagdClient(srv.URL, WithFlagdHTTPClient(srv.Client()))
	if err != nil {
		t.Fatalf("NewFlagdClient: %v", err)
	}

	// Remote true allows even external@gmail.com.
	allowed, res := client.EvaluateBool(context.Background(), FlagZitadelSSOEnabled, FlagdContext{
		TargetingKey: "ext-1",
		Email:        "External@Gmail.com",
		Role:         "tenant",
		Env:          "sit",
	})
	if !allowed || res.Variant != "remote" {
		t.Fatalf("expected remote true, got allowed=%v res=%+v", allowed, res)
	}
	if gotPath != "/ofrep/v1/evaluate/flags/"+FlagZitadelSSOEnabled {
		t.Fatalf("path = %q", gotPath)
	}
	if gotBody.Context.TargetingKey != "ext-1" ||
		gotBody.Context.Email != "external@gmail.com" ||
		gotBody.Context.EmailDomain != "gmail.com" ||
		gotBody.Context.Role != "tenant" ||
		gotBody.Context.Env != "sit" {
		t.Fatalf("unexpected context payload: %+v", gotBody.Context)
	}

	// Remote false overrides local allow (kill switch).
	returnValue = false
	allowed, res = client.EvaluateBool(context.Background(), FlagZitadelSSOEnabled, FlagdContext{
		TargetingKey: "adm-1",
		Email:        "admin@svc.plus",
		Role:         "admin",
		Env:          "prod",
	})
	if allowed || res.Variant != "remote" {
		t.Fatalf("expected remote false kill switch, got allowed=%v res=%+v", allowed, res)
	}
}

func TestFlagdClientUnreachableAndErrorFallback(t *testing.T) {
	statusSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer statusSrv.Close()

	badJSONSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{invalid-json`))
	}))
	defer badJSONSrv.Close()

	slowSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(150 * time.Millisecond)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"key":"iam.zitadel_sso_enabled","value":true,"reason":"TARGETING_MATCH"}`))
	}))
	defer slowSrv.Close()

	closedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	closedURL := closedSrv.URL
	closedSrv.Close()

	cases := []struct {
		name    string
		url     string
		timeout time.Duration
	}{
		{name: "unreachable", url: closedURL, timeout: 200 * time.Millisecond},
		{name: "503 status", url: statusSrv.URL, timeout: 200 * time.Millisecond},
		{name: "malformed json", url: badJSONSrv.URL, timeout: 200 * time.Millisecond},
		{name: "timeout", url: slowSrv.URL, timeout: 40 * time.Millisecond},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			client, err := NewFlagdClient(tc.url, WithFlagdTimeout(tc.timeout))
			if err != nil {
				t.Fatalf("NewFlagdClient: %v", err)
			}
			// External user must fail closed to false.
			if allowed, res := client.EvaluateBool(context.Background(), FlagZitadelSSOEnabled, FlagdContext{
				Email: "external@gmail.com",
				Role:  "tenant",
			}); allowed || res.Reason != ReasonDefault {
				t.Fatalf("expected external fail-closed false/DEFAULT, got allowed=%v res=%+v", allowed, res)
			}
			// Internal domain falls back to embedded rule (allow).
			if allowed, res := client.EvaluateBool(context.Background(), FlagZitadelSSOEnabled, FlagdContext{
				Email: "dev@svc.plus",
				Role:  "tenant",
			}); !allowed || res.Reason != ReasonTargetingMatch {
				t.Fatalf("expected dev@svc.plus local fallback allow, got allowed=%v res=%+v", allowed, res)
			}
		})
	}
}
