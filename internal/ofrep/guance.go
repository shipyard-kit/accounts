package ofrep

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// GuanceAdapter calls Guance DataWay's OFREP v1 wire protocol directly over
// stdlib net/http (zero proprietary vendor APM SDKs, zero token leakage).
type GuanceAdapter struct {
	endpoint    string
	environment string
	project     string
	token       string
	httpClient  *http.Client
}

// GuanceConfig configures GuanceAdapter from environment variables.
type GuanceConfig struct {
	Endpoint    string
	Environment string
	Project     string
	ClientToken string
	HTTPClient  *http.Client
}

// NewGuanceAdapter creates a GuanceAdapter.
func NewGuanceAdapter(cfg GuanceConfig) *GuanceAdapter {
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{}
	}
	return &GuanceAdapter{
		endpoint:    strings.TrimRight(strings.TrimSpace(cfg.Endpoint), "/"),
		environment: strings.TrimSpace(cfg.Environment),
		project:     strings.TrimSpace(cfg.Project),
		token:       strings.TrimSpace(cfg.ClientToken),
		httpClient:  client,
	}
}

func (g *GuanceAdapter) ID() BackendID {
	return BackendGuance
}

func (g *GuanceAdapter) configured() error {
	if g.endpoint == "" || g.environment == "" || g.token == "" {
		return errors.New("guance adapter not configured")
	}
	return nil
}

func (g *GuanceAdapter) buildURL(pathSuffix string) string {
	q := url.Values{}
	q.Set("environment", g.environment)
	q.Set("to_headless", "true")
	if g.project != "" {
		q.Set("project", g.project)
	}
	return g.endpoint + pathSuffix + "?" + q.Encode()
}

func (g *GuanceAdapter) setHeaders(req *http.Request) {
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("x-token", g.token)
	// DataWay rejects the optional SDK marker "go" with INVALID_SCOPE.
	// Use the Go HTTP transport user agent, as this is a direct OFREP client.
}

func (g *GuanceAdapter) EvaluateFlag(ctx context.Context, entry FlagDefinition, tc TrustedContext) (EvaluationResult, error) {
	if err := g.configured(); err != nil {
		return EvaluationResult{}, err
	}
	body, err := json.Marshal(map[string]any{"context": trustedContextToOFREPMap(tc)})
	if err != nil {
		return EvaluationResult{}, errors.New("guance marshal context failed")
	}
	target := g.buildURL("/v1/gfeature/ofrep/v1/evaluate/flags/" + url.PathEscape(entry.Key))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		return EvaluationResult{}, errors.New("guance request construction failed")
	}
	g.setHeaders(req)

	resp, err := g.httpClient.Do(req)
	if err != nil {
		return EvaluationResult{}, errors.New("guance evaluation request failed")
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return EvaluationResult{}, fmt.Errorf("guance evaluation returned HTTP %d", resp.StatusCode)
	}
	var out EvaluationResult
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return EvaluationResult{}, errors.New("guance evaluation decode failed")
	}
	out.Key = entry.Key
	if out.Reason == "" {
		out.Reason = ReasonStatic
	}
	return out, nil
}

func (g *GuanceAdapter) EvaluateAllPublicFlags(ctx context.Context, entries []FlagDefinition, tc TrustedContext) (BulkEvaluationResult, error) {
	if err := g.configured(); err != nil {
		return BulkEvaluationResult{}, err
	}
	body, err := json.Marshal(map[string]any{"context": trustedContextToOFREPMap(tc)})
	if err != nil {
		return BulkEvaluationResult{}, errors.New("guance marshal context failed")
	}
	target := g.buildURL("/v1/gfeature/ofrep/v1/evaluate/flags")
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		return BulkEvaluationResult{}, errors.New("guance bulk request construction failed")
	}
	g.setHeaders(req)

	resp, err := g.httpClient.Do(req)
	if err != nil {
		return BulkEvaluationResult{}, errors.New("guance bulk evaluation request failed")
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return BulkEvaluationResult{}, fmt.Errorf("guance bulk evaluation returned HTTP %d", resp.StatusCode)
	}
	var decoded struct {
		Flags []EvaluationResult `json:"flags"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&decoded); err != nil {
		return BulkEvaluationResult{}, errors.New("guance bulk evaluation decode failed")
	}
	byKey := make(map[string]EvaluationResult, len(decoded.Flags))
	for _, f := range decoded.Flags {
		byKey[f.Key] = f
	}
	// Strictly project only declared public flags, falling back to schema default for omitted keys.
	results := make([]EvaluationResult, 0, len(entries))
	for _, entry := range entries {
		if f, ok := byKey[entry.Key]; ok {
			if f.Reason == "" {
				f.Reason = ReasonStatic
			}
			results = append(results, f)
			continue
		}
		results = append(results, EvaluationResult{
			Key:    entry.Key,
			Value:  entry.DefaultValue,
			Reason: ReasonDefault,
		})
	}
	return BulkEvaluationResult{
		Flags:           results,
		BackendRevision: g.environment,
	}, nil
}

func (g *GuanceAdapter) HealthCheck(ctx context.Context) BackendHealth {
	start := time.Now()
	if err := g.configured(); err != nil {
		return BackendHealth{
			Backend:   BackendGuance,
			Healthy:   false,
			LatencyMs: time.Since(start).Milliseconds(),
			Message:   "guance not configured",
		}
	}
	target := g.buildURL("/v1/gfeature/healthz")
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return BackendHealth{Backend: BackendGuance, Healthy: false, LatencyMs: time.Since(start).Milliseconds(), Message: "invalid health request"}
	}
	g.setHeaders(req)
	resp, err := g.httpClient.Do(req)
	if err != nil {
		return BackendHealth{Backend: BackendGuance, Healthy: false, LatencyMs: time.Since(start).Milliseconds(), Message: "guance unreachable"}
	}
	defer func() { _ = resp.Body.Close() }()
	return BackendHealth{
		Backend:   BackendGuance,
		Healthy:   resp.StatusCode >= 200 && resp.StatusCode < 300,
		LatencyMs: time.Since(start).Milliseconds(),
		Revision:  g.environment,
	}
}
