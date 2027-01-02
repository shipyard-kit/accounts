package ofrep

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"
)

const (
	// DefaultFlagdTimeout is the per-call HTTP timeout for external flagd OFREP evaluations.
	DefaultFlagdTimeout = 800 * time.Millisecond
	// FlagZitadelSSOEnabled is the fail-closed feature flag gating Zitadel OIDC SSO login.
	FlagZitadelSSOEnabled = "iam.zitadel_sso_enabled"
)

// FlagdContext is the OFREP v1 evaluation context sent to external flagd.
type FlagdContext struct {
	TargetingKey string `json:"targetingKey"`
	Email        string `json:"email"`
	EmailDomain  string `json:"email_domain"`
	Role         string `json:"role"`
	Env          string `json:"env"`
}

// FlagdClient evaluates flags via an optional external flagd OFREP v1 endpoint
// with fail-closed fallback to the embedded in-process OFREP evaluator.
type FlagdClient struct {
	baseURL    string
	timeout    time.Duration
	httpClient *http.Client
	schema     *Schema
	local      *SelfHostedAdapter
}

// FlagdClientOption customizes FlagdClient construction.
type FlagdClientOption func(*FlagdClient)

// WithFlagdTimeout overrides the default 800ms request timeout.
func WithFlagdTimeout(timeout time.Duration) FlagdClientOption {
	return func(c *FlagdClient) {
		if timeout > 0 {
			c.timeout = timeout
		}
	}
}

// WithFlagdHTTPClient overrides the HTTP client used to call flagd.
func WithFlagdHTTPClient(client *http.Client) FlagdClientOption {
	return func(c *FlagdClient) {
		if client != nil {
			c.httpClient = client
		}
	}
}

// WithFlagdSchemaAndRules overrides the embedded schema/rules used for local evaluation and fallback.
func WithFlagdSchemaAndRules(schema *Schema, rules *RuleSet) FlagdClientOption {
	return func(c *FlagdClient) {
		if schema != nil {
			c.schema = schema
		}
		if rules != nil {
			c.local = NewSelfHostedAdapter(rules, "", nil)
		}
	}
}

// NewFlagdClient constructs a FlagdClient. When flagdURL is empty, evaluations
// run directly against the embedded in-process OFREP evaluator.
func NewFlagdClient(flagdURL string, opts ...FlagdClientOption) (*FlagdClient, error) {
	c := &FlagdClient{
		baseURL: strings.TrimRight(strings.TrimSpace(flagdURL), "/"),
		timeout: DefaultFlagdTimeout,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(c)
		}
	}
	if c.schema == nil || c.local == nil {
		schema, rules, err := LoadEmbeddedSchema()
		if err != nil {
			return nil, err
		}
		if c.schema == nil {
			c.schema = schema
		}
		if c.local == nil {
			c.local = NewSelfHostedAdapter(rules, "", nil)
		}
	}
	if c.httpClient == nil {
		c.httpClient = &http.Client{Timeout: c.timeout}
	}
	return c, nil
}

// BaseURL returns the normalized external flagd OFREP URL (empty when local-only).
func (c *FlagdClient) BaseURL() string {
	if c == nil {
		return ""
	}
	return c.baseURL
}

// EvaluateBool evaluates a boolean flag. When FLAGD_OFREP_URL is configured, it
// POSTs to /ofrep/v1/evaluate/flags/<flagKey> with an 800ms timeout and falls
// back (fail-closed) to the in-process OFREP evaluator on network, non-200,
// decode, or non-boolean response errors.
func (c *FlagdClient) EvaluateBool(ctx context.Context, flagKey string, evalCtx FlagdContext) (bool, EvaluationResult) {
	if c == nil {
		return false, EvaluationResult{
			Key:       flagKey,
			Value:     false,
			Reason:    ReasonError,
			ErrorCode: ErrorCodeProviderNotReady,
		}
	}
	if ctx == nil {
		ctx = context.Background()
	}

	normalized := normalizeFlagdContext(evalCtx)
	if c.baseURL != "" {
		res, err := c.callFlagd(ctx, flagKey, normalized)
		if err == nil {
			if val, ok := res.Value.(bool); ok {
				return val, res
			}
			err = fmt.Errorf("flagd returned non-boolean value %T for %s", res.Value, flagKey)
		}
		slog.WarnContext(ctx, "flagd_ofrep_fallback",
			"flag", flagKey,
			"err", err.Error(),
		)
	}

	res := c.evaluateLocal(flagKey, normalized)
	val, ok := res.Value.(bool)
	if !ok {
		return false, EvaluationResult{
			Key:       flagKey,
			Value:     false,
			Reason:    ReasonError,
			ErrorCode: ErrorCodeTypeMismatch,
		}
	}
	return val, res
}

func normalizeFlagdContext(in FlagdContext) FlagdContext {
	email := strings.ToLower(strings.TrimSpace(in.Email))
	domain := strings.ToLower(strings.TrimSpace(in.EmailDomain))
	if domain == "" {
		domain = EmailDomainOf(email)
	}
	targetingKey := strings.TrimSpace(in.TargetingKey)
	if targetingKey == "" {
		targetingKey = email
	}
	role := strings.ToLower(strings.TrimSpace(in.Role))
	env := strings.TrimSpace(in.Env)
	if env == "" {
		env = "prod"
	}
	return FlagdContext{
		TargetingKey: targetingKey,
		Email:        email,
		EmailDomain:  domain,
		Role:         role,
		Env:          env,
	}
}

func (c *FlagdClient) callFlagd(ctx context.Context, flagKey string, evalCtx FlagdContext) (EvaluationResult, error) {
	callCtx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()

	body, err := json.Marshal(map[string]any{
		"context": evalCtx,
	})
	if err != nil {
		return EvaluationResult{}, fmt.Errorf("marshal flagd context: %w", err)
	}

	endpoint := c.baseURL + "/ofrep/v1/evaluate/flags/" + flagKey
	req, err := http.NewRequestWithContext(callCtx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return EvaluationResult{}, fmt.Errorf("build flagd request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return EvaluationResult{}, fmt.Errorf("flagd request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return EvaluationResult{}, fmt.Errorf("flagd returned status %d", resp.StatusCode)
	}

	var out EvaluationResult
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return EvaluationResult{}, fmt.Errorf("flagd decode failed: %w", err)
	}
	if strings.TrimSpace(out.ErrorCode) != "" {
		return EvaluationResult{}, fmt.Errorf("flagd errorCode %s", out.ErrorCode)
	}
	out.Key = flagKey
	return out, nil
}

func (c *FlagdClient) evaluateLocal(flagKey string, evalCtx FlagdContext) EvaluationResult {
	entry, ok := c.schema.Flag(flagKey)
	if !ok {
		return EvaluationResult{
			Key:       flagKey,
			Value:     false,
			Reason:    ReasonError,
			ErrorCode: ErrorCodeFlagNotFound,
		}
	}
	tc := TrustedContext{
		TargetingKey: evalCtx.TargetingKey,
		Email:        evalCtx.Email,
		EmailDomain:  evalCtx.EmailDomain,
		Role:         evalCtx.Role,
		Environment:  evalCtx.Env,
	}
	return c.local.evaluateLocal(entry, tc)
}
