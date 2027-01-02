package ofrep

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// SelfHostedAdapter evaluates flags locally using deterministic SHA-256 monotonic
// bucketing against flags.rules.yaml, or optionally delegates to a flagd OFREP URL.
type SelfHostedAdapter struct {
	rules      *RuleSet
	flagdURL   string
	httpClient *http.Client
}

// NewSelfHostedAdapter constructs a SelfHostedAdapter.
func NewSelfHostedAdapter(rules *RuleSet, flagdURL string, httpClient *http.Client) *SelfHostedAdapter {
	if httpClient == nil {
		httpClient = &http.Client{}
	}
	return &SelfHostedAdapter{
		rules:      rules,
		flagdURL:   strings.TrimRight(strings.TrimSpace(flagdURL), "/"),
		httpClient: httpClient,
	}
}

func (a *SelfHostedAdapter) ID() BackendID {
	return BackendSelfHosted
}

// ComputeBucket returns a deterministic percentage in [0, 100) using the
// cross-language SHA-256 formula shared with Portal Node.js.
func ComputeBucket(flagKey, targetingKey string) float64 {
	sum := sha256.Sum256([]byte(flagKey + ":" + targetingKey))
	raw := binary.BigEndian.Uint32(sum[:4])
	return float64(raw%10000) / 100.0
}

func (a *SelfHostedAdapter) EvaluateFlag(ctx context.Context, entry FlagDefinition, tc TrustedContext) (EvaluationResult, error) {
	if a.flagdURL != "" {
		return a.evaluateFlagd(ctx, entry, tc)
	}
	return a.evaluateLocal(entry, tc), nil
}

func (a *SelfHostedAdapter) EvaluateAllPublicFlags(ctx context.Context, entries []FlagDefinition, tc TrustedContext) (BulkEvaluationResult, error) {
	if a.flagdURL != "" {
		return a.evaluateAllFlagd(ctx, entries, tc)
	}
	results := make([]EvaluationResult, 0, len(entries))
	for _, entry := range entries {
		results = append(results, a.evaluateLocal(entry, tc))
	}
	rev := ""
	if a.rules != nil {
		rev = a.rules.Revision
	}
	return BulkEvaluationResult{
		Flags:           results,
		BackendRevision: rev,
	}, nil
}

func (a *SelfHostedAdapter) HealthCheck(ctx context.Context) BackendHealth {
	start := time.Now()
	if a.flagdURL == "" {
		rev := ""
		if a.rules != nil {
			rev = a.rules.Revision
		}
		return BackendHealth{
			Backend:   BackendSelfHosted,
			Healthy:   true,
			LatencyMs: time.Since(start).Milliseconds(),
			Revision:  rev,
			Message:   "embedded rules ready",
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.flagdURL+"/healthz", nil)
	if err != nil {
		return BackendHealth{Backend: BackendSelfHosted, Healthy: false, LatencyMs: time.Since(start).Milliseconds(), Message: "invalid flagd request"}
	}
	resp, err := a.httpClient.Do(req)
	if err != nil {
		return BackendHealth{Backend: BackendSelfHosted, Healthy: false, LatencyMs: time.Since(start).Milliseconds(), Message: "flagd unreachable"}
	}
	defer func() { _ = resp.Body.Close() }()
	return BackendHealth{
		Backend:   BackendSelfHosted,
		Healthy:   resp.StatusCode >= 200 && resp.StatusCode < 300,
		LatencyMs: time.Since(start).Milliseconds(),
	}
}

func (a *SelfHostedAdapter) evaluateLocal(entry FlagDefinition, tc TrustedContext) EvaluationResult {
	meta := map[string]any{}
	if a.rules != nil && a.rules.Revision != "" {
		meta["flagSetRevision"] = a.rules.Revision
	}

	if a.rules == nil {
		return EvaluationResult{Key: entry.Key, Value: entry.DefaultValue, Reason: ReasonDefault, Metadata: meta}
	}
	rule, ok := a.rules.Rules[entry.Key]
	if !ok {
		return EvaluationResult{Key: entry.Key, Value: entry.DefaultValue, Reason: ReasonDefault, Metadata: meta}
	}
	// 1. Kill switch.
	if !rule.Enabled {
		return EvaluationResult{
			Key:      entry.Key,
			Value:    entry.DefaultValue,
			Variant:  rule.DefaultVariant,
			Reason:   ReasonDisabled,
			Metadata: meta,
		}
	}
	// 2. Ordered rules with monotonic rollout fall-through.
	bucket := ComputeBucket(entry.Key, tc.TargetingKey)
	for _, tr := range rule.Rules {
		if !conditionsMatch(tr.Conditions, tc) {
			continue
		}
		if bucket < tr.RolloutPercent {
			reason := ReasonTargetingMatch
			if len(tr.Conditions) == 0 && tr.RolloutPercent < 100 {
				reason = ReasonSplit
			}
			val, exists := entry.Variants[tr.Variant]
			if !exists {
				val = entry.DefaultValue
			}
			return EvaluationResult{
				Key:      entry.Key,
				Value:    val,
				Variant:  tr.Variant,
				Reason:   reason,
				Metadata: meta,
			}
		}
	}
	// 3. Default variant.
	val, exists := entry.Variants[rule.DefaultVariant]
	if !exists {
		val = entry.DefaultValue
	}
	return EvaluationResult{
		Key:      entry.Key,
		Value:    val,
		Variant:  rule.DefaultVariant,
		Reason:   ReasonDefault,
		Metadata: meta,
	}
}

func conditionsMatch(conditions []RuleCondition, tc TrustedContext) bool {
	for _, cond := range conditions {
		attr, ok := resolveTrustedAttr(cond.Attribute, tc)
		if !ok {
			return false
		}
		switch cond.Operator {
		case "eq":
			if attr != cond.Value {
				return false
			}
		case "in":
			matched := false
			for _, candidate := range cond.Values {
				if attr == candidate {
					matched = true
					break
				}
			}
			if !matched {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func resolveTrustedAttr(name string, tc TrustedContext) (string, bool) {
	switch name {
	case "targetingKey":
		return tc.TargetingKey, tc.TargetingKey != ""
	case "userId":
		return tc.UserID, tc.UserID != ""
	case "tenantId":
		return tc.TenantID, tc.TenantID != ""
	case "email":
		email := strings.ToLower(strings.TrimSpace(tc.Email))
		return email, email != ""
	case "email_domain":
		domain := strings.ToLower(strings.TrimSpace(tc.EmailDomain))
		if domain == "" {
			domain = EmailDomainOf(tc.Email)
		}
		return domain, domain != ""
	case "role":
		return tc.Role, tc.Role != ""
	case "plan":
		return tc.Plan, tc.Plan != ""
	case "environment":
		return tc.Environment, tc.Environment != ""
	case "isInternal":
		if tc.IsInternal {
			return "true", true
		}
		return "false", true
	case "authenticated":
		if tc.Authenticated {
			return "true", true
		}
		return "false", true
	default:
		if tc.ClientAttrs != nil {
			v, ok := tc.ClientAttrs[name]
			return v, ok
		}
		return "", false
	}
}

func (a *SelfHostedAdapter) evaluateFlagd(ctx context.Context, entry FlagDefinition, tc TrustedContext) (EvaluationResult, error) {
	payload, err := json.Marshal(map[string]any{"context": trustedContextToOFREPMap(tc)})
	if err != nil {
		return EvaluationResult{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.flagdURL+"/ofrep/v1/evaluate/flags/"+entry.Key, bytes.NewReader(payload))
	if err != nil {
		return EvaluationResult{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	resp, err := a.httpClient.Do(req)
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
	out.Key = entry.Key
	return out, nil
}

func (a *SelfHostedAdapter) evaluateAllFlagd(ctx context.Context, entries []FlagDefinition, tc TrustedContext) (BulkEvaluationResult, error) {
	payload, err := json.Marshal(map[string]any{"context": trustedContextToOFREPMap(tc)})
	if err != nil {
		return BulkEvaluationResult{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.flagdURL+"/ofrep/v1/evaluate/flags", bytes.NewReader(payload))
	if err != nil {
		return BulkEvaluationResult{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	resp, err := a.httpClient.Do(req)
	if err != nil {
		return BulkEvaluationResult{}, fmt.Errorf("flagd bulk request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return BulkEvaluationResult{}, fmt.Errorf("flagd bulk returned status %d", resp.StatusCode)
	}
	var decoded struct {
		Flags []EvaluationResult `json:"flags"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&decoded); err != nil {
		return BulkEvaluationResult{}, fmt.Errorf("flagd bulk decode failed: %w", err)
	}
	allowed := make(map[string]struct{}, len(entries))
	for _, e := range entries {
		allowed[e.Key] = struct{}{}
	}
	filtered := make([]EvaluationResult, 0, len(entries))
	for _, f := range decoded.Flags {
		if _, ok := allowed[f.Key]; ok {
			filtered = append(filtered, f)
		}
	}
	return BulkEvaluationResult{Flags: filtered}, nil
}

// EmailDomainOf returns the lowercased domain part of email, or "" if absent.
func EmailDomainOf(email string) string {
	normalized := strings.ToLower(strings.TrimSpace(email))
	at := strings.LastIndex(normalized, "@")
	if at < 0 || at+1 >= len(normalized) {
		return ""
	}
	return normalized[at+1:]
}

func trustedContextToOFREPMap(tc TrustedContext) map[string]any {
	out := map[string]any{
		"targetingKey":  tc.TargetingKey,
		"authenticated": tc.Authenticated,
		"role":          tc.Role,
		"isInternal":    tc.IsInternal,
		"environment":   tc.Environment,
	}
	if tc.UserID != "" {
		out["userId"] = tc.UserID
	}
	if tc.TenantID != "" {
		out["tenantId"] = tc.TenantID
	}
	if tc.Plan != "" {
		out["plan"] = tc.Plan
	}
	if email := strings.ToLower(strings.TrimSpace(tc.Email)); email != "" {
		out["email"] = email
		if domain := strings.ToLower(strings.TrimSpace(tc.EmailDomain)); domain != "" {
			out["email_domain"] = domain
		} else if derived := EmailDomainOf(email); derived != "" {
			out["email_domain"] = derived
		}
	} else if domain := strings.ToLower(strings.TrimSpace(tc.EmailDomain)); domain != "" {
		out["email_domain"] = domain
	}
	for k, v := range tc.ClientAttrs {
		out[k] = v
	}
	return out
}
