package corev1types_test

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"account/pkg/corev1types"

	"gopkg.in/yaml.v3"
)

func repoRoot(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	return filepath.Clean(filepath.Join(wd, "..", ".."))
}

func TestDriftGuardCLI(t *testing.T) {
	root := repoRoot(t)
	cmd := exec.Command("go", "run", "./cmd/corev1gen", "--check")
	cmd.Dir = root
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("corev1gen --check failed: %v\n%s", err, out)
	}
}

func TestRoundTripRequiredAndNullableFields(t *testing.T) {
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)

	t.Run("PrincipalResponse nullable delegation preserved", func(t *testing.T) {
		in := corev1types.PrincipalResponse{
			SubjectID:  "sub_1",
			TenantID:   "ten_1",
			Roles:      []string{"owner"},
			Scopes:     []string{"entitlements:read"},
			Delegation: nil,
			ExpiresAt:  now,
		}
		raw, err := json.Marshal(in)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		var m map[string]any
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatalf("unmarshal map: %v", err)
		}
		val, exists := m["delegation"]
		if !exists || val != nil {
			t.Fatalf("expected required nullable field delegation=null, exists=%v val=%v raw=%s", exists, val, raw)
		}
		var out corev1types.PrincipalResponse
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatalf("unmarshal struct: %v", err)
		}
		if out.SubjectID != in.SubjectID || out.TenantID != in.TenantID || !out.ExpiresAt.Equal(now) || out.Delegation != nil {
			t.Fatalf("round-trip mismatch: got %+v, want %+v", out, in)
		}
	})

	t.Run("EntitlementCheckResponse enums quotas and null valid_until", func(t *testing.T) {
		limit := int64(1000)
		in := corev1types.EntitlementCheckResponse{
			Allowed:         true,
			ReasonCode:      corev1types.EntitlementCheckResponseReasonCodeAllowed,
			TenantID:        "ten_1",
			ProductID:       "xconnect",
			Action:          "connect",
			Status:          corev1types.EntitlementStatusActive,
			AllowedActions:  []string{"connect"},
			Quotas:          map[string]corev1types.QuotaAllowance{"seats": {Limit: &limit, Unit: "seats"}},
			ValidUntil:      nil,
			Source:          corev1types.EntitlementSourceSubscription,
			DecisionVersion: 7,
		}
		raw, err := json.Marshal(in)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		if !bytes.Contains(raw, []byte(`"valid_until":null`)) {
			t.Fatalf("expected valid_until:null in JSON, got %s", raw)
		}
		var out corev1types.EntitlementCheckResponse
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if out.ReasonCode != corev1types.EntitlementCheckResponseReasonCodeAllowed ||
			out.Status != corev1types.EntitlementStatusActive ||
			out.Source != corev1types.EntitlementSourceSubscription ||
			out.DecisionVersion != 7 ||
			out.Quotas["seats"].Limit == nil || *out.Quotas["seats"].Limit != 1000 ||
			out.Quotas["seats"].Remaining != nil {
			t.Fatalf("round-trip mismatch: got %+v", out)
		}
	})

	t.Run("UsageEventBatchResponse partial failure and ErrorEnvelope", func(t *testing.T) {
		in := corev1types.UsageEventBatchResponse{
			AcceptedCount:  1,
			DuplicateCount: 1,
			RejectedCount:  1,
			Results: []corev1types.UsageEventItemResult{
				{EventID: "ev_1", Status: corev1types.UsageEventItemResultStatusAccepted},
				{EventID: "ev_2", Status: corev1types.UsageEventItemResultStatusDuplicate},
				{
					EventID: "ev_3",
					Status:  corev1types.UsageEventItemResultStatusRejected,
					Error: &corev1types.ErrorDetail{
						Code:      "invalid_event",
						Message:   "quantity must be non-negative",
						Retryable: false,
						RequestID: "req_123",
						Details:   map[string]any{"field": "quantity"},
					},
				},
			},
		}
		raw, err := json.Marshal(in)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		var out corev1types.UsageEventBatchResponse
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if len(out.Results) != 3 || out.Results[0].Error != nil || out.Results[2].Error == nil || out.Results[2].Error.Code != "invalid_event" {
			t.Fatalf("round-trip mismatch: got %+v", out)
		}
	})

	t.Run("AuditEventListResponse nullable next_cursor", func(t *testing.T) {
		in := corev1types.AuditEventListResponse{
			Items: []corev1types.AuditEvent{{
				EventID:    "aud_1",
				TenantID:   "ten_1",
				ProductID:  "xconnect",
				ActorID:    "sub_1",
				Source:     "accounts",
				OccurredAt: now,
				RequestID:  "req_1",
			}},
			NextCursor: nil,
			HasMore:    false,
		}
		raw, err := json.Marshal(in)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		if !bytes.Contains(raw, []byte(`"next_cursor":null`)) {
			t.Fatalf("expected next_cursor:null in JSON, got %s", raw)
		}
		var out corev1types.AuditEventListResponse
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if len(out.Items) != 1 || out.NextCursor != nil || out.HasMore {
			t.Fatalf("round-trip mismatch: got %+v", out)
		}
	})

	t.Run("TenantSwitchResponse const fields", func(t *testing.T) {
		in := corev1types.TenantSwitchResponse{
			Principal: corev1types.PrincipalResponse{
				SubjectID: "sub_1",
				TenantID:  "ten_2",
				Roles:     []string{"member"},
				Scopes:    []string{"profile"},
				ExpiresAt: now,
			},
			AccessToken: "tok_123",
			TokenType:   "Bearer",
			ExpiresAt:   now,
			Reissued:    true,
		}
		raw, err := json.Marshal(in)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		var out corev1types.TenantSwitchResponse
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if out.TokenType != "Bearer" || !out.Reissued {
			t.Fatalf("round-trip mismatch: got %+v", out)
		}
	})
}

func TestGeneratedFilesCoverAllSchemasAndHaveNoClientCode(t *testing.T) {
	root := repoRoot(t)
	specRaw, err := os.ReadFile(filepath.Join(root, "api", "openapi", "core-v1.yaml"))
	if err != nil {
		t.Fatalf("read spec: %v", err)
	}
	var spec struct {
		Components struct {
			Schemas map[string]any `yaml:"schemas"`
		} `yaml:"components"`
	}
	if err := yaml.Unmarshal(specRaw, &spec); err != nil {
		t.Fatalf("unmarshal spec: %v", err)
	}
	if len(spec.Components.Schemas) == 0 {
		t.Fatalf("spec contains no components.schemas")
	}

	goRaw, err := os.ReadFile(filepath.Join(root, "pkg", "corev1types", "types.gen.go"))
	if err != nil {
		t.Fatalf("read types.gen.go: %v", err)
	}
	goSrc := string(goRaw)
	if strings.Contains(goSrc, "net/http") {
		t.Fatalf("types.gen.go must not import net/http")
	}

	tsRaw, err := os.ReadFile(filepath.Join(root, "sdk", "typescript", "core-v1.gen.ts"))
	if err != nil {
		t.Fatalf("read core-v1.gen.ts: %v", err)
	}
	tsSrc := string(tsRaw)
	for _, forbidden := range []string{"fetch(", "axios", "XMLHttpRequest", "export function ", "export class "} {
		if strings.Contains(tsSrc, forbidden) {
			t.Fatalf("core-v1.gen.ts must not contain %q", forbidden)
		}
	}

	for name := range spec.Components.Schemas {
		if !strings.Contains(goSrc, "type "+name+" ") {
			t.Errorf("missing Go declaration for schema %s", name)
		}
		if !strings.Contains(tsSrc, "export interface "+name+" ") && !strings.Contains(tsSrc, "export type "+name+" ") {
			t.Errorf("missing TypeScript declaration for schema %s", name)
		}
	}

	validateTypeScriptStructure(t, tsSrc)
}

func validateTypeScriptStructure(t *testing.T, tsSrc string) {
	t.Helper()

	openBraces := strings.Count(tsSrc, "{")
	closeBraces := strings.Count(tsSrc, "}")
	if openBraces != closeBraces {
		t.Fatalf("unbalanced braces in core-v1.gen.ts: open=%d close=%d", openBraces, closeBraces)
	}

	declRe := regexp.MustCompile(`(?m)^export (?:interface|type) ([A-Za-z0-9_]+)`)
	matches := declRe.FindAllStringSubmatch(tsSrc, -1)
	declared := make(map[string]bool, len(matches))
	for _, m := range matches {
		name := m[1]
		if declared[name] {
			t.Errorf("duplicate TypeScript declaration: %s", name)
		}
		declared[name] = true
	}

	// Ensure every non-builtin PascalCase type reference resolves to a declared symbol.
	builtins := map[string]bool{"Record": true}
	propRe := regexp.MustCompile(`(?m)^\s+[a-z_][a-z0-9_]*\??:\s*([^;]+);`)
	identRe := regexp.MustCompile(`\b[A-Z][A-Za-z0-9_]*\b`)
	for _, pm := range propRe.FindAllStringSubmatch(tsSrc, -1) {
		typeExpr := pm[1]
		if strings.HasPrefix(typeExpr, `"`) {
			continue
		}
		for _, tok := range identRe.FindAllString(typeExpr, -1) {
			if builtins[tok] {
				continue
			}
			if !declared[tok] {
				t.Errorf("unresolved TypeScript type reference %q in %q", tok, typeExpr)
			}
		}
	}
}
