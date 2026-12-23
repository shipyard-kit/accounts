package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGenerateIsDeterministicAndClientFree(t *testing.T) {
	specPath := filepath.Join("..", "..", defaultSpecPath)
	first, err := generateFromFile(specPath)
	if err != nil {
		t.Fatalf("first generation failed: %v", err)
	}
	second, err := generateFromFile(specPath)
	if err != nil {
		t.Fatalf("second generation failed: %v", err)
	}
	if !bytes.Equal(first.goBytes, second.goBytes) {
		t.Fatalf("Go output is not deterministic")
	}
	if !bytes.Equal(first.tsBytes, second.tsBytes) {
		t.Fatalf("TypeScript output is not deterministic")
	}

	goSrc := string(first.goBytes)
	for _, forbidden := range []string{"net/http", "http.Client", "http.Request", "http.Response"} {
		if strings.Contains(goSrc, forbidden) {
			t.Fatalf("generated Go types must not contain %q", forbidden)
		}
	}

	tsSrc := string(first.tsBytes)
	for _, forbidden := range []string{"fetch(", "axios", "XMLHttpRequest", "export class ", "export function "} {
		if strings.Contains(tsSrc, forbidden) {
			t.Fatalf("generated TypeScript types must not contain %q", forbidden)
		}
	}
}

func TestCheckModeDetectsZeroDriftAndMismatch(t *testing.T) {
	repoRoot := filepath.Join("..", "..")
	t.Chdir(repoRoot)
	cfg := config{
		specPath: defaultSpecPath,
		goOut:    defaultGoOut,
		tsOut:    defaultTSOut,
		check:    true,
	}
	if err := run(cfg); err != nil {
		t.Fatalf("expected zero drift for committed files, got: %v", err)
	}

	tmpDir := t.TempDir()
	driftedGo := filepath.Join(tmpDir, "types.gen.go")
	if err := os.WriteFile(driftedGo, []byte("// drifted\n"), 0o644); err != nil {
		t.Fatalf("write temp drifted file: %v", err)
	}
	cfg.goOut = driftedGo
	if err := run(cfg); err == nil {
		t.Fatalf("expected --check to fail on drifted Go file")
	}
}

func TestToGoIdent(t *testing.T) {
	cases := map[string]string{
		"tenant_id":                     "TenantID",
		"capability_ids":                "CapabilityIDs",
		"api_version":                   "APIVersion",
		"expected_min_decision_version": "ExpectedMinDecisionVersion",
		"admin_grant":                   "AdminGrant",
		"self_hosted":                   "SelfHosted",
	}
	for in, want := range cases {
		if got := toGoIdent(in); got != want {
			t.Errorf("toGoIdent(%q) = %q, want %q", in, got, want)
		}
	}
}
