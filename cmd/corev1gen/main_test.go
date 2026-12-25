package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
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
	if !bytes.Equal(first.mcpBytes, second.mcpBytes) {
		t.Fatalf("MCP manifest output is not deterministic")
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
		mcpOut:   defaultMCPOut,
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

	cfg.goOut = defaultGoOut
	driftedMCP := filepath.Join(tmpDir, "core-v1-tools.gen.json")
	if err := os.WriteFile(driftedMCP, []byte("{}\n"), 0o644); err != nil {
		t.Fatalf("write temp drifted MCP file: %v", err)
	}
	cfg.mcpOut = driftedMCP
	if err := run(cfg); err == nil {
		t.Fatalf("expected --check to fail on drifted MCP manifest")
	}
}

func TestMCPManifestExactToolsAndBindings(t *testing.T) {
	t.Chdir(filepath.Join("..", ".."))
	out, err := generateFromFile(defaultSpecPath)
	if err != nil {
		t.Fatalf("generation failed: %v", err)
	}
	if strings.Contains(string(out.mcpBytes), `"$ref"`) {
		t.Fatalf("generated MCP manifest must not contain dangling $ref")
	}

	var manifest mcpManifest
	if err := json.Unmarshal(out.mcpBytes, &manifest); err != nil {
		t.Fatalf("unmarshal MCP manifest: %v", err)
	}
	if manifest.SchemaVersion != "1.0.0" {
		t.Fatalf("schemaVersion = %q, want 1.0.0", manifest.SchemaVersion)
	}
	if manifest.SourceSpec != defaultSpecPath {
		t.Fatalf("sourceSpec = %q, want %q", manifest.SourceSpec, defaultSpecPath)
	}
	if manifest.OpenAPIVersion != "3.1.0" {
		t.Fatalf("openapiVersion = %q, want 3.1.0", manifest.OpenAPIVersion)
	}
	if manifest.APIVersion != "1.0.0" {
		t.Fatalf("apiVersion = %q, want 1.0.0", manifest.APIVersion)
	}

	wantTools := []string{
		"core_check_tenant_entitlement",
		"core_get_catalog_product",
		"core_get_principal",
		"core_get_tenant_entitlements",
		"core_list_catalog_capabilities",
		"core_list_catalog_products",
		"core_list_tenant_audit_events",
		"core_list_tenant_members",
		"core_list_tenants",
	}
	if len(manifest.Tools) != len(wantTools) {
		t.Fatalf("got %d tools, want %d", len(manifest.Tools), len(wantTools))
	}
	if len(manifest.HTTPBindings) != len(wantTools) {
		t.Fatalf("got %d bindings, want %d", len(manifest.HTTPBindings), len(wantTools))
	}

	for i, wantName := range wantTools {
		tool := manifest.Tools[i]
		if tool.Name != wantName {
			t.Errorf("tools[%d].name = %q, want %q", i, tool.Name, wantName)
		}
		if tool.InputSchema.Type != "object" || tool.InputSchema.AdditionalProperties {
			t.Errorf("tool %q inputSchema must be strict object with additionalProperties=false", wantName)
		}
		if !tool.Annotations.ReadOnlyHint || tool.Annotations.DestructiveHint || !tool.Annotations.IdempotentHint || tool.Annotations.OpenWorldHint {
			t.Errorf("tool %q unexpected annotations: %+v", wantName, tool.Annotations)
		}
		binding, ok := manifest.HTTPBindings[wantName]
		if !ok {
			t.Errorf("missing httpBindings entry for %q", wantName)
			continue
		}
		if binding.Layer != "client" || binding.Mode != "readonly" || binding.Auth != "BearerOIDC" {
			t.Errorf("tool %q unexpected binding metadata: %+v", wantName, binding)
		}
	}

	// Ensure all 7 blocked operations are absent from bindings.
	blockedOps := map[string]bool{
		"getJWKS":           true,
		"switchTenant":      true,
		"introspectToken":   true,
		"grantEntitlement":  true,
		"revokeEntitlement": true,
		"ingestUsageEvents": true,
		"recordAuditEvent":  true,
	}
	for toolName, b := range manifest.HTTPBindings {
		if blockedOps[b.OperationID] {
			t.Errorf("blocked operation %q leaked as MCP tool %q", b.OperationID, toolName)
		}
	}

	// Verify checkTenantEntitlement flattens tid + EntitlementCheckRequest cleanly.
	checkBinding := manifest.HTTPBindings["core_check_tenant_entitlement"]
	if checkBinding.Method != "POST" || checkBinding.PathTemplate != "/v1/tenants/{tid}/entitlements:check" {
		t.Fatalf("unexpected check binding: %+v", checkBinding)
	}
	if !checkBinding.HasBody {
		t.Fatalf("expected hasBody=true for core_check_tenant_entitlement")
	}
	if !reflect.DeepEqual(checkBinding.PathParams, []string{"tid"}) {
		t.Fatalf("pathParams = %v, want [tid]", checkBinding.PathParams)
	}
	wantBodyFields := []string{"action", "context", "product_id", "quota_key", "requested_quantity", "resource_id"}
	if !reflect.DeepEqual(checkBinding.BodyFields, wantBodyFields) {
		t.Fatalf("bodyFields = %v, want %v", checkBinding.BodyFields, wantBodyFields)
	}
	var checkTool mcpTool
	for _, tool := range manifest.Tools {
		if tool.Name == "core_check_tenant_entitlement" {
			checkTool = tool
			break
		}
	}
	wantReq := []string{"action", "product_id", "tid"}
	if !reflect.DeepEqual(checkTool.InputSchema.Required, wantReq) {
		t.Fatalf("core_check_tenant_entitlement required = %v, want %v", checkTool.InputSchema.Required, wantReq)
	}
	for _, field := range append([]string{"tid"}, wantBodyFields...) {
		if _, ok := checkTool.InputSchema.Properties[field]; !ok {
			t.Errorf("core_check_tenant_entitlement missing flattened property %q", field)
		}
	}
}

func TestMCPGuardrailsRejectUnsafeSpecs(t *testing.T) {
	baseSpec := `
openapi: 3.1.0
info:
  title: Test API
  version: 1.0.0
components:
  securitySchemes:
    BearerOIDC:
      type: http
      scheme: bearer
    ServiceToken:
      type: http
      scheme: bearer
  schemas:
    Ok:
      type: object
      properties:
        id:
          type: string
`
	cases := []struct {
		name       string
		pathsYAML  string
		wantSubstr string
	}{
		{
			name: "reject expose true on /v1/internal/*",
			pathsYAML: `
paths:
  /v1/internal/entitlements/grants:
    post:
      operationId: grantEntitlement
      security:
        - BearerOIDC: []
      x-mcp:
        expose: true
        tool: core_grant_entitlement
        layer: client
        mode: readonly
        annotations:
          readOnlyHint: true
          destructiveHint: false
          idempotentHint: true
          openWorldHint: false
`,
			wantSubstr: "strictly blocked from MCP exposure",
		},
		{
			name: "reject expose true on /switch",
			pathsYAML: `
paths:
  /v1/tenants/{id}/switch:
    post:
      operationId: switchTenant
      security:
        - BearerOIDC: []
      x-mcp:
        expose: true
        tool: core_switch_tenant
        layer: client
        mode: readonly
        annotations:
          readOnlyHint: true
          destructiveHint: false
          idempotentHint: true
          openWorldHint: false
`,
			wantSubstr: "strictly blocked from MCP exposure",
		},
		{
			name: "reject missing x-mcp",
			pathsYAML: `
paths:
  /v1/principal:
    get:
      operationId: getPrincipal
      security:
        - BearerOIDC: []
`,
			wantSubstr: "missing required x-mcp declaration",
		},
		{
			name: "reject missing BearerOIDC",
			pathsYAML: `
paths:
  /v1/principal:
    get:
      operationId: getPrincipal
      security: []
      x-mcp:
        expose: true
        tool: core_get_principal
        layer: client
        mode: readonly
        annotations:
          readOnlyHint: true
          destructiveHint: false
          idempotentHint: true
          openWorldHint: false
`,
			wantSubstr: "BearerOIDC",
		},
		{
			name: "reject forbidden stripe_price_id in query param",
			pathsYAML: `
paths:
  /v1/catalog/products:
    get:
      operationId: listProducts
      security:
        - BearerOIDC: []
      parameters:
        - name: stripe_price_id
          in: query
          schema:
            type: string
      x-mcp:
        expose: true
        tool: core_list_products
        layer: client
        mode: readonly
        annotations:
          readOnlyHint: true
          destructiveHint: false
          idempotentHint: true
          openWorldHint: false
`,
			wantSubstr: "forbidden core-excluded field",
		},
		{
			name: "reject forbidden wireguard_private_key in request body",
			pathsYAML: `
paths:
  /v1/tenants/{tid}/entitlements:check:
    post:
      operationId: checkEnt
      security:
        - BearerOIDC: []
      requestBody:
        required: true
        content:
          application/json:
            schema:
              type: object
              properties:
                wireguard_private_key:
                  type: string
      x-mcp:
        expose: true
        tool: core_check_ent
        layer: client
        mode: readonly
        annotations:
          readOnlyHint: true
          destructiveHint: false
          idempotentHint: true
          openWorldHint: false
`,
			wantSubstr: "forbidden core-excluded field",
		},
		{
			name: "reject forbidden apple_product_id nested inside schema",
			pathsYAML: `
paths:
  /v1/tenants/{tid}/entitlements:check:
    post:
      operationId: checkEnt
      security:
        - BearerOIDC: []
      requestBody:
        required: true
        content:
          application/json:
            schema:
              type: object
              properties:
                meta:
                  type: object
                  properties:
                    apple_product_id:
                      type: string
      x-mcp:
        expose: true
        tool: core_check_ent
        layer: client
        mode: readonly
        annotations:
          readOnlyHint: true
          destructiveHint: false
          idempotentHint: true
          openWorldHint: false
`,
			wantSubstr: "forbidden core-excluded field",
		},
		{
			name: "reject non-client layer",
			pathsYAML: `
paths:
  /v1/principal:
    get:
      operationId: getPrincipal
      security:
        - BearerOIDC: []
      x-mcp:
        expose: true
        tool: core_get_principal
        layer: internal
        mode: readonly
        annotations:
          readOnlyHint: true
          destructiveHint: false
          idempotentHint: true
          openWorldHint: false
`,
			wantSubstr: "x-mcp.layer",
		},
		{
			name: "reject duplicate tool name",
			pathsYAML: `
paths:
  /v1/a:
    get:
      operationId: opA
      security:
        - BearerOIDC: []
      x-mcp:
        expose: true
        tool: core_same
        layer: client
        mode: readonly
        annotations:
          readOnlyHint: true
          destructiveHint: false
          idempotentHint: true
          openWorldHint: false
  /v1/b:
    get:
      operationId: opB
      security:
        - BearerOIDC: []
      x-mcp:
        expose: true
        tool: core_same
        layer: client
        mode: readonly
        annotations:
          readOnlyHint: true
          destructiveHint: false
          idempotentHint: true
          openWorldHint: false
`,
			wantSubstr: "duplicate x-mcp.tool",
		},
		{
			name: "reject path and body field collision",
			pathsYAML: `
paths:
  /v1/tenants/{tid}/entitlements:check:
    post:
      operationId: checkEnt
      security:
        - BearerOIDC: []
      parameters:
        - name: tid
          in: path
          required: true
          schema:
            type: string
      requestBody:
        required: true
        content:
          application/json:
            schema:
              type: object
              properties:
                tid:
                  type: string
      x-mcp:
        expose: true
        tool: core_check_ent
        layer: client
        mode: readonly
        annotations:
          readOnlyHint: true
          destructiveHint: false
          idempotentHint: true
          openWorldHint: false
`,
			wantSubstr: "input field collision",
		},
		{
			name: "reject expose false without reason",
			pathsYAML: `
paths:
  /v1/introspect:
    post:
      operationId: introspectToken
      security:
        - ServiceToken: []
      x-mcp:
        expose: false
`,
			wantSubstr: "non-empty reason",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			spec := baseSpec + tc.pathsYAML
			_, err := generateFromBytes("test.yaml", []byte(spec))
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantSubstr)
			}
			if !strings.Contains(err.Error(), tc.wantSubstr) {
				t.Fatalf("expected error containing %q, got: %v", tc.wantSubstr, err)
			}
		})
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
