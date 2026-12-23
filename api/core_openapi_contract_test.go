package api

import (
	_ "embed"
	"fmt"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

//go:embed openapi/core-v1.yaml
var coreOpenAPIV1YAML []byte

type openAPIDoc struct {
	OpenAPI    string                    `yaml:"openapi"`
	Info       openAPIInfo               `yaml:"info"`
	Paths      map[string]map[string]any `yaml:"paths"`
	Components map[string]map[string]any `yaml:"components"`
}

type openAPIInfo struct {
	Title       string `yaml:"title"`
	Version     string `yaml:"version"`
	Description string `yaml:"description"`
}

func loadCoreOpenAPIDoc(t *testing.T) (openAPIDoc, map[string]any) {
	t.Helper()
	var doc openAPIDoc
	if err := yaml.Unmarshal(coreOpenAPIV1YAML, &doc); err != nil {
		t.Fatalf("failed to unmarshal core-v1.yaml: %v", err)
	}
	var raw map[string]any
	if err := yaml.Unmarshal(coreOpenAPIV1YAML, &raw); err != nil {
		t.Fatalf("failed to unmarshal core-v1.yaml into raw map: %v", err)
	}
	return doc, raw
}

func resolveComponentRef(t *testing.T, doc openAPIDoc, ref string) map[string]any {
	t.Helper()
	const prefix = "#/components/"
	if !strings.HasPrefix(ref, prefix) {
		t.Fatalf("unexpected $ref %q: must start with %q", ref, prefix)
	}
	parts := strings.Split(strings.TrimPrefix(ref, prefix), "/")
	if len(parts) != 2 {
		t.Fatalf("unexpected $ref %q: expected #/components/<section>/<name>", ref)
	}
	section, ok := doc.Components[parts[0]]
	if !ok {
		t.Fatalf("$ref %q references missing components section %q", ref, parts[0])
	}
	target, ok := section[parts[1]]
	if !ok {
		t.Fatalf("$ref %q references missing component %q in %q", ref, parts[1], parts[0])
	}
	m, ok := target.(map[string]any)
	if !ok {
		t.Fatalf("$ref %q did not resolve to an object", ref)
	}
	return m
}

func getOperation(t *testing.T, doc openAPIDoc, path, method string) map[string]any {
	t.Helper()
	pathItem, ok := doc.Paths[path]
	if !ok {
		t.Fatalf("missing required path %q", path)
	}
	opRaw, ok := pathItem[method]
	if !ok {
		t.Fatalf("missing required method %s on path %q", strings.ToUpper(method), path)
	}
	op, ok := opRaw.(map[string]any)
	if !ok {
		t.Fatalf("operation %s %s is not a map", strings.ToUpper(method), path)
	}
	return op
}

func resolveOperationParameters(t *testing.T, doc openAPIDoc, op map[string]any) []map[string]any {
	t.Helper()
	rawParams, _ := op["parameters"].([]any)
	out := make([]map[string]any, 0, len(rawParams))
	for _, item := range rawParams {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if ref, ok := m["$ref"].(string); ok {
			out = append(out, resolveComponentRef(t, doc, ref))
			continue
		}
		out = append(out, m)
	}
	return out
}

func toStringSet(v any) map[string]bool {
	out := map[string]bool{}
	slice, ok := v.([]any)
	if !ok {
		return out
	}
	for _, item := range slice {
		if s, ok := item.(string); ok {
			out[s] = true
		}
	}
	return out
}

func TestCoreOpenAPIVersionAndRequiredEndpoints(t *testing.T) {
	doc, _ := loadCoreOpenAPIDoc(t)

	if doc.OpenAPI != "3.1.0" {
		t.Fatalf("expected openapi version 3.1.0, got %q", doc.OpenAPI)
	}

	requiredEndpoints := []struct {
		method string
		path   string
	}{
		// Identity & Tenant (6)
		{"get", "/.well-known/jwks.json"},
		{"get", "/v1/principal"},
		{"get", "/v1/tenants"},
		{"post", "/v1/tenants/{id}/switch"},
		{"get", "/v1/tenants/{id}/members"},
		{"post", "/v1/introspect"},
		// Catalog (3)
		{"get", "/v1/catalog/products"},
		{"get", "/v1/catalog/products/{product_id}"},
		{"get", "/v1/catalog/capabilities"},
		// Provisioning & Entitlements (4)
		{"get", "/v1/tenants/{tid}/entitlements"},
		{"post", "/v1/tenants/{tid}/entitlements:check"},
		{"post", "/v1/internal/entitlements/grants"},
		{"post", "/v1/internal/entitlements/revocations"},
		// Usage & Audit (3)
		{"post", "/v1/internal/usage/events"},
		{"post", "/v1/internal/audit/events"},
		{"get", "/v1/tenants/{tid}/audit-events"},
	}

	seen := map[string]bool{}
	for _, ep := range requiredEndpoints {
		_ = getOperation(t, doc, ep.path, ep.method)
		seen[ep.method+" "+ep.path] = true
	}

	// Ensure strict 16-endpoint freeze with no unapproved extra endpoints.
	httpMethods := map[string]bool{"get": true, "post": true, "put": true, "patch": true, "delete": true}
	actualCount := 0
	for path, methods := range doc.Paths {
		for method := range methods {
			if !httpMethods[strings.ToLower(method)] {
				continue
			}
			actualCount++
			key := strings.ToLower(method) + " " + path
			if !seen[key] {
				t.Errorf("unexpected endpoint %q outside Core API v1 16-endpoint freeze", key)
			}
		}
	}
	if actualCount != len(requiredEndpoints) {
		t.Fatalf("expected exactly %d endpoints, got %d", len(requiredEndpoints), actualCount)
	}
}

func TestCoreOpenAPIMutatingEndpointsRequireIdempotencyAndConflict(t *testing.T) {
	doc, _ := loadCoreOpenAPIDoc(t)

	mutatingEndpoints := []struct {
		method string
		path   string
	}{
		{"post", "/v1/tenants/{id}/switch"},
		{"post", "/v1/internal/entitlements/grants"},
		{"post", "/v1/internal/entitlements/revocations"},
		{"post", "/v1/internal/usage/events"},
		{"post", "/v1/internal/audit/events"},
	}

	for _, ep := range mutatingEndpoints {
		op := getOperation(t, doc, ep.path, ep.method)
		params := resolveOperationParameters(t, doc, op)

		hasIdempotencyKey := false
		for _, p := range params {
			name, _ := p["name"].(string)
			in, _ := p["in"].(string)
			required, _ := p["required"].(bool)
			if name == "Idempotency-Key" && in == "header" && required {
				hasIdempotencyKey = true
				break
			}
		}
		if !hasIdempotencyKey {
			t.Errorf("%s %s must require header parameter Idempotency-Key", strings.ToUpper(ep.method), ep.path)
		}

		responses, _ := op["responses"].(map[string]any)
		if _, ok := responses["409"]; !ok {
			t.Errorf("%s %s must document 409 Conflict response for idempotency mismatch", strings.ToUpper(ep.method), ep.path)
		}
	}
}

func TestCoreOpenAPIListEndpointsUseCursorPagination(t *testing.T) {
	doc, _ := loadCoreOpenAPIDoc(t)

	listEndpoints := []string{
		"/v1/tenants",
		"/v1/tenants/{id}/members",
		"/v1/catalog/products",
		"/v1/catalog/capabilities",
		"/v1/tenants/{tid}/audit-events",
	}

	for _, path := range listEndpoints {
		op := getOperation(t, doc, path, "get")
		params := resolveOperationParameters(t, doc, op)

		hasCursor := false
		hasLimit := false
		for _, p := range params {
			name, _ := p["name"].(string)
			in, _ := p["in"].(string)
			if in == "query" && name == "cursor" {
				hasCursor = true
			}
			if in == "query" && name == "limit" {
				hasLimit = true
			}
			if in == "query" && name == "offset" {
				t.Errorf("GET %s must not use offset pagination", path)
			}
		}
		if !hasCursor || !hasLimit {
			t.Errorf("GET %s must define both cursor and limit query parameters (cursor=%v, limit=%v)", path, hasCursor, hasLimit)
		}

		responses, _ := op["responses"].(map[string]any)
		okResp, _ := responses["200"].(map[string]any)
		content, _ := okResp["content"].(map[string]any)
		appJSON, _ := content["application/json"].(map[string]any)
		schemaRef, _ := appJSON["schema"].(map[string]any)
		if ref, ok := schemaRef["$ref"].(string); ok {
			schemaRef = resolveComponentRef(t, doc, ref)
		}
		props, _ := schemaRef["properties"].(map[string]any)
		for _, field := range []string{"items", "next_cursor", "has_more"} {
			if _, ok := props[field]; !ok {
				t.Errorf("GET %s 200 response schema missing cursor pagination field %q", path, field)
			}
		}
	}
}

func TestCoreOpenAPIAllRefsResolve(t *testing.T) {
	doc, raw := loadCoreOpenAPIDoc(t)

	var walk func(node any, path string)
	walk = func(node any, path string) {
		switch typed := node.(type) {
		case map[string]any:
			if ref, ok := typed["$ref"].(string); ok {
				_ = resolveComponentRef(t, doc, ref)
			}
			for k, v := range typed {
				walk(v, path+"."+k)
			}
		case []any:
			for i, v := range typed {
				walk(v, fmt.Sprintf("%s[%d]", path, i))
			}
		}
	}
	walk(raw, "$")
}

func TestCoreOpenAPIErrorEnvelopeAndHeaders(t *testing.T) {
	doc, _ := loadCoreOpenAPIDoc(t)

	envelope := resolveComponentRef(t, doc, "#/components/schemas/ErrorEnvelope")
	envelopeProps, _ := envelope["properties"].(map[string]any)
	errorProp, ok := envelopeProps["error"].(map[string]any)
	if !ok {
		t.Fatal("ErrorEnvelope must define an 'error' property")
	}
	if ref, ok := errorProp["$ref"].(string); ok {
		errorProp = resolveComponentRef(t, doc, ref)
	}

	detailProps, _ := errorProp["properties"].(map[string]any)
	requiredSet := toStringSet(errorProp["required"])
	for _, field := range []string{"code", "message", "retryable", "request_id", "details"} {
		if _, ok := detailProps[field]; !ok {
			t.Errorf("ErrorEnvelope.error missing property %q", field)
		}
		if !requiredSet[field] {
			t.Errorf("ErrorEnvelope.error must require property %q", field)
		}
	}

	// Verify Deprecation and Sunset headers are defined for versioning evolution.
	headers, ok := doc.Components["headers"]
	if !ok {
		t.Fatal("components.headers must be defined")
	}
	for _, h := range []string{"Deprecation", "Sunset"} {
		if _, ok := headers[h]; !ok {
			t.Errorf("components.headers missing versioning header %q", h)
		}
	}

	// Verify all reusable error responses reference ErrorEnvelope.
	for _, respName := range []string{"BadRequest", "Unauthorized", "Forbidden", "NotFound", "Conflict", "TooManyRequests", "InternalServerError"} {
		resp := resolveComponentRef(t, doc, "#/components/responses/"+respName)
		content, _ := resp["content"].(map[string]any)
		appJSON, _ := content["application/json"].(map[string]any)
		schema, _ := appJSON["schema"].(map[string]any)
		if ref, _ := schema["$ref"].(string); ref != "#/components/schemas/ErrorEnvelope" {
			t.Errorf("components.responses.%s must reference #/components/schemas/ErrorEnvelope, got %q", respName, ref)
		}
	}
}

func TestCoreOpenAPISecurityIsolationAndRequiredFields(t *testing.T) {
	doc, _ := loadCoreOpenAPIDoc(t)

	// Security schemes must declare BearerOIDC, ServiceToken, and MutualTLS.
	for _, scheme := range []string{"BearerOIDC", "ServiceToken", "MutualTLS"} {
		_ = resolveComponentRef(t, doc, "#/components/securitySchemes/"+scheme)
	}

	// Verify Layer 3 Internal S2S endpoints never accept BearerOIDC and enforce ServiceToken/MutualTLS.
	internalPaths := []struct {
		method string
		path   string
	}{
		{"post", "/v1/introspect"},
		{"post", "/v1/internal/entitlements/grants"},
		{"post", "/v1/internal/entitlements/revocations"},
		{"post", "/v1/internal/usage/events"},
		{"post", "/v1/internal/audit/events"},
	}
	for _, ep := range internalPaths {
		op := getOperation(t, doc, ep.path, ep.method)
		sec, _ := op["security"].([]any)
		if len(sec) == 0 {
			t.Errorf("internal endpoint %s %s must declare S2S security", strings.ToUpper(ep.method), ep.path)
		}
		hasServiceToken := false
		hasMTLS := false
		for _, item := range sec {
			m, _ := item.(map[string]any)
			if _, ok := m["BearerOIDC"]; ok {
				t.Errorf("internal endpoint %s %s must not accept BearerOIDC", strings.ToUpper(ep.method), ep.path)
			}
			if _, ok := m["ServiceToken"]; ok {
				hasServiceToken = true
			}
			if _, ok := m["MutualTLS"]; ok {
				hasMTLS = true
			}
		}
		if !hasServiceToken || !hasMTLS {
			t.Errorf("internal endpoint %s %s must support ServiceToken and MutualTLS", strings.ToUpper(ep.method), ep.path)
		}
	}

	// Verify core schema required fields against the architecture contract.
	schemaChecks := map[string][]string{
		"PrincipalResponse":            {"subject_id", "tenant_id", "roles", "scopes", "delegation", "expires_at"},
		"CatalogProduct":               {"product_id", "api_version", "compatibility_range", "capability_ids", "dependencies", "status"},
		"CatalogCapability":            {"capability_id", "product_id", "api_version", "compatibility_range", "dependencies"},
		"TenantEntitlementResponse":    {"status", "allowed_actions", "quotas", "valid_until", "source", "decision_version"},
		"EntitlementCheckResponse":     {"allowed", "decision_version"},
		"EntitlementGrantRequest":      {"tenant_id", "product_id", "source"},
		"EntitlementRevocationRequest": {"tenant_id", "product_id", "source"},
		"EntitlementMutationResponse":  {"decision_version"},
		"UsageEvent":                   {"event_id", "tenant_id", "product_id", "actor_id", "source", "unit", "quantity", "occurred_at", "request_id"},
		"AuditEventCreateRequest":      {"event_id", "tenant_id", "product_id", "actor_id", "source", "occurred_at", "request_id"},
		"AuditEvent":                   {"event_id", "tenant_id", "product_id", "actor_id", "source", "occurred_at", "request_id"},
	}
	for schemaName, fields := range schemaChecks {
		schema := resolveComponentRef(t, doc, "#/components/schemas/"+schemaName)
		reqSet := toStringSet(schema["required"])
		props, _ := schema["properties"].(map[string]any)
		for _, field := range fields {
			if _, ok := props[field]; !ok {
				t.Errorf("schema %s missing property %q", schemaName, field)
			}
			if !reqSet[field] {
				t.Errorf("schema %s must mark property %q as required", schemaName, field)
			}
		}
	}
}

func TestCoreOpenAPIHardBoundaryExclusions(t *testing.T) {
	doc, _ := loadCoreOpenAPIDoc(t)

	forbiddenTokens := []string{
		"stripe_price_id",
		"apple_product_id",
		"wireguard",
		"wg_",
		"llm_model",
		"model_name",
		"gpt-",
		"claude-",
	}

	checkName := func(location, name string) {
		lower := strings.ToLower(name)
		for _, forbidden := range forbiddenTokens {
			if strings.Contains(lower, forbidden) {
				t.Errorf("hard boundary violation at %s: %q contains forbidden token %q", location, name, forbidden)
			}
		}
	}

	// 1. Check all schema property names recursively across components.schemas.
	var inspectSchema func(location string, schema map[string]any)
	inspectSchema = func(location string, schema map[string]any) {
		if props, ok := schema["properties"].(map[string]any); ok {
			for propName, propVal := range props {
				checkName(location+".properties", propName)
				if m, ok := propVal.(map[string]any); ok {
					inspectSchema(location+".properties."+propName, m)
				}
			}
		}
		if items, ok := schema["items"].(map[string]any); ok {
			inspectSchema(location+".items", items)
		}
		if addProps, ok := schema["additionalProperties"].(map[string]any); ok {
			inspectSchema(location+".additionalProperties", addProps)
		}
		for _, comb := range []string{"oneOf", "anyOf", "allOf"} {
			if list, ok := schema[comb].([]any); ok {
				for i, item := range list {
					if m, ok := item.(map[string]any); ok {
						inspectSchema(fmt.Sprintf("%s.%s[%d]", location, comb, i), m)
					}
				}
			}
		}
	}

	for schemaName, rawSchema := range doc.Components["schemas"] {
		checkName("components.schemas", schemaName)
		if m, ok := rawSchema.(map[string]any); ok {
			inspectSchema("components.schemas."+schemaName, m)
		}
	}

	// 2. Check all reusable and inline parameter names across components.parameters and paths.
	for paramKey, rawParam := range doc.Components["parameters"] {
		checkName("components.parameters", paramKey)
		if m, ok := rawParam.(map[string]any); ok {
			if name, ok := m["name"].(string); ok {
				checkName("components.parameters."+paramKey+".name", name)
			}
		}
	}
	for path, methods := range doc.Paths {
		for method, opRaw := range methods {
			op, ok := opRaw.(map[string]any)
			if !ok {
				continue
			}
			for _, p := range resolveOperationParameters(t, doc, op) {
				if name, ok := p["name"].(string); ok {
					checkName(fmt.Sprintf("paths[%s].%s.parameters", path, method), name)
				}
			}
		}
	}
}
