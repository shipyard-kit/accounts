package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

const (
	mcpManifestSchemaVersion = "1.0.0"
	paramRefPrefix           = "#/components/parameters/"
)

var (
	mcpToolNameRE = regexp.MustCompile(`^[a-z][a-z0-9]*(?:_[a-z0-9]+)*$`)
	httpMethods   = map[string]bool{
		"get":     true,
		"post":    true,
		"put":     true,
		"patch":   true,
		"delete":  true,
		"head":    true,
		"options": true,
	}
	forbiddenMCPFieldTokens = []string{
		"stripe_price_id",
		"apple_product_id",
		"wireguard_private_key",
		"wireguard",
		"wg_",
		"llm_model",
		"model_name",
		"gpt-",
		"claude-",
		"service_token",
		"private_key",
		"client_secret",
		"password",
	}
)

type mcpManifest struct {
	SchemaVersion  string                    `json:"schemaVersion"`
	SourceSpec     string                    `json:"sourceSpec"`
	OpenAPIVersion string                    `json:"openapiVersion"`
	APIVersion     string                    `json:"apiVersion"`
	Tools          []mcpTool                 `json:"tools"`
	HTTPBindings   map[string]mcpHTTPBinding `json:"httpBindings"`
}

type mcpTool struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema mcpInputSchema `json:"inputSchema"`
	Annotations mcpAnnotations `json:"annotations"`
}

type mcpInputSchema struct {
	Type                 string         `json:"type"`
	Properties           map[string]any `json:"properties"`
	Required             []string       `json:"required"`
	AdditionalProperties bool           `json:"additionalProperties"`
}

type mcpAnnotations struct {
	ReadOnlyHint    bool `json:"readOnlyHint"`
	DestructiveHint bool `json:"destructiveHint"`
	IdempotentHint  bool `json:"idempotentHint"`
	OpenWorldHint   bool `json:"openWorldHint"`
}

type mcpHTTPBinding struct {
	OperationID  string   `json:"operationId"`
	Method       string   `json:"method"`
	PathTemplate string   `json:"pathTemplate"`
	Layer        string   `json:"layer"`
	Mode         string   `json:"mode"`
	Auth         string   `json:"auth"`
	PathParams   []string `json:"pathParams"`
	QueryParams  []string `json:"queryParams"`
	HasBody      bool     `json:"hasBody"`
	BodyFields   []string `json:"bodyFields"`
}

type mcpExtension struct {
	hasExpose   bool
	expose      bool
	reason      string
	tool        string
	layer       string
	mode        string
	hasAnnot    bool
	annotations mcpAnnotations
}

func renderMCP(specLabel string, raw []byte, spec openAPISpec) ([]byte, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("parse YAML for MCP manifest: %w", err)
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) == 0 {
		return nil, errors.New("empty YAML document for MCP manifest")
	}
	root := doc.Content[0]
	if root.Kind != yaml.MappingNode {
		return nil, errors.New("YAML root must be a mapping")
	}

	pathsNode := mapLookup(root, "paths")
	if pathsNode == nil || pathsNode.Kind != yaml.MappingNode {
		return nil, errors.New("missing paths mapping for MCP manifest generation")
	}
	componentsNode := mapLookup(root, "components")
	paramDefs := mapLookup(componentsNode, "parameters")
	schemaDefs := mapLookup(componentsNode, "schemas")

	var tools []mcpTool
	bindings := make(map[string]mcpHTTPBinding)
	seenTools := make(map[string]string)

	var genErr error
	iterMapping(pathsNode, func(pathTemplate string, pathItem *yaml.Node) {
		if genErr != nil {
			return
		}
		if pathItem == nil || pathItem.Kind != yaml.MappingNode {
			genErr = fmt.Errorf("path %s must be a mapping", pathTemplate)
			return
		}
		iterMapping(pathItem, func(method string, opNode *yaml.Node) {
			if genErr != nil {
				return
			}
			lowerMethod := strings.ToLower(method)
			if !httpMethods[lowerMethod] {
				return
			}
			tool, binding, exposed, err := processMCPOperation(
				pathTemplate,
				lowerMethod,
				opNode,
				paramDefs,
				schemaDefs,
				seenTools,
			)
			if err != nil {
				genErr = fmt.Errorf("%s %s: %w", strings.ToUpper(lowerMethod), pathTemplate, err)
				return
			}
			if !exposed {
				return
			}
			seenTools[tool.Name] = strings.ToUpper(lowerMethod) + " " + pathTemplate
			tools = append(tools, tool)
			bindings[tool.Name] = binding
		})
	})
	if genErr != nil {
		return nil, genErr
	}

	sort.Slice(tools, func(i, j int) bool {
		return tools[i].Name < tools[j].Name
	})
	if tools == nil {
		tools = []mcpTool{}
	}

	manifest := mcpManifest{
		SchemaVersion:  mcpManifestSchemaVersion,
		SourceSpec:     specLabel,
		OpenAPIVersion: spec.openapiVersion,
		APIVersion:     spec.infoVersion,
		Tools:          tools,
		HTTPBindings:   bindings,
	}

	out, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal MCP manifest: %w", err)
	}
	return append(out, '\n'), nil
}

func processMCPOperation(
	pathTemplate string,
	lowerMethod string,
	opNode *yaml.Node,
	paramDefs *yaml.Node,
	schemaDefs *yaml.Node,
	seenTools map[string]string,
) (mcpTool, mcpHTTPBinding, bool, error) {
	if opNode == nil || opNode.Kind != yaml.MappingNode {
		return mcpTool{}, mcpHTTPBinding{}, false, errors.New("operation must be a mapping")
	}

	opID := strings.TrimSpace(scalarString(mapLookup(opNode, "operationId")))
	xMCPNode := mapLookup(opNode, "x-mcp")
	if xMCPNode == nil {
		return mcpTool{}, mcpHTTPBinding{}, false, fmt.Errorf("operation %q is missing required x-mcp declaration", opID)
	}

	ext, err := parseXMCP(xMCPNode)
	if err != nil {
		return mcpTool{}, mcpHTTPBinding{}, false, err
	}
	if !ext.expose {
		if strings.TrimSpace(ext.reason) == "" {
			return mcpTool{}, mcpHTTPBinding{}, false, errors.New("x-mcp.expose: false requires a non-empty reason")
		}
		return mcpTool{}, mcpHTTPBinding{}, false, nil
	}

	// Fail-closed compile-time guardrails for exposed operations.
	if err := validateExposedOperationGuardrails(pathTemplate, opID, opNode, ext, seenTools); err != nil {
		return mcpTool{}, mcpHTTPBinding{}, false, err
	}

	properties := make(map[string]any)
	requiredSet := make(map[string]bool)
	pathParams := []string{}
	queryParams := []string{}
	bodyFields := []string{}
	fieldOrigins := make(map[string]string)

	registerField := func(name, origin string, schema any, required bool) error {
		if prev, exists := fieldOrigins[name]; exists {
			return fmt.Errorf("input field collision on %q between %s and %s", name, prev, origin)
		}
		if err := checkForbiddenFieldName(origin, name); err != nil {
			return err
		}
		fieldOrigins[name] = origin
		properties[name] = schema
		if required {
			requiredSet[name] = true
		}
		return nil
	}

	if paramsNode := mapLookup(opNode, "parameters"); paramsNode != nil {
		for _, rawParam := range seqValues(paramsNode) {
			paramNode, err := resolveParamNode(rawParam, paramDefs)
			if err != nil {
				return mcpTool{}, mcpHTTPBinding{}, false, err
			}
			pName := strings.TrimSpace(scalarString(mapLookup(paramNode, "name")))
			pIn := strings.TrimSpace(scalarString(mapLookup(paramNode, "in")))
			if pName == "" {
				return mcpTool{}, mcpHTTPBinding{}, false, errors.New("parameter missing name")
			}
			if pIn != "path" && pIn != "query" {
				return mcpTool{}, mcpHTTPBinding{}, false, fmt.Errorf("unsupported parameter location %q for exposed MCP parameter %q", pIn, pName)
			}
			pRequired := boolScalar(mapLookup(paramNode, "required"))
			if pIn == "path" {
				pRequired = true
				pathParams = append(pathParams, pName)
			} else {
				queryParams = append(queryParams, pName)
			}
			rawSchema := mapLookup(paramNode, "schema")
			if rawSchema == nil {
				return mcpTool{}, mcpHTTPBinding{}, false, fmt.Errorf("parameter %q missing schema", pName)
			}
			expanded, err := expandSchemaNode(rawSchema, schemaDefs, map[string]bool{})
			if err != nil {
				return mcpTool{}, mcpHTTPBinding{}, false, fmt.Errorf("parameter %q schema: %w", pName, err)
			}
			// Include parameter-level description if schema lacks one.
			if m, ok := expanded.(map[string]any); ok {
				if _, hasDesc := m["description"]; !hasDesc {
					if desc := strings.TrimSpace(scalarString(mapLookup(paramNode, "description"))); desc != "" {
						m["description"] = desc
					}
				}
			}
			if err := registerField(pName, pIn+" param", expanded, pRequired); err != nil {
				return mcpTool{}, mcpHTTPBinding{}, false, err
			}
		}
	}

	hasBody := false
	if reqBodyNode := mapLookup(opNode, "requestBody"); reqBodyNode != nil {
		if ref := scalarString(mapLookup(reqBodyNode, "$ref")); ref != "" {
			return mcpTool{}, mcpHTTPBinding{}, false, fmt.Errorf("requestBody $ref %q is not supported in MCP codegen", ref)
		}
		contentNode := mapLookup(reqBodyNode, "content")
		jsonMediaNode := mapLookup(contentNode, "application/json")
		bodySchemaNode := mapLookup(jsonMediaNode, "schema")
		if bodySchemaNode == nil {
			return mcpTool{}, mcpHTTPBinding{}, false, errors.New("requestBody missing application/json schema")
		}
		expandedBody, err := expandSchemaNode(bodySchemaNode, schemaDefs, map[string]bool{})
		if err != nil {
			return mcpTool{}, mcpHTTPBinding{}, false, fmt.Errorf("requestBody schema: %w", err)
		}
		bodyMap, ok := expandedBody.(map[string]any)
		if !ok {
			return mcpTool{}, mcpHTTPBinding{}, false, errors.New("requestBody schema must expand to an object")
		}
		if bodyType, _ := bodyMap["type"].(string); bodyType != "object" {
			return mcpTool{}, mcpHTTPBinding{}, false, fmt.Errorf("requestBody schema type must be object, got %v", bodyMap["type"])
		}
		bodyReq := make(map[string]bool)
		if reqSlice, ok := bodyMap["required"].([]any); ok {
			for _, item := range reqSlice {
				if s, ok := item.(string); ok {
					bodyReq[s] = true
				}
			}
		}
		bodyProps, _ := bodyMap["properties"].(map[string]any)
		bodyKeys := make([]string, 0, len(bodyProps))
		for k := range bodyProps {
			bodyKeys = append(bodyKeys, k)
		}
		sort.Strings(bodyKeys)
		for _, k := range bodyKeys {
			bodyFields = append(bodyFields, k)
			if err := registerField(k, "body field", bodyProps[k], bodyReq[k]); err != nil {
				return mcpTool{}, mcpHTTPBinding{}, false, err
			}
		}
		hasBody = true
	}

	if err := inspectJSONForDanglingRefAndForbiddenFields("inputSchema", properties); err != nil {
		return mcpTool{}, mcpHTTPBinding{}, false, err
	}

	sort.Strings(pathParams)
	sort.Strings(queryParams)
	sort.Strings(bodyFields)

	required := make([]string, 0, len(requiredSet))
	for k := range requiredSet {
		required = append(required, k)
	}
	sort.Strings(required)

	description := strings.TrimSpace(scalarString(mapLookup(opNode, "summary")))
	if description == "" {
		description = strings.TrimSpace(scalarString(mapLookup(opNode, "description")))
	}

	tool := mcpTool{
		Name:        ext.tool,
		Description: description,
		InputSchema: mcpInputSchema{
			Type:                 "object",
			Properties:           properties,
			Required:             required,
			AdditionalProperties: false,
		},
		Annotations: ext.annotations,
	}

	binding := mcpHTTPBinding{
		OperationID:  opID,
		Method:       strings.ToUpper(lowerMethod),
		PathTemplate: pathTemplate,
		Layer:        ext.layer,
		Mode:         ext.mode,
		Auth:         "BearerOIDC",
		PathParams:   pathParams,
		QueryParams:  queryParams,
		HasBody:      hasBody,
		BodyFields:   bodyFields,
	}

	return tool, binding, true, nil
}

func parseXMCP(node *yaml.Node) (mcpExtension, error) {
	if node == nil || node.Kind != yaml.MappingNode {
		return mcpExtension{}, errors.New("x-mcp must be a mapping")
	}
	var ext mcpExtension
	if exposeNode := mapLookup(node, "expose"); exposeNode != nil {
		if exposeNode.Kind != yaml.ScalarNode || (exposeNode.Tag != "!!bool") {
			return mcpExtension{}, errors.New("x-mcp.expose must be a boolean")
		}
		ext.hasExpose = true
		ext.expose = exposeNode.Value == "true"
	} else {
		return mcpExtension{}, errors.New("x-mcp.expose is required")
	}
	ext.reason = strings.TrimSpace(scalarString(mapLookup(node, "reason")))
	ext.tool = strings.TrimSpace(scalarString(mapLookup(node, "tool")))
	ext.layer = strings.TrimSpace(scalarString(mapLookup(node, "layer")))
	ext.mode = strings.TrimSpace(scalarString(mapLookup(node, "mode")))

	if annotNode := mapLookup(node, "annotations"); annotNode != nil {
		if annotNode.Kind != yaml.MappingNode {
			return mcpExtension{}, errors.New("x-mcp.annotations must be a mapping")
		}
		ext.hasAnnot = true
		var err error
		if ext.annotations.ReadOnlyHint, err = requiredBoolField(annotNode, "readOnlyHint"); err != nil {
			return mcpExtension{}, err
		}
		if ext.annotations.DestructiveHint, err = requiredBoolField(annotNode, "destructiveHint"); err != nil {
			return mcpExtension{}, err
		}
		if ext.annotations.IdempotentHint, err = requiredBoolField(annotNode, "idempotentHint"); err != nil {
			return mcpExtension{}, err
		}
		if ext.annotations.OpenWorldHint, err = requiredBoolField(annotNode, "openWorldHint"); err != nil {
			return mcpExtension{}, err
		}
	}
	return ext, nil
}

func requiredBoolField(parent *yaml.Node, key string) (bool, error) {
	node := mapLookup(parent, key)
	if node == nil || node.Kind != yaml.ScalarNode || node.Tag != "!!bool" {
		return false, fmt.Errorf("x-mcp.annotations.%s must be an explicit boolean", key)
	}
	return node.Value == "true", nil
}

func boolScalar(node *yaml.Node) bool {
	return node != nil && node.Kind == yaml.ScalarNode && node.Tag == "!!bool" && node.Value == "true"
}

func validateExposedOperationGuardrails(
	pathTemplate string,
	opID string,
	opNode *yaml.Node,
	ext mcpExtension,
	seenTools map[string]string,
) error {
	if isBlockedMCPPath(pathTemplate) {
		return fmt.Errorf("path %q is strictly blocked from MCP exposure (x-mcp.expose must be false)", pathTemplate)
	}
	if opID == "" {
		return errors.New("exposed operation must declare non-empty operationId")
	}
	if ext.layer != "client" {
		return fmt.Errorf("exposed operation %q must set x-mcp.layer to \"client\", got %q", opID, ext.layer)
	}
	if ext.mode != "readonly" {
		return fmt.Errorf("exposed operation %q must set x-mcp.mode to \"readonly\", got %q", opID, ext.mode)
	}
	if !ext.hasAnnot {
		return fmt.Errorf("exposed operation %q must declare x-mcp.annotations", opID)
	}
	if !ext.annotations.ReadOnlyHint || ext.annotations.DestructiveHint {
		return fmt.Errorf("exposed readonly operation %q must have readOnlyHint=true and destructiveHint=false", opID)
	}
	if ext.tool == "" {
		return fmt.Errorf("exposed operation %q must declare non-empty x-mcp.tool", opID)
	}
	if !mcpToolNameRE.MatchString(ext.tool) {
		return fmt.Errorf("x-mcp.tool %q must be snake_case matching %s", ext.tool, mcpToolNameRE.String())
	}
	if prev, dup := seenTools[ext.tool]; dup {
		return fmt.Errorf("duplicate x-mcp.tool name %q (already used by %s)", ext.tool, prev)
	}

	// Verify BearerOIDC security is required and no Layer-3 S2S scheme is accepted.
	secNode := mapLookup(opNode, "security")
	if secNode == nil || secNode.Kind != yaml.SequenceNode || len(secNode.Content) == 0 {
		return fmt.Errorf("exposed operation %q must declare BearerOIDC security", opID)
	}
	hasBearerOIDC := false
	for _, entry := range secNode.Content {
		if entry.Kind != yaml.MappingNode {
			continue
		}
		iterMapping(entry, func(scheme string, _ *yaml.Node) {
			if scheme == "BearerOIDC" {
				hasBearerOIDC = true
			}
		})
		if mapLookup(entry, "ServiceToken") != nil || mapLookup(entry, "MutualTLS") != nil {
			return fmt.Errorf("exposed operation %q must not accept Layer-3 S2S security schemes", opID)
		}
	}
	if !hasBearerOIDC {
		return fmt.Errorf("exposed operation %q must require BearerOIDC security", opID)
	}
	return nil
}

func isBlockedMCPPath(pathTemplate string) bool {
	if pathTemplate == "/v1/internal" || strings.HasPrefix(pathTemplate, "/v1/internal/") {
		return true
	}
	if pathTemplate == "/.well-known" || strings.HasPrefix(pathTemplate, "/.well-known/") {
		return true
	}
	if pathTemplate == "/v1/introspect" || strings.HasPrefix(pathTemplate, "/v1/introspect/") {
		return true
	}
	if strings.HasSuffix(pathTemplate, "/switch") {
		return true
	}
	return false
}

func resolveParamNode(raw *yaml.Node, paramDefs *yaml.Node) (*yaml.Node, error) {
	if raw == nil || raw.Kind != yaml.MappingNode {
		return nil, errors.New("parameter node must be a mapping")
	}
	ref := scalarString(mapLookup(raw, "$ref"))
	if ref == "" {
		return raw, nil
	}
	if !strings.HasPrefix(ref, paramRefPrefix) {
		return nil, fmt.Errorf("unsupported parameter $ref %q", ref)
	}
	name := strings.TrimPrefix(ref, paramRefPrefix)
	target := mapLookup(paramDefs, name)
	if target == nil {
		return nil, fmt.Errorf("parameter $ref %q not found", ref)
	}
	return target, nil
}

func expandSchemaNode(node *yaml.Node, schemaDefs *yaml.Node, visiting map[string]bool) (any, error) {
	if node == nil {
		return nil, errors.New("nil schema node")
	}
	switch node.Kind {
	case yaml.MappingNode:
		if refNode := mapLookup(node, "$ref"); refNode != nil {
			ref := scalarString(refNode)
			if !strings.HasPrefix(ref, refPrefix) {
				return nil, fmt.Errorf("unsupported schema $ref %q", ref)
			}
			name := strings.TrimPrefix(ref, refPrefix)
			if visiting[name] {
				return nil, fmt.Errorf("cyclic schema $ref %q", ref)
			}
			target := mapLookup(schemaDefs, name)
			if target == nil {
				return nil, fmt.Errorf("unresolved schema $ref %q", ref)
			}
			visiting[name] = true
			resolved, err := expandSchemaNode(target, schemaDefs, visiting)
			delete(visiting, name)
			if err != nil {
				return nil, err
			}
			// Merge sibling annotations (e.g. description) if present alongside $ref.
			if len(node.Content) > 2 {
				if baseMap, ok := resolved.(map[string]any); ok {
					iterMapping(node, func(k string, v *yaml.Node) {
						if k == "$ref" || err != nil {
							return
						}
						val, subErr := expandSchemaNode(v, schemaDefs, visiting)
						if subErr != nil {
							err = subErr
							return
						}
						baseMap[k] = val
					})
					if err != nil {
						return nil, err
					}
					return baseMap, nil
				}
			}
			return resolved, nil
		}

		out := make(map[string]any)
		var err error
		iterMapping(node, func(k string, v *yaml.Node) {
			if err != nil {
				return
			}
			switch k {
			case "properties":
				if v.Kind != yaml.MappingNode {
					err = errors.New("properties must be a mapping")
					return
				}
				props := make(map[string]any)
				iterMapping(v, func(pName string, pNode *yaml.Node) {
					if err != nil {
						return
					}
					expanded, subErr := expandSchemaNode(pNode, schemaDefs, visiting)
					if subErr != nil {
						err = fmt.Errorf("property %s: %w", pName, subErr)
						return
					}
					props[pName] = expanded
				})
				out[k] = props
			case "items", "additionalProperties":
				if v.Kind == yaml.ScalarNode {
					var scalar any
					if decErr := v.Decode(&scalar); decErr != nil {
						err = decErr
						return
					}
					out[k] = scalar
					return
				}
				expanded, subErr := expandSchemaNode(v, schemaDefs, visiting)
				if subErr != nil {
					err = fmt.Errorf("%s: %w", k, subErr)
					return
				}
				out[k] = expanded
			case "oneOf", "anyOf", "allOf":
				if v.Kind != yaml.SequenceNode {
					err = fmt.Errorf("%s must be a sequence", k)
					return
				}
				branches := make([]any, 0, len(v.Content))
				for _, item := range v.Content {
					expanded, subErr := expandSchemaNode(item, schemaDefs, visiting)
					if subErr != nil {
						err = fmt.Errorf("%s: %w", k, subErr)
						return
					}
					branches = append(branches, expanded)
				}
				out[k] = branches
			case "description":
				out[k] = strings.TrimSpace(scalarString(v))
			default:
				var decoded any
				if decErr := v.Decode(&decoded); decErr != nil {
					err = fmt.Errorf("field %s: %w", k, decErr)
					return
				}
				out[k] = decoded
			}
		})
		if err != nil {
			return nil, err
		}
		return out, nil

	default:
		var decoded any
		if err := node.Decode(&decoded); err != nil {
			return nil, err
		}
		return decoded, nil
	}
}

func checkForbiddenFieldName(location, name string) error {
	lower := strings.ToLower(name)
	for _, token := range forbiddenMCPFieldTokens {
		if strings.Contains(lower, token) {
			return fmt.Errorf("forbidden core-excluded field %q at %s (matched %q)", name, location, token)
		}
	}
	return nil
}

func inspectJSONForDanglingRefAndForbiddenFields(location string, val any) error {
	switch typed := val.(type) {
	case map[string]any:
		if _, hasRef := typed["$ref"]; hasRef {
			return fmt.Errorf("dangling $ref detected at %s", location)
		}
		keys := make([]string, 0, len(typed))
		for k := range typed {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			v := typed[k]
			if k == "properties" {
				if propMap, ok := v.(map[string]any); ok {
					pKeys := make([]string, 0, len(propMap))
					for pk := range propMap {
						pKeys = append(pKeys, pk)
					}
					sort.Strings(pKeys)
					for _, pk := range pKeys {
						if err := checkForbiddenFieldName(location+".properties", pk); err != nil {
							return err
						}
						if err := inspectJSONForDanglingRefAndForbiddenFields(location+".properties."+pk, propMap[pk]); err != nil {
							return err
						}
					}
					continue
				}
			}
			if err := inspectJSONForDanglingRefAndForbiddenFields(location+"."+k, v); err != nil {
				return err
			}
		}
	case []any:
		for i, item := range typed {
			if err := inspectJSONForDanglingRefAndForbiddenFields(fmt.Sprintf("%s[%d]", location, i), item); err != nil {
				return err
			}
		}
	}
	return nil
}
