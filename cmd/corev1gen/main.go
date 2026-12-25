// Command corev1gen deterministically generates Go types, TypeScript types,
// and the MCP tool manifest from api/openapi/core-v1.yaml.
//
// It generates types and declarative MCP tool schemas only (no HTTP client
// wrappers or runtime fetch logic) and supports --check for drift detection
// in tests and CI.
package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"go/format"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

const (
	defaultSpecPath = "api/openapi/core-v1.yaml"
	defaultGoOut    = "pkg/corev1types/types.gen.go"
	defaultTSOut    = "sdk/typescript/core-v1.gen.ts"
	defaultMCPOut   = "sdk/mcp/core-v1-tools.gen.json"
	goPackageName   = "corev1types"
	refPrefix       = "#/components/schemas/"
)

type config struct {
	specPath string
	goOut    string
	tsOut    string
	mcpOut   string
	check    bool
}

type generatedOutputs struct {
	goBytes  []byte
	tsBytes  []byte
	mcpBytes []byte
}

type openAPISpec struct {
	openapiVersion string
	infoTitle      string
	infoVersion    string
	schemas        []namedSchema
}

type namedSchema struct {
	name   string
	schema schemaDef
}

type schemaDef struct {
	ref                  string
	types                []string
	format               string
	description          string
	pattern              string
	enumValues           []string
	constVal             string
	hasConst             bool
	required             map[string]bool
	properties           []namedProp
	hasAdditionalBool    bool
	additionalBool       bool
	additionalSchema     *schemaDef
	items                *schemaDef
	oneOf                []schemaDef
	inlineEnumTypeName   string
	nullableFromOneOfRef bool
}

type namedProp struct {
	name   string
	schema schemaDef
}

type enumDef struct {
	name        string
	description string
	values      []string
}

var commonInitialisms = map[string]string{
	"api":   "API",
	"crv":   "Crv",
	"http":  "HTTP",
	"https": "HTTPS",
	"id":    "ID",
	"ids":   "IDs",
	"json":  "JSON",
	"jwk":   "JWK",
	"jwks":  "JWKS",
	"kid":   "Kid",
	"kty":   "Kty",
	"oidc":  "OIDC",
	"s2s":   "S2S",
	"tid":   "TID",
	"uri":   "URI",
	"url":   "URL",
}

func main() {
	cfg := config{}
	flag.StringVar(&cfg.specPath, "spec", defaultSpecPath, "path to OpenAPI YAML spec")
	flag.StringVar(&cfg.goOut, "go-out", defaultGoOut, "output path for generated Go types")
	flag.StringVar(&cfg.tsOut, "ts-out", defaultTSOut, "output path for generated TypeScript types")
	flag.StringVar(&cfg.mcpOut, "mcp-out", defaultMCPOut, "output path for generated MCP tool manifest JSON")
	flag.BoolVar(&cfg.check, "check", false, "verify existing generated files match the spec without writing")
	flag.Parse()

	if err := run(cfg); err != nil {
		fmt.Fprintf(os.Stderr, "corev1gen: %v\n", err)
		os.Exit(1)
	}
}

func run(cfg config) error {
	out, err := generateFromFile(cfg.specPath)
	if err != nil {
		return err
	}
	if cfg.check {
		return checkOutputs(cfg, out)
	}
	if err := writeFile(cfg.goOut, out.goBytes); err != nil {
		return err
	}
	if err := writeFile(cfg.tsOut, out.tsBytes); err != nil {
		return err
	}
	return writeFile(cfg.mcpOut, out.mcpBytes)
}

func generateFromFile(specPath string) (generatedOutputs, error) {
	raw, err := os.ReadFile(specPath)
	if err != nil {
		return generatedOutputs{}, fmt.Errorf("read spec %s: %w", specPath, err)
	}
	return generateFromBytes(specPath, raw)
}

func generateFromBytes(specLabel string, raw []byte) (generatedOutputs, error) {
	spec, err := parseSpec(raw)
	if err != nil {
		return generatedOutputs{}, err
	}
	displayLabel := filepath.ToSlash(filepath.Clean(specLabel))
	goBytes, err := renderGo(displayLabel, spec)
	if err != nil {
		return generatedOutputs{}, err
	}
	tsBytes := renderTS(displayLabel, spec)
	mcpBytes, err := renderMCP(displayLabel, raw, spec)
	if err != nil {
		return generatedOutputs{}, err
	}
	return generatedOutputs{goBytes: goBytes, tsBytes: tsBytes, mcpBytes: mcpBytes}, nil
}

func checkOutputs(cfg config, out generatedOutputs) error {
	var diffs []string
	if msg := compareFile(cfg.goOut, out.goBytes, cfg.specPath); msg != "" {
		diffs = append(diffs, msg)
	}
	if msg := compareFile(cfg.tsOut, out.tsBytes, cfg.specPath); msg != "" {
		diffs = append(diffs, msg)
	}
	if msg := compareFile(cfg.mcpOut, out.mcpBytes, cfg.specPath); msg != "" {
		diffs = append(diffs, msg)
	}
	if len(diffs) > 0 {
		return fmt.Errorf("generated files out of date:\n  - %s\nrun: go run ./cmd/corev1gen", strings.Join(diffs, "\n  - "))
	}
	return nil
}

func compareFile(path string, want []byte, specPath string) string {
	got, err := os.ReadFile(path)
	if err != nil {
		return fmt.Sprintf("%s: unable to read (%v)", path, err)
	}
	if !bytes.Equal(got, want) {
		return fmt.Sprintf("%s: content differs from %s", path, specPath)
	}
	return ""
}

func writeFile(path string, content []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return fmt.Errorf("mkdir for %s: %w", path, err)
	}
	if err := os.WriteFile(path, content, 0o644); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	return nil
}

func parseSpec(raw []byte) (openAPISpec, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return openAPISpec{}, fmt.Errorf("parse YAML: %w", err)
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) == 0 {
		return openAPISpec{}, errors.New("empty YAML document")
	}
	root := doc.Content[0]
	if root.Kind != yaml.MappingNode {
		return openAPISpec{}, errors.New("YAML root must be a mapping")
	}

	spec := openAPISpec{
		openapiVersion: scalarString(mapLookup(root, "openapi")),
	}
	if info := mapLookup(root, "info"); info != nil {
		spec.infoTitle = scalarString(mapLookup(info, "title"))
		spec.infoVersion = scalarString(mapLookup(info, "version"))
	}

	components := mapLookup(root, "components")
	schemasNode := mapLookup(components, "schemas")
	if schemasNode == nil || schemasNode.Kind != yaml.MappingNode {
		return openAPISpec{}, errors.New("missing components.schemas mapping")
	}

	var parseErr error
	iterMapping(schemasNode, func(name string, val *yaml.Node) {
		if parseErr != nil {
			return
		}
		def, err := parseSchema(val)
		if err != nil {
			parseErr = fmt.Errorf("schema %s: %w", name, err)
			return
		}
		spec.schemas = append(spec.schemas, namedSchema{name: name, schema: def})
	})
	if parseErr != nil {
		return openAPISpec{}, parseErr
	}

	sort.Slice(spec.schemas, func(i, j int) bool {
		return spec.schemas[i].name < spec.schemas[j].name
	})
	assignInlineEnumNames(spec.schemas)
	return spec, nil
}

func parseSchema(node *yaml.Node) (schemaDef, error) {
	if node == nil || node.Kind != yaml.MappingNode {
		return schemaDef{}, errors.New("schema node must be a mapping")
	}

	var def schemaDef
	def.ref = scalarString(mapLookup(node, "$ref"))
	def.format = scalarString(mapLookup(node, "format"))
	def.description = strings.TrimSpace(scalarString(mapLookup(node, "description")))
	def.pattern = scalarString(mapLookup(node, "pattern"))
	def.types = parseTypes(mapLookup(node, "type"))
	def.enumValues = parseStringSeq(mapLookup(node, "enum"))
	if constNode := mapLookup(node, "const"); constNode != nil {
		def.hasConst = true
		def.constVal = constNode.Value
	}

	req := parseStringSeq(mapLookup(node, "required"))
	if len(req) > 0 {
		def.required = make(map[string]bool, len(req))
		for _, r := range req {
			def.required[r] = true
		}
	}

	if err := parseSchemaChildren(node, &def); err != nil {
		return schemaDef{}, err
	}
	return def, nil
}

func parseSchemaChildren(node *yaml.Node, def *schemaDef) error {
	if propsNode := mapLookup(node, "properties"); propsNode != nil && propsNode.Kind == yaml.MappingNode {
		var err error
		iterMapping(propsNode, func(propName string, propNode *yaml.Node) {
			if err != nil {
				return
			}
			pDef, pErr := parseSchema(propNode)
			if pErr != nil {
				err = fmt.Errorf("property %s: %w", propName, pErr)
				return
			}
			def.properties = append(def.properties, namedProp{name: propName, schema: pDef})
		})
		if err != nil {
			return err
		}
	}

	if addNode := mapLookup(node, "additionalProperties"); addNode != nil {
		switch addNode.Kind {
		case yaml.ScalarNode:
			def.hasAdditionalBool = true
			def.additionalBool = addNode.Value == "true"
		case yaml.MappingNode:
			sub, err := parseSchema(addNode)
			if err != nil {
				return fmt.Errorf("additionalProperties: %w", err)
			}
			def.additionalSchema = &sub
		}
	}

	if itemsNode := mapLookup(node, "items"); itemsNode != nil {
		sub, err := parseSchema(itemsNode)
		if err != nil {
			return fmt.Errorf("items: %w", err)
		}
		def.items = &sub
	}

	if oneOfNode := mapLookup(node, "oneOf"); oneOfNode != nil {
		for _, item := range seqValues(oneOfNode) {
			sub, err := parseSchema(item)
			if err != nil {
				return fmt.Errorf("oneOf: %w", err)
			}
			def.oneOf = append(def.oneOf, sub)
		}
		if ref, ok := detectNullableOneOfRef(def.oneOf); ok {
			def.ref = ref
			def.nullableFromOneOfRef = true
		}
	}
	return nil
}

func detectNullableOneOfRef(branches []schemaDef) (string, bool) {
	if len(branches) != 2 {
		return "", false
	}
	var ref string
	hasNull := false
	for _, b := range branches {
		if b.ref != "" && ref == "" {
			ref = b.ref
			continue
		}
		if len(b.types) == 1 && b.types[0] == "null" {
			hasNull = true
		}
	}
	if ref != "" && hasNull {
		return ref, true
	}
	return "", false
}

func assignInlineEnumNames(schemas []namedSchema) {
	for i := range schemas {
		parent := schemas[i].name
		for j := range schemas[i].schema.properties {
			prop := &schemas[i].schema.properties[j]
			if prop.schema.ref == "" && len(prop.schema.enumValues) > 0 && prop.schema.primaryType() == "string" {
				prop.schema.inlineEnumTypeName = parent + toGoIdent(prop.name)
			}
		}
	}
}

func (d schemaDef) isNullable() bool {
	if d.nullableFromOneOfRef {
		return true
	}
	for _, t := range d.types {
		if t == "null" {
			return true
		}
	}
	return false
}

func (d schemaDef) primaryType() string {
	for _, t := range d.types {
		if t != "null" {
			return t
		}
	}
	return ""
}

func (d schemaDef) refName() string {
	return strings.TrimPrefix(d.ref, refPrefix)
}

func renderGo(specLabel string, spec openAPISpec) ([]byte, error) {
	needsTime := specNeedsGoTime(spec)

	var buf bytes.Buffer
	fmt.Fprintf(&buf, "// Code generated by cmd/corev1gen from %s; DO NOT EDIT.\n", specLabel)
	fmt.Fprintf(&buf, "// Source: %s (OpenAPI %s, version %s)\n", spec.infoTitle, spec.openapiVersion, spec.infoVersion)
	buf.WriteString("//\n")
	buf.WriteString("// This package contains reusable schema types only (no HTTP client wrappers).\n\n")
	fmt.Fprintf(&buf, "package %s\n\n", goPackageName)
	if needsTime {
		buf.WriteString("import \"time\"\n\n")
	}

	for _, ns := range spec.schemas {
		if ns.schema.ref == "" && len(ns.schema.enumValues) > 0 && ns.schema.primaryType() == "string" {
			writeGoEnum(&buf, enumDef{
				name:        ns.name,
				description: ns.schema.description,
				values:      ns.schema.enumValues,
			})
			continue
		}
		if ns.schema.primaryType() == "object" {
			for _, prop := range ns.schema.properties {
				if prop.schema.inlineEnumTypeName != "" {
					writeGoEnum(&buf, enumDef{
						name:        prop.schema.inlineEnumTypeName,
						description: fmt.Sprintf("%s is the allowed value set for %s.%s.", prop.schema.inlineEnumTypeName, ns.name, prop.name),
						values:      prop.schema.enumValues,
					})
				}
			}
			writeGoStruct(&buf, ns.name, ns.schema)
			continue
		}
		return nil, fmt.Errorf("unsupported top-level schema %s (type=%v)", ns.name, ns.schema.types)
	}

	formatted, err := format.Source(buf.Bytes())
	if err != nil {
		return nil, fmt.Errorf("gofmt generated Go output: %w\n%s", err, buf.String())
	}
	return formatted, nil
}

func specNeedsGoTime(spec openAPISpec) bool {
	for _, ns := range spec.schemas {
		if schemaNeedsGoTime(ns.schema) {
			return true
		}
	}
	return false
}

func schemaNeedsGoTime(def schemaDef) bool {
	if def.primaryType() == "string" && def.format == "date-time" {
		return true
	}
	if def.items != nil && schemaNeedsGoTime(*def.items) {
		return true
	}
	if def.additionalSchema != nil && schemaNeedsGoTime(*def.additionalSchema) {
		return true
	}
	for _, p := range def.properties {
		if schemaNeedsGoTime(p.schema) {
			return true
		}
	}
	return false
}

func writeGoEnum(buf *bytes.Buffer, e enumDef) {
	writeGoDoc(buf, e.description, "")
	fmt.Fprintf(buf, "type %s string\n\n", e.name)
	buf.WriteString("const (\n")
	for _, v := range e.values {
		fmt.Fprintf(buf, "\t%s%s %s = %q\n", e.name, toGoIdent(v), e.name, v)
	}
	buf.WriteString(")\n\n")
}

func writeGoStruct(buf *bytes.Buffer, name string, def schemaDef) {
	doc := def.description
	if def.hasAdditionalBool && def.additionalBool {
		if doc != "" {
			doc += "\n\n"
		}
		doc += "Additional properties are permitted by the OpenAPI schema."
	}
	writeGoDoc(buf, doc, "")
	fmt.Fprintf(buf, "type %s struct {\n", name)
	for _, prop := range def.properties {
		required := def.required[prop.name]
		fieldType := goFieldType(prop.schema, required)
		tag := fmt.Sprintf("`json:%q`", jsonTag(prop.name, required))
		writeGoFieldDoc(buf, prop.schema)
		fmt.Fprintf(buf, "\t%s %s %s\n", toGoIdent(prop.name), fieldType, tag)
	}
	buf.WriteString("}\n\n")
}

func writeGoFieldDoc(buf *bytes.Buffer, def schemaDef) {
	var notes []string
	if def.description != "" {
		notes = append(notes, def.description)
	}
	if def.hasConst {
		notes = append(notes, fmt.Sprintf("Constant value: %s.", def.constVal))
	}
	if def.pattern != "" {
		notes = append(notes, fmt.Sprintf("Pattern: %s.", def.pattern))
	}
	if len(notes) > 0 {
		writeGoDoc(buf, strings.Join(notes, " "), "\t")
	}
}

func writeGoDoc(buf *bytes.Buffer, text, indent string) {
	text = strings.TrimSpace(text)
	if text == "" {
		return
	}
	for _, para := range strings.Split(text, "\n") {
		line := strings.TrimSpace(para)
		if line == "" {
			fmt.Fprintf(buf, "%s//\n", indent)
			continue
		}
		fmt.Fprintf(buf, "%s// %s\n", indent, line)
	}
}

func jsonTag(name string, required bool) string {
	if required {
		return name
	}
	return name + ",omitempty"
}

func goFieldType(def schemaDef, required bool) string {
	nullable := def.isNullable()
	if def.ref != "" {
		base := def.refName()
		if !required || nullable {
			return "*" + base
		}
		return base
	}
	if def.inlineEnumTypeName != "" {
		if !required || nullable {
			return "*" + def.inlineEnumTypeName
		}
		return def.inlineEnumTypeName
	}

	base, isRefKind := goBaseType(def)
	if isRefKind {
		return base
	}
	if !required || nullable {
		return "*" + base
	}
	return base
}

func goBaseType(def schemaDef) (string, bool) {
	switch def.primaryType() {
	case "string":
		if def.format == "date-time" {
			return "time.Time", false
		}
		return "string", false
	case "integer":
		if def.format == "int64" {
			return "int64", false
		}
		return "int", false
	case "number":
		return "float64", false
	case "boolean":
		return "bool", false
	case "array":
		elem := "any"
		if def.items != nil {
			elem = goValueType(*def.items)
		}
		return "[]" + elem, true
	case "object":
		if def.additionalSchema != nil {
			return "map[string]" + goValueType(*def.additionalSchema), true
		}
		return "map[string]any", true
	default:
		return "any", true
	}
}

func goValueType(def schemaDef) string {
	if def.ref != "" {
		return def.refName()
	}
	if def.inlineEnumTypeName != "" {
		return def.inlineEnumTypeName
	}
	base, _ := goBaseType(def)
	return base
}

func renderTS(specLabel string, spec openAPISpec) []byte {
	var buf bytes.Buffer
	fmt.Fprintf(&buf, "// Code generated by cmd/corev1gen from %s; DO NOT EDIT.\n", specLabel)
	fmt.Fprintf(&buf, "// Source: %s (OpenAPI %s, version %s)\n", spec.infoTitle, spec.openapiVersion, spec.infoVersion)
	buf.WriteString("//\n")
	buf.WriteString("// Types-only definitions — no HTTP client wrappers or runtime fetch code.\n\n")

	for _, ns := range spec.schemas {
		if ns.schema.ref == "" && len(ns.schema.enumValues) > 0 && ns.schema.primaryType() == "string" {
			writeTSEnum(&buf, enumDef{
				name:        ns.name,
				description: ns.schema.description,
				values:      ns.schema.enumValues,
			})
			continue
		}
		if ns.schema.primaryType() == "object" {
			for _, prop := range ns.schema.properties {
				if prop.schema.inlineEnumTypeName != "" {
					writeTSEnum(&buf, enumDef{
						name:        prop.schema.inlineEnumTypeName,
						description: fmt.Sprintf("Allowed values for %s.%s.", ns.name, prop.name),
						values:      prop.schema.enumValues,
					})
				}
			}
			writeTSInterface(&buf, ns.name, ns.schema)
		}
	}
	return buf.Bytes()
}

func writeTSEnum(buf *bytes.Buffer, e enumDef) {
	writeTSDoc(buf, e.description, nil, "")
	quoted := make([]string, len(e.values))
	for i, v := range e.values {
		quoted[i] = fmt.Sprintf("%q", v)
	}
	fmt.Fprintf(buf, "export type %s = %s;\n\n", e.name, strings.Join(quoted, " | "))
}

func writeTSInterface(buf *bytes.Buffer, name string, def schemaDef) {
	writeTSDoc(buf, def.description, nil, "")
	fmt.Fprintf(buf, "export interface %s {\n", name)
	for _, prop := range def.properties {
		required := def.required[prop.name]
		opt := ""
		if !required {
			opt = "?"
		}
		writeTSDoc(buf, prop.schema.description, tsFieldTags(prop.schema), "  ")
		fmt.Fprintf(buf, "  %s%s: %s;\n", prop.name, opt, tsType(prop.schema))
	}
	if def.hasAdditionalBool && def.additionalBool {
		buf.WriteString("  [key: string]: unknown;\n")
	}
	buf.WriteString("}\n\n")
}

func tsFieldTags(def schemaDef) []string {
	var tags []string
	if def.format != "" {
		tags = append(tags, "@format "+def.format)
	}
	if def.pattern != "" {
		tags = append(tags, "@pattern "+def.pattern)
	}
	return tags
}

func writeTSDoc(buf *bytes.Buffer, description string, tags []string, indent string) {
	description = strings.TrimSpace(description)
	if description == "" && len(tags) == 0 {
		return
	}
	if !strings.Contains(description, "\n") && len(tags) == 0 {
		fmt.Fprintf(buf, "%s/** %s */\n", indent, description)
		return
	}
	fmt.Fprintf(buf, "%s/**\n", indent)
	if description != "" {
		for _, line := range strings.Split(description, "\n") {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" {
				fmt.Fprintf(buf, "%s *\n", indent)
				continue
			}
			fmt.Fprintf(buf, "%s * %s\n", indent, trimmed)
		}
	}
	for _, tag := range tags {
		fmt.Fprintf(buf, "%s * %s\n", indent, tag)
	}
	fmt.Fprintf(buf, "%s */\n", indent)
}

func tsType(def schemaDef) string {
	base := tsBaseType(def)
	if def.isNullable() && !strings.HasSuffix(base, "| null") {
		return base + " | null"
	}
	return base
}

func tsBaseType(def schemaDef) string {
	if def.ref != "" {
		return def.refName()
	}
	if def.inlineEnumTypeName != "" {
		return def.inlineEnumTypeName
	}
	if def.hasConst {
		if def.primaryType() == "string" {
			return fmt.Sprintf("%q", def.constVal)
		}
		return def.constVal
	}
	switch def.primaryType() {
	case "string":
		return "string"
	case "integer", "number":
		return "number"
	case "boolean":
		return "boolean"
	case "array":
		elem := "unknown"
		if def.items != nil {
			elem = tsType(*def.items)
		}
		if strings.Contains(elem, " | ") {
			return "(" + elem + ")[]"
		}
		return elem + "[]"
	case "object":
		if def.additionalSchema != nil {
			return "Record<string, " + tsType(*def.additionalSchema) + ">"
		}
		return "Record<string, unknown>"
	default:
		return "unknown"
	}
}

func toGoIdent(raw string) string {
	parts := splitIdentParts(raw)
	var b strings.Builder
	for _, part := range parts {
		lower := strings.ToLower(part)
		if init, ok := commonInitialisms[lower]; ok {
			b.WriteString(init)
			continue
		}
		b.WriteString(strings.ToUpper(lower[:1]))
		if len(lower) > 1 {
			b.WriteString(lower[1:])
		}
	}
	if b.Len() == 0 {
		return "Value"
	}
	return b.String()
}

func splitIdentParts(raw string) []string {
	var parts []string
	var cur strings.Builder
	flush := func() {
		if cur.Len() > 0 {
			parts = append(parts, cur.String())
			cur.Reset()
		}
	}
	for _, r := range raw {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			cur.WriteRune(r)
			continue
		}
		flush()
	}
	flush()
	return parts
}

func mapLookup(node *yaml.Node, key string) *yaml.Node {
	if node == nil || node.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(node.Content); i += 2 {
		if node.Content[i].Value == key {
			return node.Content[i+1]
		}
	}
	return nil
}

func iterMapping(node *yaml.Node, fn func(key string, val *yaml.Node)) {
	if node == nil || node.Kind != yaml.MappingNode {
		return
	}
	for i := 0; i+1 < len(node.Content); i += 2 {
		fn(node.Content[i].Value, node.Content[i+1])
	}
}

func seqValues(node *yaml.Node) []*yaml.Node {
	if node == nil || node.Kind != yaml.SequenceNode {
		return nil
	}
	return node.Content
}

func scalarString(node *yaml.Node) string {
	if node == nil || node.Kind != yaml.ScalarNode {
		return ""
	}
	return node.Value
}

func parseTypes(node *yaml.Node) []string {
	if node == nil {
		return nil
	}
	if node.Kind == yaml.ScalarNode {
		return []string{node.Value}
	}
	if node.Kind == yaml.SequenceNode {
		out := make([]string, 0, len(node.Content))
		for _, item := range node.Content {
			out = append(out, item.Value)
		}
		return out
	}
	return nil
}

func parseStringSeq(node *yaml.Node) []string {
	if node == nil || node.Kind != yaml.SequenceNode {
		return nil
	}
	out := make([]string, 0, len(node.Content))
	for _, item := range node.Content {
		out = append(out, item.Value)
	}
	return out
}
