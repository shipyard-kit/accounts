package ofrep

import (
	_ "embed"
	"fmt"
	"reflect"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

//go:embed flags.schema.yaml
var embeddedSchemaYAML []byte

//go:embed flags.rules.yaml
var embeddedRulesYAML []byte

const (
	ExposurePublic   = "public"
	ExposureInternal = "internal"
)

// Schema defines the canonical OFREP v1 flag contract shared across Go and Node.js.
type Schema struct {
	SchemaVersion          int              `yaml:"schemaVersion"`
	Revision               string           `yaml:"revision"`
	Routing                RoutingConfig    `yaml:"routing"`
	ClientContextAllowlist []string         `yaml:"clientContextAllowlist"`
	Flags                  []FlagDefinition `yaml:"flags"`

	byKey       map[string]FlagDefinition
	publicFlags []FlagDefinition
	allowlist   map[string]struct{}
}

// RoutingConfig declares static backend defaults and optional prefix overrides.
type RoutingConfig struct {
	DefaultBackend    BackendID            `yaml:"defaultBackend"`
	UpstreamTimeoutMs int                  `yaml:"upstreamTimeoutMs"`
	PrefixOverrides   map[string]BackendID `yaml:"prefixOverrides"`
}

// FlagDefinition describes a single declared feature flag.
type FlagDefinition struct {
	Key          string         `yaml:"key"`
	Type         string         `yaml:"type"`
	DefaultValue any            `yaml:"defaultValue"`
	Exposure     string         `yaml:"exposure"`
	Owner        string         `yaml:"owner"`
	ExpiresAt    string         `yaml:"expiresAt"`
	Description  string         `yaml:"description"`
	Variants     map[string]any `yaml:"variants"`
}

// RuleSet defines deterministic SelfHostedAdapter evaluation rules.
type RuleSet struct {
	SchemaVersion int                 `yaml:"schemaVersion"`
	Revision      string              `yaml:"revision"`
	Rules         map[string]FlagRule `yaml:"rules"`
}

// FlagRule holds kill-switch, default variant, and ordered targeting rules for one flag.
type FlagRule struct {
	Enabled        bool            `yaml:"enabled"`
	DefaultVariant string          `yaml:"defaultVariant"`
	Rules          []TargetingRule `yaml:"rules"`
}

// TargetingRule represents a single ordered condition + percentage rollout rule.
type TargetingRule struct {
	Name           string          `yaml:"name"`
	Conditions     []RuleCondition `yaml:"conditions"`
	Variant        string          `yaml:"variant"`
	RolloutPercent float64         `yaml:"rolloutPercent"`
}

// RuleCondition compares a trusted context attribute against expected values.
type RuleCondition struct {
	Attribute string   `yaml:"attribute"`
	Operator  string   `yaml:"operator"` // "in" | "eq"
	Values    []string `yaml:"values"`
	Value     string   `yaml:"value"`
}

// LoadEmbeddedSchema parses and validates the embedded canonical schema and rules.
func LoadEmbeddedSchema() (*Schema, *RuleSet, error) {
	schema, err := ParseSchema(embeddedSchemaYAML)
	if err != nil {
		return nil, nil, err
	}
	rules, err := ParseRuleSet(embeddedRulesYAML, schema)
	if err != nil {
		return nil, nil, err
	}
	return schema, rules, nil
}

// ParseSchema decodes and strictly validates a flags.schema.yaml document.
func ParseSchema(data []byte) (*Schema, error) {
	var s Schema
	if err := yaml.Unmarshal(data, &s); err != nil {
		return nil, fmt.Errorf("parse flags schema: %w", err)
	}
	if s.SchemaVersion != 1 {
		return nil, fmt.Errorf("unsupported schemaVersion %d", s.SchemaVersion)
	}
	if strings.TrimSpace(s.Revision) == "" {
		return nil, fmt.Errorf("schema revision is required")
	}
	if !isValidBackendID(s.Routing.DefaultBackend) {
		return nil, fmt.Errorf("invalid routing.defaultBackend %q", s.Routing.DefaultBackend)
	}
	if s.Routing.UpstreamTimeoutMs <= 0 {
		s.Routing.UpstreamTimeoutMs = 450
	}
	for prefix, backend := range s.Routing.PrefixOverrides {
		if strings.TrimSpace(prefix) == "" || !isValidBackendID(backend) {
			return nil, fmt.Errorf("invalid prefixOverride %q -> %q", prefix, backend)
		}
	}

	s.allowlist = make(map[string]struct{}, len(s.ClientContextAllowlist))
	for _, key := range s.ClientContextAllowlist {
		k := strings.TrimSpace(key)
		if k != "" {
			s.allowlist[k] = struct{}{}
		}
	}

	s.byKey = make(map[string]FlagDefinition, len(s.Flags))
	for _, f := range s.Flags {
		if strings.TrimSpace(f.Key) == "" {
			return nil, fmt.Errorf("flag key is required")
		}
		if _, dup := s.byKey[f.Key]; dup {
			return nil, fmt.Errorf("duplicate flag key %q", f.Key)
		}
		if strings.TrimSpace(f.Owner) == "" {
			return nil, fmt.Errorf("flag %q missing required owner", f.Key)
		}
		if _, err := time.Parse(time.RFC3339, f.ExpiresAt); err != nil {
			return nil, fmt.Errorf("flag %q has invalid RFC3339 expiresAt %q: %w", f.Key, f.ExpiresAt, err)
		}
		if f.Exposure != ExposurePublic && f.Exposure != ExposureInternal {
			return nil, fmt.Errorf("flag %q has invalid exposure %q", f.Key, f.Exposure)
		}
		if !valueMatchesType(f.Type, f.DefaultValue) {
			return nil, fmt.Errorf("flag %q defaultValue %#v does not match declared type %q", f.Key, f.DefaultValue, f.Type)
		}
		for variantName, val := range f.Variants {
			if !valueMatchesType(f.Type, val) {
				return nil, fmt.Errorf("flag %q variant %q value %#v does not match type %q", f.Key, variantName, val, f.Type)
			}
		}
		s.byKey[f.Key] = f
		if f.Exposure == ExposurePublic {
			s.publicFlags = append(s.publicFlags, f)
		}
	}

	return &s, nil
}

// ParseRuleSet decodes and validates a flags.rules.yaml document against schema.
func ParseRuleSet(data []byte, schema *Schema) (*RuleSet, error) {
	var rs RuleSet
	if err := yaml.Unmarshal(data, &rs); err != nil {
		return nil, fmt.Errorf("parse flags rules: %w", err)
	}
	if strings.TrimSpace(rs.Revision) == "" {
		return nil, fmt.Errorf("rules revision is required")
	}
	if schema != nil {
		for key, fr := range rs.Rules {
			def, ok := schema.byKey[key]
			if !ok {
				return nil, fmt.Errorf("rule references unknown flag %q", key)
			}
			defVal, ok := def.Variants[fr.DefaultVariant]
			if !ok {
				return nil, fmt.Errorf("flag %q rule defaultVariant %q not in schema variants", key, fr.DefaultVariant)
			}
			if !reflect.DeepEqual(defVal, def.DefaultValue) {
				return nil, fmt.Errorf("flag %q rule defaultVariant %q value %#v does not match schema defaultValue %#v", key, fr.DefaultVariant, defVal, def.DefaultValue)
			}
			for _, tr := range fr.Rules {
				if _, ok := def.Variants[tr.Variant]; !ok {
					return nil, fmt.Errorf("flag %q rule %q references unknown variant %q", key, tr.Name, tr.Variant)
				}
				if tr.RolloutPercent < 0 || tr.RolloutPercent > 100 {
					return nil, fmt.Errorf("flag %q rule %q rolloutPercent %v out of range [0, 100]", key, tr.Name, tr.RolloutPercent)
				}
				for _, cond := range tr.Conditions {
					if cond.Operator != "in" && cond.Operator != "eq" {
						return nil, fmt.Errorf("flag %q rule %q has unsupported operator %q", key, tr.Name, cond.Operator)
					}
				}
			}
		}
	}
	return &rs, nil
}

// Flag looks up any declared flag definition (public or internal) for trusted
// server-side evaluation. HTTP handlers must continue using PublicFlag.
func (s *Schema) Flag(key string) (FlagDefinition, bool) {
	if s == nil {
		return FlagDefinition{}, false
	}
	def, ok := s.byKey[key]
	return def, ok
}

// PublicFlag looks up a flag strictly within the public exposure allowlist.
func (s *Schema) PublicFlag(key string) (FlagDefinition, bool) {
	def, ok := s.byKey[key]
	if !ok || def.Exposure != ExposurePublic {
		return FlagDefinition{}, false
	}
	return def, true
}

// PublicFlags returns a defensive copy of all public flag definitions.
func (s *Schema) PublicFlags() []FlagDefinition {
	out := make([]FlagDefinition, len(s.publicFlags))
	copy(out, s.publicFlags)
	return out
}

// IsAllowedClientAttr reports whether a client-supplied context attribute is permitted.
func (s *Schema) IsAllowedClientAttr(key string) bool {
	_, ok := s.allowlist[key]
	return ok
}

func isValidBackendID(id BackendID) bool {
	switch id {
	case BackendSelfHosted, BackendCloudflare, BackendGuance:
		return true
	default:
		return false
	}
}

func valueMatchesType(declaredType string, val any) bool {
	switch declaredType {
	case "boolean":
		_, ok := val.(bool)
		return ok
	case "string":
		_, ok := val.(string)
		return ok
	case "number":
		switch val.(type) {
		case int, int64, float64:
			return true
		default:
			return false
		}
	case "object":
		_, ok := val.(map[string]any)
		return ok
	default:
		return false
	}
}
