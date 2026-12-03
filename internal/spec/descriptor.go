package spec

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
)

// Author is a descriptor author entry (§3.4).
type Author struct {
	Name  string `json:"name"`
	Email string `json:"email,omitempty"`
}

// Referral is a publisher-written reference (§5.1).
type Referral struct {
	Kind    string `json:"kind"`
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
	Digest  string `json:"digest,omitempty"`
}

// ModelRequirements is the agent model requirements block.
type ModelRequirements struct {
	Providers        []string `json:"providers,omitempty"`
	MinContextTokens int64    `json:"minContextTokens,omitempty"`
	Capabilities     []string `json:"capabilities,omitempty"`
}

// References buckets agent referrals by kind; each entry's kind must match
// its bucket (§3.4, §5.1).
type References struct {
	Tools     []Referral `json:"tools,omitempty"`
	MCP       []Referral `json:"mcp,omitempty"`
	Skills    []Referral `json:"skills,omitempty"`
	Prompts   []Referral `json:"prompts,omitempty"`
	SubAgents []Referral `json:"subAgents,omitempty"`
}

// AgentIO holds JSON Schema documents; their internal shape is JSON Schema's
// business, so they are size-capped but not strictly decoded.
type AgentIO struct {
	Input  json.RawMessage `json:"input,omitempty"`
	Output json.RawMessage `json:"output,omitempty"`
}

// Evals mirrors the evals layer index; entry shape is under-specified in
// v0.x and left opaque.
type Evals struct {
	Datasets []json.RawMessage `json:"datasets,omitempty"`
	Suites   []json.RawMessage `json:"suites,omitempty"`
}

// AgentSpec is the agent descriptor payload (§3.4).
type AgentSpec struct {
	Name               string             `json:"name"`
	Version            string             `json:"version"`
	Description        string             `json:"description,omitempty"`
	License            string             `json:"license,omitempty"`
	Authors            []Author           `json:"authors,omitempty"`
	Labels             []string           `json:"labels,omitempty"`
	Model              *ModelRequirements `json:"model,omitempty"`
	References         *References        `json:"references,omitempty"`
	IO                 *AgentIO           `json:"io,omitempty"`
	InstructionsDigest string             `json:"instructionsDigest"`
	Evals              *Evals             `json:"evals,omitempty"`
	Annotations        map[string]string  `json:"annotations,omitempty"`
}

// MCPTransport carries the transport kind plus its endpoint/command config.
type MCPTransport struct {
	Type     string   `json:"type"`
	Endpoint string   `json:"endpoint,omitempty"`
	Command  []string `json:"command,omitempty"`
}

// MCPTool declares a tool the server exposes.
type MCPTool struct {
	Name        string          `json:"name"`
	Description string          `json:"description,omitempty"`
	InputSchema json.RawMessage `json:"inputSchema,omitempty"`
}

// MCPSpec is the MCP server descriptor payload (§3.4).
type MCPSpec struct {
	Name         string            `json:"name"`
	Version      string            `json:"version"`
	Description  string            `json:"description,omitempty"`
	License      string            `json:"license,omitempty"`
	Authors      []Author          `json:"authors,omitempty"`
	Labels       []string          `json:"labels,omitempty"`
	Transport    *MCPTransport     `json:"transport"`
	Capabilities []string          `json:"capabilities,omitempty"`
	Tools        []MCPTool         `json:"tools,omitempty"`
	Container    string            `json:"container,omitempty"`
	Annotations  map[string]string `json:"annotations,omitempty"`
}

// SkillSpec is the skill descriptor payload (§3.4); requiredTools may be
// name-only.
type SkillSpec struct {
	Name          string            `json:"name"`
	Version       string            `json:"version"`
	Description   string            `json:"description,omitempty"`
	License       string            `json:"license,omitempty"`
	Labels        []string          `json:"labels,omitempty"`
	Procedure     string            `json:"procedure,omitempty"`
	Examples      []json.RawMessage `json:"examples,omitempty"`
	RequiredTools []Referral        `json:"requiredTools,omitempty"`
	Annotations   map[string]string `json:"annotations,omitempty"`
}

// PromptVariable is a template variable.
type PromptVariable struct {
	Name     string `json:"name"`
	Type     string `json:"type,omitempty"`
	Required bool   `json:"required,omitempty"`
	Default  any    `json:"default,omitempty"`
}

// PromptTemplate is a named prompt template.
type PromptTemplate struct {
	Name      string           `json:"name"`
	Body      string           `json:"body"`
	Variables []PromptVariable `json:"variables,omitempty"`
}

// TemperatureRange bounds sampling temperature.
type TemperatureRange struct {
	Min float64 `json:"min,omitempty"`
	Max float64 `json:"max,omitempty"`
}

// ModelHints carries prompt model hints.
type ModelHints struct {
	Providers   []string          `json:"providers,omitempty"`
	Temperature *TemperatureRange `json:"temperature,omitempty"`
}

// PromptSpec is the prompt descriptor payload (§3.4).
type PromptSpec struct {
	Name        string            `json:"name"`
	Version     string            `json:"version"`
	Description string            `json:"description,omitempty"`
	License     string            `json:"license,omitempty"`
	Labels      []string          `json:"labels,omitempty"`
	Templates   []PromptTemplate  `json:"templates"`
	ModelHints  *ModelHints       `json:"modelHints,omitempty"`
	Tests       []json.RawMessage `json:"tests,omitempty"`
	Annotations map[string]string `json:"annotations,omitempty"`
}

// Descriptor is a parsed, validated config blob (§3.4): the envelope plus
// the typed spec for the envelope's type.
type Descriptor struct {
	SchemaVersion int
	Type          Type
	Agent         *AgentSpec
	MCP           *MCPSpec
	Skill         *SkillSpec
	Prompt        *PromptSpec
}

// FieldError is one machine-readable validation failure.
type FieldError struct {
	Field  string `json:"field"`
	Rule   string `json:"rule"`
	Detail string `json:"detail,omitempty"`
}

// ValidationError accumulates FieldErrors; it renders as a readable string
// and carries the structured list for problem+json detail.
type ValidationError struct {
	Errors []FieldError `json:"errors"`
}

func (e *ValidationError) Error() string {
	var b strings.Builder
	for i, fe := range e.Errors {
		if i > 0 {
			b.WriteString("; ")
		}
		fmt.Fprintf(&b, "%s: %s", fe.Field, fe.Detail)
	}
	return b.String()
}

type validator struct{ errs []FieldError }

func (v *validator) addf(field, rule, format string, args ...any) {
	v.errs = append(v.errs, FieldError{Field: field, Rule: rule, Detail: fmt.Sprintf(format, args...)})
}

func (v *validator) err() error {
	if len(v.errs) == 0 {
		return nil
	}
	return &ValidationError{Errors: v.errs}
}

// secretishKeys are structurally flagged in descriptor payloads (§7.3):
// the rule is key-name matching, never heuristic value scanning.
var secretishKeys = []string{"password", "token", "apikey", "privatekey", "credentials"}

func scanSecretish(field string, raw json.RawMessage, v *validator) {
	var root any
	if err := json.Unmarshal(raw, &root); err != nil {
		return
	}
	walkSecretish(field, root, v)
}

func walkSecretish(path string, node any, v *validator) {
	switch n := node.(type) {
	case map[string]any:
		for k, val := range n {
			child := k
			if path != "" {
				child = path + "." + k
			}
			for _, s := range secretishKeys {
				if strings.EqualFold(k, s) {
					v.addf(child, "secretish-key", "descriptor keys matching %q are rejected; secrets belong in platform config, not artifact payloads", s)
					break
				}
			}
			walkSecretish(child, val, v)
		}
	case []any:
		for i, val := range n {
			walkSecretish(fmt.Sprintf("%s[%d]", path, i), val, v)
		}
	}
}

// ParseDescriptor parses and validates a raw descriptor payload for want.
// Strict everywhere: unknown envelope and spec fields are rejected.
func ParseDescriptor(raw []byte, want Type) (*Descriptor, error) {
	if len(raw) > MaxDescriptorBytes {
		return nil, fmt.Errorf("descriptor exceeds %d bytes", MaxDescriptorBytes)
	}
	var envelope struct {
		SchemaVersion *int            `json:"schemaVersion"`
		Type          *string         `json:"type"`
		Spec          json.RawMessage `json:"spec"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&envelope); err != nil {
		return nil, fmt.Errorf("descriptor envelope rejected: %w", err)
	}
	if dec.More() {
		return nil, fmt.Errorf("descriptor contains trailing data")
	}
	v := &validator{}
	if envelope.SchemaVersion == nil {
		v.addf("schemaVersion", "required", "schemaVersion is required")
	} else if *envelope.SchemaVersion != 1 {
		v.addf("schemaVersion", "unsupported", "schemaVersion %d unsupported, want 1", *envelope.SchemaVersion)
	}
	if envelope.Type == nil {
		v.addf("type", "required", "type is required")
		return nil, v.err()
	}
	got := Type(*envelope.Type)
	if !got.Valid() {
		v.addf("type", "invalid", "unknown type %q", *envelope.Type)
		return nil, v.err()
	}
	if got != want {
		v.addf("type", "mismatch", "descriptor type %q does not match requested %q", got, want)
		return nil, v.err()
	}
	if len(envelope.Spec) == 0 {
		v.addf("spec", "required", "spec is required")
	}
	if envelope.SchemaVersion == nil || *envelope.SchemaVersion != 1 {
		return nil, v.err()
	}
	scanSecretish("spec", envelope.Spec, v)

	d := &Descriptor{SchemaVersion: *envelope.SchemaVersion, Type: got}
	var err error
	switch got {
	case TypeAgent:
		d.Agent, err = decodeSpec[AgentSpec](envelope.Spec, v)
		if d.Agent != nil {
			validateAgent(d.Agent, v)
		}
	case TypeMCP:
		d.MCP, err = decodeSpec[MCPSpec](envelope.Spec, v)
		if d.MCP != nil {
			validateMCP(d.MCP, v)
		}
	case TypeSkill:
		d.Skill, err = decodeSpec[SkillSpec](envelope.Spec, v)
		if d.Skill != nil {
			validateSkill(d.Skill, v)
		}
	case TypePrompt:
		d.Prompt, err = decodeSpec[PromptSpec](envelope.Spec, v)
		if d.Prompt != nil {
			validatePrompt(d.Prompt, v)
		}
	}
	if err != nil {
		return nil, err
	}
	return d, v.err()
}

func decodeSpec[T any](raw json.RawMessage, v *validator) (*T, error) {
	var spec T
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&spec); err != nil {
		v.addf("spec", "strict-schema", "%s", err)
		return nil, err
	}
	return &spec, nil
}

func validateCommon(v *validator, prefix, name, version string, labels []string, annotations map[string]string) {
	if err := ValidateName(name); err != nil {
		v.addf(prefix+"name", "invalid", "%s", err)
	}
	if err := ValidateVersion(version); err != nil {
		v.addf(prefix+"version", "invalid", "%s", err)
	}
	if err := ValidateLabels(labels); err != nil {
		v.addf(prefix+"labels", "invalid", "%s", err)
	}
	if err := ValidateAnnotations(annotations); err != nil {
		v.addf(prefix+"annotations", "invalid", "%s", err)
	}
}

func validateAgent(a *AgentSpec, v *validator) {
	validateCommon(v, "", a.Name, a.Version, a.Labels, a.Annotations)
	if err := ValidateDigest(a.InstructionsDigest); err != nil {
		v.addf("instructionsDigest", "required", "agent descriptors carry the digest of the instructions layer: %s", err)
	}
	if a.IO != nil {
		for _, f := range []struct {
			name string
			doc  json.RawMessage
		}{{"io.input", a.IO.Input}, {"io.output", a.IO.Output}} {
			if len(f.doc) > MaxJSONSchemaBytes {
				v.addf(f.name, "too-large", "JSON Schema exceeds %d bytes", MaxJSONSchemaBytes)
			}
		}
	}
	if a.References != nil {
		all := append(append(append(append(a.References.Tools, a.References.MCP...), a.References.Skills...), a.References.Prompts...), a.References.SubAgents...)
		if len(all) > MaxReferrals {
			v.addf("references", "too-many", "%d referrals exceed the %d cap", len(all), MaxReferrals)
			return
		}
		for i := range a.References.Tools {
			validateReferral(v, fmt.Sprintf("references.tools[%d]", i), "tool", a.References.Tools[i], true)
		}
		for i := range a.References.MCP {
			validateReferral(v, fmt.Sprintf("references.mcp[%d]", i), "mcp", a.References.MCP[i], false)
		}
		for i := range a.References.Skills {
			validateReferral(v, fmt.Sprintf("references.skills[%d]", i), "skill", a.References.Skills[i], false)
		}
		for i := range a.References.Prompts {
			validateReferral(v, fmt.Sprintf("references.prompts[%d]", i), "prompt", a.References.Prompts[i], false)
		}
		for i := range a.References.SubAgents {
			validateReferral(v, fmt.Sprintf("references.subAgents[%d]", i), "subAgent", a.References.SubAgents[i], false)
		}
	}
}

// validateReferral checks one referral. kind is the bucket-implied kind;
// nameOnly allows omitting version and digest (skill requiredTools). Tools
// are external capabilities and never carry a publisher digest.
func validateReferral(v *validator, field, kind string, r Referral, nameOnly bool) {
	if r.Kind != kind {
		v.addf(field+".kind", "mismatch", "referral kind %q does not match bucket %q", r.Kind, kind)
	}
	if kind == "tool" {
		if r.Name == "" || strings.ContainsFunc(r.Name, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
			v.addf(field+".name", "invalid", "tool names are free strings but must be non-empty and control-char-free")
		}
		if r.Digest != "" {
			v.addf(field+".digest", "invalid", "tools are capabilities, not artifacts: digests are not accepted")
		}
		return
	}
	if err := ValidateName(r.Name); err != nil {
		v.addf(field+".name", "invalid", "%s", err)
	}
	if r.Version == "" && r.Digest == "" && !nameOnly {
		v.addf(field, "required", "referral needs a version or digest")
	}
	if r.Version != "" {
		if err := ValidateVersion(r.Version); err != nil {
			v.addf(field+".version", "invalid", "%s", err)
		}
	}
	if r.Digest != "" {
		if r.Digest == DigestExternal {
			v.addf(field+".digest", "reserved", "the %s sentinel is never accepted from publishers", DigestExternal)
		} else if err := ValidateDigest(r.Digest); err != nil {
			v.addf(field+".digest", "invalid", "%s", err)
		}
	}
}

func validateMCP(m *MCPSpec, v *validator) {
	validateCommon(v, "", m.Name, m.Version, m.Labels, m.Annotations)
	if m.Transport == nil {
		v.addf("transport", "required", "transport is required")
	} else {
		switch m.Transport.Type {
		case "stdio":
			if len(m.Transport.Command) == 0 {
				v.addf("transport.command", "required", "stdio transport needs a command")
			}
		case "sse", "streamable-http":
			if m.Transport.Endpoint == "" {
				v.addf("transport.endpoint", "required", "%s transport needs an endpoint", m.Transport.Type)
			}
		default:
			v.addf("transport.type", "invalid", "transport must be stdio, sse, or streamable-http")
		}
	}
	for i, t := range m.Tools {
		if t.Name == "" {
			v.addf(fmt.Sprintf("tools[%d].name", i), "required", "tool name is required")
		}
		if len(t.InputSchema) > MaxJSONSchemaBytes {
			v.addf(fmt.Sprintf("tools[%d].inputSchema", i), "too-large", "JSON Schema exceeds %d bytes", MaxJSONSchemaBytes)
		}
	}
}

func validateSkill(s *SkillSpec, v *validator) {
	validateCommon(v, "", s.Name, s.Version, s.Labels, s.Annotations)
	for i, r := range s.RequiredTools {
		validateReferral(v, fmt.Sprintf("requiredTools[%d]", i), "tool", r, true)
	}
}

func validatePrompt(p *PromptSpec, v *validator) {
	validateCommon(v, "", p.Name, p.Version, p.Labels, p.Annotations)
	if len(p.Templates) == 0 {
		v.addf("templates", "required", "at least one template is required")
	}
	for i, t := range p.Templates {
		if t.Name == "" {
			v.addf(fmt.Sprintf("templates[%d].name", i), "required", "template name is required")
		}
		if t.Body == "" {
			v.addf(fmt.Sprintf("templates[%d].body", i), "required", "template body is required")
		}
		for j, variable := range t.Variables {
			if variable.Name == "" {
				v.addf(fmt.Sprintf("templates[%d].variables[%d].name", i, j), "required", "variable name is required")
			}
		}
	}
}
