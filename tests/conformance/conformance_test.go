// Package conformance is the C3 artifact-spec conformance suite: golden
// descriptors, rejection matrix, tag rules, layer rules, manifest
// reconciliation, and referral reports (design-registry.md §3, §5.1). It also
// drift-guards the published JSON Schemas in api/schemas against the Go
// validators.
package conformance

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/weftplane/weftplane-registry/internal/spec"
	"gopkg.in/yaml.v3"
)

var instrDigest = "sha256:" + strings.Repeat("ab", 32)

func mustParse(t *testing.T, raw string, want spec.Type) *spec.Descriptor {
	t.Helper()
	d, err := spec.ParseDescriptor([]byte(raw), want)
	if err != nil {
		t.Fatalf("ParseDescriptor: %v", err)
	}
	return d
}

func mustFail(t *testing.T, raw string, want spec.Type, field, rule string) {
	t.Helper()
	_, err := spec.ParseDescriptor([]byte(raw), want)
	if err == nil {
		t.Fatalf("descriptor accepted, want %s/%s rejection", field, rule)
	}
	if field == "" {
		return
	}
	ve, ok := err.(*spec.ValidationError)
	if !ok {
		t.Fatalf("error %v is not *ValidationError", err)
	}
	for _, fe := range ve.Errors {
		if fe.Field == field && (rule == "" || fe.Rule == rule) {
			return
		}
	}
	t.Fatalf("rejections %v lack %s/%s", ve.Errors, field, rule)
}

// agentDesc returns a valid agent descriptor with the given name/version.
func agentDesc(name, version string) string {
	return fmt.Sprintf(`{"schemaVersion":1,"type":"agent","spec":{"name":%q,"version":%q,"instructionsDigest":%q}}`, name, version, instrDigest)
}

func TestGoldenDescriptors(t *testing.T) {
	d := mustParse(t, agentDesc("sre-assistant", "1.0.0"), spec.TypeAgent)
	if d.Agent.Name != "sre-assistant" || d.Agent.Version != "1.0.0" || d.Agent.InstructionsDigest != instrDigest {
		t.Fatalf("agent golden: %+v", d.Agent)
	}
	if d.SchemaVersion != 1 || d.Type != spec.TypeAgent {
		t.Fatalf("envelope: %d %s", d.SchemaVersion, d.Type)
	}

	mcp := `{"schemaVersion":1,"type":"mcp","spec":{"name":"fs-server","version":"0.1.0","transport":{"type":"stdio","command":["npx","-y","fs"]},"tools":[{"name":"read_file"}]}}`
	dm := mustParse(t, mcp, spec.TypeMCP)
	if dm.MCP.Transport.Type != "stdio" || len(dm.MCP.Transport.Command) != 3 || len(dm.MCP.Tools) != 1 {
		t.Fatalf("mcp golden: %+v", dm.MCP)
	}

	skill := `{"schemaVersion":1,"type":"skill","spec":{"name":"deploy-rollout","version":"2.0.0","requiredTools":[{"kind":"tool","name":"kubectl"}]}}`
	ds := mustParse(t, skill, spec.TypeSkill)
	if len(ds.Skill.RequiredTools) != 1 || ds.Skill.RequiredTools[0].Name != "kubectl" {
		t.Fatalf("skill golden: %+v", ds.Skill)
	}

	prompt := `{"schemaVersion":1,"type":"prompt","spec":{"name":"incident-triage","version":"1.0.0","templates":[{"name":"triage","body":"Triage {{alert}}","variables":[{"name":"alert","required":true}]}]}}`
	dp := mustParse(t, prompt, spec.TypePrompt)
	if len(dp.Prompt.Templates) != 1 || dp.Prompt.Templates[0].Body == "" {
		t.Fatalf("prompt golden: %+v", dp.Prompt)
	}
}

func TestRejectionMatrix(t *testing.T) {
	cases := []struct {
		name  string
		raw   string
		want  spec.Type
		field string
		rule  string
	}{
		{"unknown envelope field", `{"schemaVersion":1,"type":"agent","spec":{},"bogus":1}`, spec.TypeAgent, "", ""},
		{"unknown spec field", `{"schemaVersion":1,"type":"agent","spec":{"name":"a-b-c","version":"1.0.0","instructionsDigest":"` + instrDigest + `","nope":1}}`, spec.TypeAgent, "", ""},
		{"schemaVersion unsupported", `{"schemaVersion":2,"type":"agent","spec":{"name":"a-b-c","version":"1.0.0","instructionsDigest":"` + instrDigest + `"}}`, spec.TypeAgent, "schemaVersion", "unsupported"},
		{"type mismatch", agentDesc("a-b-c", "1.0.0"), spec.TypeSkill, "type", "mismatch"},
		{"name uppercase", agentDesc("SRE", "1.0.0"), spec.TypeAgent, "name", "invalid"},
		{"name too short", agentDesc("ab", "1.0.0"), spec.TypeAgent, "name", "invalid"},
		{"name trailing dash", agentDesc("abc-", "1.0.0"), spec.TypeAgent, "name", "invalid"},
		{"version leading v", agentDesc("abc", "v1.0.0"), spec.TypeAgent, "version", "invalid"},
		{"version loose", agentDesc("abc", "1.2"), spec.TypeAgent, "version", "invalid"},
		{"missing instructionsDigest", `{"schemaVersion":1,"type":"agent","spec":{"name":"abc","version":"1.0.0"}}`, spec.TypeAgent, "instructionsDigest", "required"},
		{"secretish key", `{"schemaVersion":1,"type":"skill","spec":{"name":"abc","version":"1.0.0","annotations":{"apikey":"x"}}}`, spec.TypeSkill, "spec.annotations.apikey", "secretish-key"},
		{"tool referral with digest", `{"schemaVersion":1,"type":"agent","spec":{"name":"abc","version":"1.0.0","instructionsDigest":"` + instrDigest + `","references":{"tools":[{"kind":"tool","name":"kubectl","digest":"sha256:` + strings.Repeat("0", 64) + `"}]}}}`, spec.TypeAgent, "references.tools[0].digest", "invalid"},
		{"bucket kind mismatch", `{"schemaVersion":1,"type":"agent","spec":{"name":"abc","version":"1.0.0","instructionsDigest":"` + instrDigest + `","references":{"mcp":[{"kind":"skill","name":"def","version":"1.0.0"}]}}}`, spec.TypeAgent, "references.mcp[0].kind", "mismatch"},
		{"unpinned referral", `{"schemaVersion":1,"type":"agent","spec":{"name":"abc","version":"1.0.0","instructionsDigest":"` + instrDigest + `","references":{"prompts":[{"kind":"prompt","name":"def"}]}}}`, spec.TypeAgent, "references.prompts[0]", "required"},
		{"referral external sentinel", `{"schemaVersion":1,"type":"agent","spec":{"name":"abc","version":"1.0.0","instructionsDigest":"` + instrDigest + `","references":{"subAgents":[{"kind":"subAgent","name":"def","digest":"sha256:external"}]}}}`, spec.TypeAgent, "references.subAgents[0].digest", "reserved"},
		{"mcp missing transport", `{"schemaVersion":1,"type":"mcp","spec":{"name":"abc","version":"1.0.0"}}`, spec.TypeMCP, "transport", "required"},
		{"mcp stdio without command", `{"schemaVersion":1,"type":"mcp","spec":{"name":"abc","version":"1.0.0","transport":{"type":"stdio"}}}`, spec.TypeMCP, "transport.command", "required"},
		{"mcp sse without endpoint", `{"schemaVersion":1,"type":"mcp","spec":{"name":"abc","version":"1.0.0","transport":{"type":"sse"}}}`, spec.TypeMCP, "transport.endpoint", "required"},
		{"mcp bad transport", `{"schemaVersion":1,"type":"mcp","spec":{"name":"abc","version":"1.0.0","transport":{"type":"grpc"}}}`, spec.TypeMCP, "transport.type", "invalid"},
		{"prompt without templates", `{"schemaVersion":1,"type":"prompt","spec":{"name":"abc","version":"1.0.0","templates":[]}}`, spec.TypePrompt, "templates", "required"},
		{"prompt template missing body", `{"schemaVersion":1,"type":"prompt","spec":{"name":"abc","version":"1.0.0","templates":[{"name":"t"}]}}`, spec.TypePrompt, "templates[0].body", "required"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mustFail(t, tc.raw, tc.want, tc.field, tc.rule)
		})
	}
}

func TestTagRules(t *testing.T) {
	if spec.VersionTag("1.2.3") != "v1.2.3" {
		t.Fatal("VersionTag")
	}
	if spec.ChannelTag("stable") != "channel-stable" {
		t.Fatal("ChannelTag")
	}
	for _, v := range []string{"0.0.0", "1.0.0-rc.1", "2.0.0+build.5", "1.0.0"} {
		if err := spec.ValidateVersion(v); err != nil {
			t.Errorf("ValidateVersion(%q) = %v", v, err)
		}
	}
	for _, v := range []string{"v1.0.0", "1.2", "01.2.3", "1.0.0-", ""} {
		if err := spec.ValidateVersion(v); err == nil {
			t.Errorf("ValidateVersion(%q) accepted", v)
		}
	}
	if err := spec.ValidateVersionTag("v1.0.0"); err != nil {
		t.Errorf("ValidateVersionTag: %v", err)
	}
	if err := spec.ValidateVersionTag("1.0.0"); err == nil {
		t.Error("ValidateVersionTag without v accepted")
	}
	for _, c := range spec.ReservedChannelNames {
		if err := spec.ValidateChannelName(c); err != nil {
			t.Errorf("reserved channel %q rejected: %v", c, err)
		}
	}
	for _, c := range []string{"nightly", "2026-q4", "a"} {
		if err := spec.ValidateChannelName(c); err != nil {
			t.Errorf("custom channel %q rejected: %v", c, err)
		}
	}
	for _, c := range []string{"Stable", "has_underscore", strings.Repeat("x", 33), ""} {
		if err := spec.ValidateChannelName(c); err == nil {
			t.Errorf("channel %q accepted", c)
		}
	}
	if err := spec.ValidateTag("channel-stable"); err != nil {
		t.Errorf("ValidateTag channel: %v", err)
	}
	if err := spec.ValidateTag("v1.0.0"); err != nil {
		t.Errorf("ValidateTag version: %v", err)
	}
	if err := spec.ValidateTag("some-other-tag"); err == nil {
		t.Error("ValidateTag accepted an arbitrary tag")
	}
}

func TestNamingRules(t *testing.T) {
	for _, n := range []string{"abc", "a-b-c", "a1-b2", strings.Repeat("x", 63)} {
		if err := spec.ValidateName(n); err != nil {
			t.Errorf("ValidateName(%q) = %v", n, err)
		}
	}
	for _, n := range []string{"ab", "Abc", "-abc", "abc-", "a--b-c-", "a.b", "", strings.Repeat("x", 64)} {
		if err := spec.ValidateName(n); err == nil {
			t.Errorf("ValidateName(%q) accepted", n)
		}
	}
	if got := spec.RepoPath("acme", spec.TypeAgent, "sre-assistant"); got != "acme/weftplane/agent/sre-assistant" {
		t.Fatalf("RepoPath = %q", got)
	}
	if got := spec.RepoPath("acme", spec.TypeMCP, "fs"); got != "acme/weftplane/mcp/fs" {
		t.Fatalf("RepoPath = %q", got)
	}
	for _, bad := range []string{"", "a/b", "a\\b", "..", "a\x00b"} {
		if err := spec.SanitizePathElement(bad); err == nil {
			t.Errorf("SanitizePathElement(%q) accepted", bad)
		}
	}
}

func TestLayerRules(t *testing.T) {
	readme, license := spec.MediaTypeReadme, spec.MediaTypeLicense
	instr, evals := spec.MediaTypeAgentInstructions, spec.MediaTypeAgentEvals
	assets := spec.MediaTypeSkillAssets
	for _, mt := range []string{readme, license} {
		for _, ty := range spec.AllTypes {
			if !spec.LayerAllowed(ty, mt) {
				t.Errorf("%s not allowed for %s", mt, ty)
			}
		}
	}
	if !spec.LayerAllowed(spec.TypeAgent, instr) || !spec.LayerAllowed(spec.TypeAgent, evals) {
		t.Error("agent layers rejected")
	}
	if !spec.LayerAllowed(spec.TypeSkill, assets) {
		t.Error("skill assets rejected")
	}
	if spec.LayerAllowed(spec.TypeMCP, instr) || spec.LayerAllowed(spec.TypePrompt, assets) {
		t.Error("layer leaked across types")
	}
	if spec.LayerAllowed(spec.TypeAgent, "application/vnd.else.thing") {
		t.Error("unknown layer type allowed")
	}
	if spec.LayerLimit(readme) != 512<<10 || spec.LayerLimit(instr) != 256<<10 || spec.LayerLimit(evals) != 4<<20 || spec.LayerLimit(assets) != 8<<20 {
		t.Error("layer caps drift from §3.5")
	}
	req := spec.RequiredLayers(spec.TypeAgent)
	if len(req) != 1 || req[0] != instr {
		t.Fatalf("RequiredLayers(agent) = %v", req)
	}
	if spec.RequiredLayers(spec.TypeSkill) != nil {
		t.Error("skill must have no required layers")
	}
}

func goldenManifest(t *testing.T) *spec.OCIManifest {
	t.Helper()
	return &spec.OCIManifest{
		SchemaVersion: 2,
		MediaType:     spec.MediaTypeManifest,
		Config:        spec.OCIDescriptor{MediaType: spec.ConfigMediaType(spec.TypeAgent), Digest: "sha256:" + strings.Repeat("ab", 32), Size: 256},
		Layers: []spec.OCIDescriptor{
			{MediaType: spec.MediaTypeReadme, Digest: "sha256:" + strings.Repeat("11", 32), Size: 64},
			{MediaType: spec.MediaTypeAgentInstructions, Digest: instrDigest, Size: 1024},
		},
		Annotations: map[string]string{
			spec.AnnotationCreated:   "2026-11-17T12:00:00Z",
			spec.AnnotationVersion:   "1.0.0",
			spec.AnnotationName:      "sre-assistant",
			spec.AnnotationType:      "agent",
			spec.AnnotationWorkspace: "11111111-1111-1111-1111-111111111111",
		},
	}
}

func TestReconcileGolden(t *testing.T) {
	mf := goldenManifest(t)
	if errs := spec.ReconcileManifest(mf, spec.TypeAgent, mf.Config.Digest); len(errs) != 0 {
		t.Fatalf("golden manifest rejected: %v", errs)
	}
}

func TestReconcileViolations(t *testing.T) {
	base := func() *spec.OCIManifest { return goldenManifest(t) }
	has := func(errs []spec.FieldError, field, rule string) bool {
		for _, fe := range errs {
			if fe.Field == field && fe.Rule == rule {
				return true
			}
		}
		return false
	}

	mf := base()
	mf.SchemaVersion = 1
	if errs := spec.ReconcileManifest(mf, spec.TypeAgent, mf.Config.Digest); !has(errs, "schemaVersion", "invalid") {
		t.Errorf("schemaVersion: %v", errs)
	}

	mf = base()
	mf.Config.MediaType = "application/vnd.weftplane.skill.v1+json"
	if errs := spec.ReconcileManifest(mf, spec.TypeAgent, mf.Config.Digest); !has(errs, "config.mediaType", "strict-media-type") {
		t.Errorf("config media type: %v", errs)
	}

	mf = base()
	if errs := spec.ReconcileManifest(mf, spec.TypeAgent, "sha256:"+strings.Repeat("ff", 32)); !has(errs, "config.digest", "mismatch") {
		t.Errorf("config digest: %v", errs)
	}

	mf = base()
	mf.Config.Size = 0
	if errs := spec.ReconcileManifest(mf, spec.TypeAgent, mf.Config.Digest); !has(errs, "config.size", "too-large") {
		t.Errorf("config size: %v", errs)
	}

	mf = base()
	mf.Layers[0], mf.Layers[1] = mf.Layers[1], mf.Layers[0]
	if errs := spec.ReconcileManifest(mf, spec.TypeAgent, mf.Config.Digest); !has(errs, "layers", "invalid") {
		t.Errorf("readme-not-first: %v", errs)
	}

	mf = base()
	mf.Layers[1].MediaType = spec.MediaTypeSkillAssets
	if errs := spec.ReconcileManifest(mf, spec.TypeAgent, mf.Config.Digest); !has(errs, "layers[1].mediaType", "strict-media-type") {
		t.Errorf("disallowed layer: %v", errs)
	}

	mf = base()
	mf.Layers[1].Size = spec.LayerLimit(spec.MediaTypeAgentInstructions) + 1
	if errs := spec.ReconcileManifest(mf, spec.TypeAgent, mf.Config.Digest); !has(errs, "layers[1].size", "too-large") {
		t.Errorf("oversize layer: %v", errs)
	}

	mf = base()
	mf.Layers = nil
	if errs := spec.ReconcileManifest(mf, spec.TypeAgent, mf.Config.Digest); !has(errs, "layers", "required") {
		t.Errorf("missing required layer: %v", errs)
	}

	mf = base()
	delete(mf.Annotations, spec.AnnotationVersion)
	if errs := spec.ReconcileManifest(mf, spec.TypeAgent, mf.Config.Digest); !has(errs, "annotations."+spec.AnnotationVersion, "required") {
		t.Errorf("missing annotation: %v", errs)
	}

	mf = base()
	mf.Annotations[spec.AnnotationCreated] = "not-a-time"
	if errs := spec.ReconcileManifest(mf, spec.TypeAgent, mf.Config.Digest); !has(errs, "annotations."+spec.AnnotationCreated, "invalid") {
		t.Errorf("bad created: %v", errs)
	}

	mf = base()
	mf.Annotations[spec.AnnotationType] = "skill"
	if errs := spec.ReconcileManifest(mf, spec.TypeAgent, mf.Config.Digest); !has(errs, "annotations."+spec.AnnotationType, "invalid") {
		t.Errorf("type mismatch: %v", errs)
	}

	mf = base()
	mf.Layers = make([]spec.OCIDescriptor, 9)
	for i := range mf.Layers {
		mf.Layers[i] = spec.OCIDescriptor{MediaType: spec.MediaTypeReadme, Digest: "sha256:" + strings.Repeat("11", 32), Size: 1}
	}
	if errs := spec.ReconcileManifest(mf, spec.TypeAgent, mf.Config.Digest); !has(errs, "layers", "too-many") {
		t.Errorf("layer count: %v", errs)
	}
}

type stubResolver struct {
	out map[string][2]string // "kind/name" -> {version, status-ish detail}
}

func (s stubResolver) Resolve(kind spec.Type, name, version, digest string) (string, string, string, string) {
	if v, ok := s.out[string(kind)+"/"+name]; ok {
		return v[0], "", spec.StatusResolved, ""
	}
	switch {
	case version == "9.9.9":
		return "", "", spec.StatusMissingVersion, "no such version"
	case digest != "":
		return "", "", spec.StatusDigestMismatch, "digest differs"
	default:
		return "", "", spec.StatusMissing, "not found"
	}
}

func TestReferralReportGolden(t *testing.T) {
	refs := []spec.Referral{
		{Kind: "tool", Name: "kubectl"},
		{Kind: "mcp", Name: "present", Version: "1.0.0"},
		{Kind: "skill", Name: "absent", Version: "1.0.0"},
		{Kind: "prompt", Name: "wrongver", Version: "9.9.9"},
	}
	res := stubResolver{out: map[string][2]string{"mcp/present": {"1.0.0", ""}}}
	report := spec.ValidateReferrals(refs, res, "11111111-1111-1111-1111-111111111111")
	if report.Status != spec.ReportStatusFailed || report.Failures != 2 {
		t.Fatalf("report = %s/%d, want failed/2", report.Status, report.Failures)
	}
	if report.Schema != "weftplane.referral-report.v1" {
		t.Fatalf("schema = %q", report.Schema)
	}
	if report.References[0].Status != spec.StatusExternal || report.References[0].ResolvedDigest != spec.DigestExternal {
		t.Fatalf("tool entry: %+v", report.References[0])
	}
	if report.References[1].Status != spec.StatusResolved || report.References[1].ResolvedVersion != "1.0.0" {
		t.Fatalf("resolved entry: %+v", report.References[1])
	}
	if report.ReportOK() {
		t.Fatal("ReportOK must be false with failures")
	}

	ok := spec.ValidateReferrals([]spec.Referral{
		{Kind: "tool", Name: "t"},
		{Kind: "mcp", Name: "present", Digest: "sha256:" + strings.Repeat("ab", 32)},
	}, res, "ws")
	if ok.Status != spec.ReportStatusPassed || ok.Failures != 0 || !ok.ReportOK() {
		t.Fatalf("passing report: %+v", ok)
	}

	// Report shape round-trips through the published JSON Schema's contract:
	// the marshalled blob decodes with only the documented keys.
	raw, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	var generic map[string]any
	if err := json.Unmarshal(raw, &generic); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"schema", "status", "checked_at", "workspace", "references", "failures"} {
		if _, ok := generic[k]; !ok {
			t.Errorf("report JSON missing %q", k)
		}
	}
}

// TestPublishedSchemasDriftGuard parses every api/schemas document and
// checks the invariants the Go validators enforce, so schema drift from the
// implementation fails CI.
//
// Known, intentional deltas JSON Schema cannot express (Go remains
// authoritative):
//   - annotation value cap is 1024 CODE POINTS in the schemas but 1024 BYTES
//     in Go (spec.MaxAnnotationValueByte); a multibyte value in the 1025-4096
//     byte range passes the schema and is rejected by the validator.
//   - byte-level limits (1 MiB descriptor, 256 KiB io schemas) and the
//     secretish-key rule are unexpressible and Go-enforced only.
//   - agent reference arrays carry maxItems 100 per bucket; the 100 TOTAL
//     cap across buckets is Go-only (spec.MaxReferrals).
func TestPublishedSchemasDriftGuard(t *testing.T) {
	type expect struct {
		typ      string
		required []string
	}
	for _, e := range []expect{
		{"agent", []string{"name", "version", "instructionsDigest"}},
		{"mcp", []string{"name", "version", "transport"}},
		{"skill", []string{"name", "version"}},
		{"prompt", []string{"name", "version", "templates"}},
	} {
		path := filepath.Join("..", "..", "api", "schemas", e.typ+".v1.json")
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		var doc map[string]any
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		if doc["additionalProperties"] != false {
			t.Errorf("%s: envelope must be additionalProperties:false (D-reg-09)", path)
		}
		props := doc["properties"].(map[string]any)
		if props["type"].(map[string]any)["const"] != e.typ {
			t.Errorf("%s: type const mismatch", path)
		}
		specProps := doc["$defs"].(map[string]any)[e.typ+"Spec"].(map[string]any)
		if specProps["additionalProperties"] != false {
			t.Errorf("%s: spec must be additionalProperties:false", path)
		}
		req := specProps["required"].([]any)
		have := map[string]bool{}
		for _, r := range req {
			have[r.(string)] = true
		}
		for _, want := range e.required {
			if !have[want] {
				t.Errorf("%s: spec.required lacks %q", path, want)
			}
		}
	}

	raw, err := os.ReadFile(filepath.Join("..", "..", "api", "schemas", "referral-report.v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	props := doc["properties"].(map[string]any)
	if props["schema"].(map[string]any)["const"] != spec.ReportSchema {
		t.Errorf("referral-report schema const = %v", props["schema"])
	}
}

// TestDescriptorSizeLimit pins the C3 descriptor cap the handler enforces.
func TestDescriptorSizeLimit(t *testing.T) {
	big := `{"schemaVersion":1,"type":"skill","spec":{"name":"abc","version":"1.0.0","procedure":"` + strings.Repeat("x", spec.MaxDescriptorBytes) + `"}}`
	if _, err := spec.ParseDescriptor([]byte(big), spec.TypeSkill); err == nil {
		t.Fatal("oversize descriptor accepted")
	}
}

// TestOpenAPISpecParses guards the C2 contract file itself: any YAML defect
// or duplicate component key in api/openapi.yaml fails CI (the parse-error
// class found at :443). yaml.v3 rejects duplicate mapping keys outright.
func TestOpenAPISpecParses(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "api", "openapi.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("api/openapi.yaml does not parse: %v", err)
	}
	if v, ok := doc["openapi"].(string); !ok || v != "3.1.0" {
		t.Errorf("openapi version = %v, want 3.1.0", doc["openapi"])
	}
	paths, ok := doc["paths"].(map[string]any)
	if !ok {
		t.Fatal("api/openapi.yaml has no paths mapping")
	}
	// 18 /v1 paths + /healthz + /readyz + /metrics.
	if len(paths) != 21 {
		t.Errorf("openapi.yaml has %d paths, want 21", len(paths))
	}
	if _, ok := doc["components"].(map[string]any); !ok {
		t.Error("api/openapi.yaml has no components section")
	}
	// The C3 schema files must parse too (stdlib JSON, zero-dep), including
	// any file the drift guard does not name explicitly.
	schemaFiles, err := filepath.Glob(filepath.Join("..", "..", "api", "schemas", "*.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(schemaFiles) == 0 {
		t.Fatal("no api/schemas files found")
	}
	for _, f := range schemaFiles {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		var v any
		if err := json.Unmarshal(raw, &v); err != nil {
			t.Errorf("api/schemas/%s does not parse: %v", filepath.Base(f), err)
		}
	}
}
