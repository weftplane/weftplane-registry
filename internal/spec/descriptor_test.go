package spec

import (
	"encoding/json"
	"strings"
	"testing"
)

var instDigest = "sha256:" + strings.Repeat("ab", 32)

func agentDescriptor() []byte {
	return []byte(`{
      "schemaVersion": 1, "type": "agent",
      "spec": {
        "name": "sre-assistant", "version": "1.2.0",
        "description": "SRE assistant", "license": "Apache-2.0",
        "labels": ["sre", "kubernetes"],
        "instructionsDigest": "` + instDigest + `",
        "references": {
          "mcp": [{"kind": "mcp", "name": "github-tools", "version": "2.1.0"}],
          "tools": [{"kind": "tool", "name": "kubectl"}],
          "subAgents": [{"kind": "subAgent", "name": "triage-bot", "digest": "` + instDigest + `"}]
        }
      }
    }`)
}

func TestParseDescriptorAgent(t *testing.T) {
	d, err := ParseDescriptor(agentDescriptor(), TypeAgent)
	if err != nil {
		t.Fatalf("ParseDescriptor: %v", err)
	}
	if d.Agent == nil || d.Agent.Name != "sre-assistant" || d.Agent.Version != "1.2.0" {
		t.Fatalf("unexpected descriptor: %+v", d.Agent)
	}
	if len(d.Agent.References.MCP) != 1 || len(d.Agent.References.Tools) != 1 || len(d.Agent.References.SubAgents) != 1 {
		t.Errorf("references not parsed: %+v", d.Agent.References)
	}
}

func TestParseDescriptorAllTypes(t *testing.T) {
	mcp := []byte(`{"schemaVersion":1,"type":"mcp","spec":{"name":"gh-tools","version":"0.1.0","transport":{"type":"stdio","command":["npx","gh-mcp"]},"tools":[{"name":"list_prs"}],"container":"ghcr.io/acme/gh-mcp@sha256:` + strings.Repeat("ab", 32) + `"}}`)
	if d, err := ParseDescriptor(mcp, TypeMCP); err != nil || d.MCP == nil {
		t.Fatalf("mcp: %v %+v", err, d)
	}
	skill := []byte(`{"schemaVersion":1,"type":"skill","spec":{"name":"k8s-logs","version":"1.0.0","procedure":"# steps","requiredTools":[{"kind":"tool","name":"kubectl"}]}}`)
	if d, err := ParseDescriptor(skill, TypeSkill); err != nil || d.Skill == nil {
		t.Fatalf("skill: %v %+v", err, d)
	}
	prompt := []byte(`{"schemaVersion":1,"type":"prompt","spec":{"name":"triage","version":"1.0.0","templates":[{"name":"main","body":"Triage {{issue}}","variables":[{"name":"issue","type":"string","required":true}]}]}}`)
	if d, err := ParseDescriptor(prompt, TypePrompt); err != nil || d.Prompt == nil {
		t.Fatalf("prompt: %v %+v", err, d)
	}
}

func TestParseDescriptorTypeMismatch(t *testing.T) {
	if _, err := ParseDescriptor(agentDescriptor(), TypeSkill); err == nil {
		t.Fatal("type mismatch accepted")
	}
}

func TestParseDescriptorStrictUnknownFields(t *testing.T) {
	bad := []byte(`{"schemaVersion":1,"type":"prompt","spec":{"name":"ppp","version":"1.0.0","templates":[{"name":"abc","body":"b"}],"unknownField":1}}`)
	_, err := ParseDescriptor(bad, TypePrompt)
	if err == nil {
		t.Fatal("unknown spec field accepted")
	}
	if !strings.Contains(err.Error(), "unknown field") {
		t.Errorf("error should name the unknown field: %v", err)
	}
	env := []byte(`{"schemaVersion":1,"type":"prompt","spec":{"name":"ppp","version":"1.0.0","templates":[{"name":"abc","body":"b"}]},"extra":true}`)
	if _, err := ParseDescriptor(env, TypePrompt); err == nil {
		t.Fatal("unknown envelope field accepted")
	}
}

func TestParseDescriptorErrors(t *testing.T) {
	noVersion := []byte(`{"type":"agent","spec":{"name":"abc","version":"1.0.0","instructionsDigest":"` + instDigest + `"}}`)
	if _, err := ParseDescriptor(noVersion, TypeAgent); err == nil {
		t.Error("missing schemaVersion accepted")
	}
	wrongSV := []byte(`{"schemaVersion":2,"type":"agent","spec":{}}`)
	if _, err := ParseDescriptor(wrongSV, TypeAgent); err == nil {
		t.Error("schemaVersion 2 accepted")
	}
	badJSON := []byte(`{"schemaVersion":1,`)
	if _, err := ParseDescriptor(badJSON, TypeAgent); err == nil {
		t.Error("invalid JSON accepted")
	}
	oversize := []byte(`{"schemaVersion":1,"type":"prompt","spec":{"name":"ppp","version":"1.0.0","templates":[{"name":"abc","body":"` + strings.Repeat("x", MaxDescriptorBytes) + `"}]}}`)
	if _, err := ParseDescriptor(oversize, TypePrompt); err == nil {
		t.Error("oversized descriptor accepted")
	}
}

func TestParseDescriptorAgentRequiresInstructionsDigest(t *testing.T) {
	missing := []byte(`{"schemaVersion":1,"type":"agent","spec":{"name":"abc","version":"1.0.0"}}`)
	_, err := ParseDescriptor(missing, TypeAgent)
	if err == nil || !strings.Contains(err.Error(), "instructionsDigest") {
		t.Fatalf("missing instructionsDigest not caught: %v", err)
	}
}

func TestParseDescriptorReferralShape(t *testing.T) {
	cases := []struct {
		name    string
		ref     string
		wantErr bool
	}{
		{"version only", `{"kind":"mcp","name":"xxx","version":"1.0.0"}`, false},
		{"digest only", `{"kind":"mcp","name":"xxx","digest":"` + instDigest + `"}`, false},
		{"neither", `{"kind":"prompt","name":"xxx"}`, true},
		{"bad semver", `{"kind":"mcp","name":"xxx","version":"1.0"}`, true},
		{"bad digest", `{"kind":"mcp","name":"xxx","digest":"sha256:short"}`, true},
		{"external sentinel", `{"kind":"mcp","name":"xxx","digest":"sha256:external"}`, true},
		{"kind mismatch", `{"kind":"prompt","name":"xxx","version":"1.0.0"}`, true},
		{"bad name", `{"kind":"mcp","name":"A_B","version":"1.0.0"}`, true},
	}
	for _, c := range cases {
		raw := []byte(`{"schemaVersion":1,"type":"agent","spec":{"name":"abc","version":"1.0.0","instructionsDigest":"` + instDigest + `","references":{"mcp":[` + c.ref + `]}}}`)
		_, err := ParseDescriptor(raw, TypeAgent)
		if (err != nil) != c.wantErr {
			t.Errorf("%s: err=%v wantErr=%v", c.name, err, c.wantErr)
		}
	}
}

func TestParseDescriptorToolReferral(t *testing.T) {
	nameOnly := []byte(`{"schemaVersion":1,"type":"agent","spec":{"name":"abc","version":"1.0.0","instructionsDigest":"` + instDigest + `","references":{"tools":[{"kind":"tool","name":"kubectl"}]}}}`)
	if _, err := ParseDescriptor(nameOnly, TypeAgent); err != nil {
		t.Errorf("name-only tool referral rejected: %v", err)
	}
	withDigest := []byte(`{"schemaVersion":1,"type":"agent","spec":{"name":"abc","version":"1.0.0","instructionsDigest":"` + instDigest + `","references":{"tools":[{"kind":"tool","name":"kubectl","digest":"` + instDigest + `"}]}}}`)
	if _, err := ParseDescriptor(withDigest, TypeAgent); err == nil {
		t.Error("tool referral with digest accepted")
	}
}

func TestParseDescriptorSkillRequiredToolsNameOnly(t *testing.T) {
	raw := []byte(`{"schemaVersion":1,"type":"skill","spec":{"name":"k8s-logs","version":"1.0.0","requiredTools":[{"kind":"tool","name":"kubectl"}]}}`)
	if _, err := ParseDescriptor(raw, TypeSkill); err != nil {
		t.Errorf("name-only requiredTools rejected: %v", err)
	}
}

func TestParseDescriptorSecretishKeys(t *testing.T) {
	raw := []byte(`{"schemaVersion":1,"type":"prompt","spec":{"name":"ppp","version":"1.0.0","templates":[{"name":"abc","body":"b","variables":[{"name":"v","default":{"token":"hunter2"}}]}]}}`)
	_, err := ParseDescriptor(raw, TypePrompt)
	var ve *ValidationError
	if err == nil {
		t.Fatal("secretish key accepted")
	}
	var ok bool
	if ve, ok = err.(*ValidationError); !ok {
		t.Fatalf("expected *ValidationError, got %T", err)
	}
	found := false
	for _, fe := range ve.Errors {
		if fe.Rule == "secretish-key" {
			found = true
		}
	}
	if !found {
		t.Fatalf("secretish-key rule missing: %v", ve.Errors)
	}
}

func TestValidationErrorStructure(t *testing.T) {
	raw := []byte(`{"schemaVersion":1,"type":"prompt","spec":{"name":"BAD NAME","version":"1.0","templates":[]}}`)
	_, err := ParseDescriptor(raw, TypePrompt)
	var ve *ValidationError
	if err == nil {
		t.Fatal("expected validation errors")
	}
	var ok bool
	if ve, ok = err.(*ValidationError); !ok {
		t.Fatalf("expected *ValidationError, got %T", err)
	}
	b, _ := json.Marshal(ve)
	if !strings.Contains(string(b), `"field"`) {
		t.Errorf("structured errors expected, got %s", b)
	}
	if len(ve.Errors) == 0 {
		t.Error("no accumulated errors")
	}
}

func TestParseDescriptorReferralCap(t *testing.T) {
	var refs []string
	for i := 0; i <= MaxReferrals; i++ {
		refs = append(refs, `{"kind":"tool","name":"t`+strings.Repeat("a", 40)+`"}`)
	}
	raw := []byte(`{"schemaVersion":1,"type":"agent","spec":{"name":"abc","version":"1.0.0","instructionsDigest":"` + instDigest + `","references":{"tools":[` + strings.Join(refs, ",") + `]}}}`)
	_, err := ParseDescriptor(raw, TypeAgent)
	if err == nil || !strings.Contains(err.Error(), "cap") {
		t.Fatalf("referral cap not enforced: %v", err)
	}
}
