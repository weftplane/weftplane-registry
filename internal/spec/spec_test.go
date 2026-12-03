package spec

import (
	"strings"
	"testing"
)

func TestValidateName(t *testing.T) {
	cases := []struct {
		name    string
		wantErr bool
	}{
		{"sre-assistant", false},
		{"abc", false},
		{"a1", true}, // too short
		{"ab", true}, // too short
		{"-abc", true},
		{"abc-", true},
		{"a--b", false},
		{"a..b", true},
		{"Agent", true}, // uppercase rejected, not folded
		{"a.b", true},
		{strings.Repeat("a", 63), false},
		{strings.Repeat("a", 64), true},
	}
	for _, c := range cases {
		err := ValidateName(c.name)
		if (err != nil) != c.wantErr {
			t.Errorf("ValidateName(%q) err=%v wantErr=%v", c.name, err, c.wantErr)
		}
	}
}

func TestValidateVersion(t *testing.T) {
	valid := []string{"1.2.0", "0.0.1", "1.0.0-alpha.1", "1.0.0+build.5", "10.20.30"}
	invalid := []string{"v1.2.0", "1.2", "1.2.3.4", "01.2.0", "1.2.0-", "latest"}
	for _, v := range valid {
		if err := ValidateVersion(v); err != nil {
			t.Errorf("ValidateVersion(%q) = %v, want nil", v, err)
		}
	}
	for _, v := range invalid {
		if err := ValidateVersion(v); err == nil {
			t.Errorf("ValidateVersion(%q) = nil, want error", v)
		}
	}
}

func TestTags(t *testing.T) {
	if got := VersionTag("1.2.0"); got != "v1.2.0" {
		t.Errorf("VersionTag = %q", got)
	}
	if err := ValidateVersionTag("v1.2.0"); err != nil {
		t.Errorf("ValidateVersionTag: %v", err)
	}
	if err := ValidateVersionTag("1.2.0"); err == nil {
		t.Error("version tag without v prefix accepted")
	}
	for _, ok := range []string{"stable", "alpha", "beta", "latest", "custom-name", "a"} {
		if err := ValidateChannelName(ok); err != nil {
			t.Errorf("ValidateChannelName(%q) = %v", ok, err)
		}
	}
	for _, bad := range []string{"Uppercase", "has_underscore", "", "x" /* valid */, strings.Repeat("a", 33)} {
		if err := ValidateChannelName(bad); err == nil && bad != "x" {
			t.Errorf("ValidateChannelName(%q) accepted", bad)
		}
	}
	if err := ValidateChannelTag("channel-stable"); err != nil {
		t.Errorf("ValidateChannelTag: %v", err)
	}
	if err := ValidateTag("v1.0.0"); err != nil {
		t.Errorf("ValidateTag(v1.0.0): %v", err)
	}
	if err := ValidateTag("channel-nightly"); err != nil {
		t.Errorf("ValidateTag(channel-nightly): %v", err)
	}
}

func TestValidateDigest(t *testing.T) {
	good := "sha256:" + strings.Repeat("ab", 32)
	if err := ValidateDigest(good); err != nil {
		t.Errorf("ValidateDigest(good) = %v", err)
	}
	for _, bad := range []string{DigestExternal, "sha256:xyz", "md5:abc", good + "0", "sha256:" + strings.Repeat("A", 64)} {
		if err := ValidateDigest(bad); err == nil {
			t.Errorf("ValidateDigest(%q) accepted", bad)
		}
	}
}

func TestRepoPath(t *testing.T) {
	got := RepoPath("ghcr.io/acme-corp", TypeAgent, "sre-assistant")
	if got != "ghcr.io/acme-corp/weftplane/agent/sre-assistant" {
		t.Errorf("RepoPath = %q", got)
	}
}

func TestLayerRules(t *testing.T) {
	if !LayerAllowed(TypeAgent, MediaTypeAgentInstructions) {
		t.Error("agent instructions layer must be allowed")
	}
	if LayerAllowed(TypeMCP, MediaTypeAgentInstructions) {
		t.Error("mcp artifacts must not take an instructions layer")
	}
	if LayerAllowed(TypePrompt, MediaTypeSkillAssets) {
		t.Error("prompt artifacts must not take an assets layer")
	}
	req := RequiredLayers(TypeAgent)
	if len(req) != 1 || req[0] != MediaTypeAgentInstructions {
		t.Errorf("RequiredLayers(agent) = %v", req)
	}
	if len(RequiredLayers(TypeMCP)) != 0 {
		t.Error("mcp has no required layers")
	}
}

func TestValidateAnnotationsAndLabels(t *testing.T) {
	if err := ValidateAnnotations(map[string]string{"io.weftplane.x": "v"}); err != nil {
		t.Errorf("valid annotation rejected: %v", err)
	}
	if err := ValidateAnnotations(map[string]string{"nodot": "v"}); err == nil {
		t.Error("non-reverse-DNS annotation key accepted")
	}
	if err := ValidateAnnotations(map[string]string{"a.b": strings.Repeat("x", 1025)}); err == nil {
		t.Error("oversized annotation value accepted")
	}
	if err := ValidateLabels([]string{"kubernetes", "sre", "a-b-c"}); err != nil {
		t.Errorf("valid labels rejected: %v", err)
	}
	if err := ValidateLabels([]string{"Kubernetes"}); err == nil {
		t.Error("uppercase label accepted")
	}
	if err := ValidateLabels(make([]string, MaxLabels+1)); err == nil {
		t.Error("label count cap not enforced")
	}
}

func TestSanitizePathElement(t *testing.T) {
	for _, bad := range []string{"a/b", "a\\b", "..", "a..b", "\x01", ""} {
		if err := SanitizePathElement(bad); err == nil {
			t.Errorf("SanitizePathElement(%q) accepted", bad)
		}
	}
	if err := SanitizePathElement("v1.2.0"); err != nil {
		t.Errorf("SanitizePathElement(v1.2.0) = %v", err)
	}
}

func TestValidateType(t *testing.T) {
	if _, err := ValidateType("agent"); err != nil {
		t.Errorf("ValidateType(agent) = %v", err)
	}
	if _, err := ValidateType("Agent"); err == nil {
		t.Error("uppercase type accepted")
	}
	if _, err := ValidateType("tool"); err == nil {
		t.Error("unknown type accepted")
	}
}
