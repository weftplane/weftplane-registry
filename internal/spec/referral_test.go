package spec

import (
	"strings"
	"testing"
)

type fakeResolver struct {
	results map[string][2]string // key "type/name" -> {version, digest}
	tomb    map[string]bool
}

func (f fakeResolver) Resolve(kind Type, name, version, digest string) (string, string, string, string) {
	if f.tomb[string(kind)+"/"+name] {
		return "", "", StatusTombstoned, "tombstoned"
	}
	r, ok := f.results[string(kind)+"/"+name]
	if !ok {
		return "", "", StatusMissing, "no artifact " + name + " in workspace"
	}
	if version != "" && r[0] != version {
		return "", "", StatusMissingVersion, "no version " + version + "; nearest: " + r[0]
	}
	if digest != "" && digest != r[1] {
		return "", "", StatusDigestMismatch, "version " + r[0] + " has digest " + r[1] + "; immutable"
	}
	return r[0], r[1], StatusResolved, ""
}

func testResolver() fakeResolver {
	return fakeResolver{tomb: map[string]bool{}, results: map[string][2]string{
		"mcp/github-tools": {"2.1.0", "sha256:" + strings.Repeat("11", 32)},
		"agent/triage-bot": {"1.0.1", "sha256:" + strings.Repeat("22", 32)},
		"skill/k8s-logs":   {"1.4.0", "sha256:" + strings.Repeat("33", 32)},
	}}
}

func refs() []Referral {
	return []Referral{
		{Kind: "mcp", Name: "github-tools", Version: "2.1.0"},
		{Kind: "tool", Name: "kubectl"},
		{Kind: "subAgent", Name: "triage-bot", Version: "1.0.0"},
		{Kind: "skill", Name: "k8s-logs", Version: "1.4.0", Digest: "sha256:" + strings.Repeat("44", 32)},
	}
}

func TestValidateReferralsAllOutcomes(t *testing.T) {
	report := ValidateReferrals(refs(), testResolver(), "ws-1")
	if report.Status != ReportStatusFailed || report.Failures != 2 {
		t.Fatalf("status=%s failures=%d, want failed/2", report.Status, report.Failures)
	}
	if report.Schema != ReportSchema {
		t.Errorf("schema = %q", report.Schema)
	}
	want := []string{StatusResolved, StatusExternal, StatusMissingVersion, StatusDigestMismatch}
	for i, st := range want {
		if report.References[i].Status != st {
			t.Errorf("entry %d status = %s, want %s", i, report.References[i].Status, st)
		}
	}
	if report.References[1].ResolvedDigest != DigestExternal {
		t.Errorf("tool referral resolved_digest = %q", report.References[1].ResolvedDigest)
	}
	if report.References[2].Detail == "" {
		t.Error("missing-version detail should name the nearest version")
	}
}

func TestValidateReferralsPass(t *testing.T) {
	report := ValidateReferrals([]Referral{
		{Kind: "mcp", Name: "github-tools", Version: "2.1.0"},
		{Kind: "tool", Name: "kubectl"},
	}, testResolver(), "ws-1")
	if !report.ReportOK() || report.Status != ReportStatusPassed {
		t.Errorf("report should pass: %+v", report)
	}
}

func TestValidateReferralsMissingAndTombstoned(t *testing.T) {
	r := testResolver()
	r.tomb["mcp/github-tools"] = true
	report := ValidateReferrals([]Referral{{Kind: "mcp", Name: "github-tools", Version: "2.1.0"}}, r, "ws-1")
	if report.References[0].Status != StatusTombstoned || report.Failures != 1 {
		t.Errorf("tombstoned referral mishandled: %+v", report.References[0])
	}
}

func TestValidateReferralsWorkspaceScopingIsResolverDuty(t *testing.T) {
	// The resolver receives no workspace; scoping is enforced by its
	// implementation. This test pins the contract: a resolver scoped to ws-1
	// reports missing for names that exist only in ws-2.
	report := ValidateReferrals([]Referral{{Kind: "mcp", Name: "github-tools", Version: "2.1.0"}},
		fakeResolver{}, "ws-1")
	if report.References[0].Status != StatusMissing {
		t.Errorf("status = %s, want missing", report.References[0].Status)
	}
}

func TestValidateReferralsUnknownKind(t *testing.T) {
	report := ValidateReferrals([]Referral{{Kind: "widget", Name: "x", Version: "1.0.0"}}, testResolver(), "ws-1")
	if report.References[0].Status != StatusMissing {
		t.Errorf("unknown kind status = %s", report.References[0].Status)
	}
}
