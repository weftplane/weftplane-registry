package spec

import (
	"time"
)

// Resolution statuses for referral report entries (§5.1).
const (
	StatusResolved       = "resolved"
	StatusMissing        = "missing"
	StatusMissingVersion = "missing-version"
	StatusDigestMismatch = "digest-mismatch"
	StatusTombstoned     = "tombstoned"
	StatusExternal       = "external"
	ReportSchema         = "weftplane.referral-report.v1"
	ReportStatusPassed   = "passed"
	ReportStatusFailed   = "failed"
)

// ReferralKind maps a referral kind to the artifact type it resolves
// against; tools resolve to nothing.
var ReferralKindTypes = map[string]Type{
	"mcp":      TypeMCP,
	"skill":    TypeSkill,
	"prompt":   TypePrompt,
	"subAgent": TypeAgent,
}

// Resolver resolves referrals within the PUBLISHING workspace only — a
// same-named artifact in another workspace never satisfies a referral, and
// share grants never satisfy one (P-reg-06).
type Resolver interface {
	// Resolve returns the resolution status for (kind, name) with optional
	// version/digest pins. For kind=tool the resolver is not consulted.
	Resolve(kind Type, name, version, digest string) (resolvedVersion, resolvedDigest, status, detail string)
}

// ReferralReportEntry is one reference's outcome in the report (§5.1).
type ReferralReportEntry struct {
	Index           int               `json:"index"`
	Kind            string            `json:"kind"`
	Name            string            `json:"name"`
	Requested       map[string]string `json:"requested,omitempty"`
	Status          string            `json:"status"`
	ResolvedVersion string            `json:"resolvedVersion,omitempty"`
	ResolvedDigest  string            `json:"resolvedDigest,omitempty"`
	Detail          string            `json:"detail,omitempty"`
}

// ReferralReport is the validation report blob; its digest is recorded in
// the manifest annotation `io.weftplane.referral-report` and the blob is
// stored verbatim in publish_sessions.validation_report (§5.1).
type ReferralReport struct {
	Schema     string                `json:"schema"`
	Status     string                `json:"status"`
	CheckedAt  time.Time             `json:"checked_at"`
	Workspace  string                `json:"workspace"`
	References []ReferralReportEntry `json:"references"`
	Failures   int                   `json:"failures"`
}

// ValidateReferrals resolves every referral against the publishing
// workspace and renders the report. Publish validation fails if any entry
// has status != resolved|external (§5.1).
func ValidateReferrals(refs []Referral, r Resolver, workspace string) *ReferralReport {
	report := &ReferralReport{
		Schema:     ReportSchema,
		Status:     ReportStatusPassed,
		CheckedAt:  time.Now().UTC(),
		Workspace:  workspace,
		References: make([]ReferralReportEntry, 0, len(refs)),
	}
	for i, ref := range refs {
		entry := ReferralReportEntry{
			Index:     i,
			Kind:      ref.Kind,
			Name:      ref.Name,
			Requested: map[string]string{},
		}
		if ref.Version != "" {
			entry.Requested["version"] = ref.Version
		}
		if ref.Digest != "" {
			entry.Requested["digest"] = ref.Digest
		}
		if ref.Kind == "tool" {
			entry.Status = StatusExternal
			entry.ResolvedDigest = DigestExternal
			report.References = append(report.References, entry)
			continue
		}
		rt, ok := ReferralKindTypes[ref.Kind]
		if !ok {
			entry.Status = StatusMissing
			entry.Detail = "unknown referral kind"
			report.References = append(report.References, entry)
			report.Failures++
			continue
		}
		ver, dig, status, detail := r.Resolve(rt, ref.Name, ref.Version, ref.Digest)
		entry.Status = status
		entry.ResolvedVersion = ver
		entry.ResolvedDigest = dig
		entry.Detail = detail
		if status != StatusResolved {
			report.Failures++
		}
		report.References = append(report.References, entry)
	}
	if report.Failures > 0 {
		report.Status = ReportStatusFailed
	}
	return report
}

// ReportOK reports whether a report permits publish (all references
// resolved or external).
func (r *ReferralReport) ReportOK() bool { return r.Failures == 0 }
