// Package store is the Registry catalog: domain types and the persistence
// interface. The Postgres `registry` schema (design-registry.md §4) is the
// single-writer truth (S1); the memory implementation exists for tests.
package store

import (
	"context"
	"errors"
	"time"

	"github.com/weftplane/weftplane-registry/internal/spec"
)

// Curation statuses (§4.3).
const (
	CurationCommunity  = "community"
	CurationReviewed   = "reviewed"
	CurationVerified   = "verified"
	CurationFeatured   = "featured"
	CurationDeprecated = "deprecated"
)

// Verification states (§4.3).
const (
	CosignUnsigned  = "unsigned"
	CosignVerified  = "verified"
	CosignUntrusted = "untrusted"
	CosignError     = "error"

	ProvenanceAbsent    = "absent"
	ProvenanceVerified  = "verified"
	ProvenanceUntrusted = "untrusted"
	ProvenanceInvalid   = "invalid"

	PolicyClear   = "clear"
	PolicyPending = "pending"
)

// Roles resolved by Core and forwarded (§5.2 matrix).
const (
	RoleViewer    = "viewer"
	RoleDeployer  = "deployer"
	RolePublisher = "publisher"
	RoleApprover  = "approver"
	RoleAdmin     = "admin"
	RoleAuditor   = "auditor"
)

// Grant scopes (§4.3).
const (
	ScopeRead   = "read"
	ScopeDeploy = "deploy"
)

// Session states (§4.4).
const (
	SessionValidating = "validating"
	SessionValidated  = "validated"
	SessionCommitted  = "committed"
	SessionFailed     = "failed"
	SessionExpired    = "expired"
)

// WorkspaceBackend mirrors Core-owned workspaces (§4.1); a missing mapping
// blocks publish (fail closed).
type WorkspaceBackend struct {
	WorkspaceID string
	DisplayName string
	BackendNS   string
	BackendKind string // ghcr|harbor|ecr|distribution
}

// Artifact is one catalog identity per (workspace, type, name) (§4.2).
type Artifact struct {
	ID              string
	WorkspaceID     string
	Type            spec.Type
	Name            string
	Description     string
	LatestVersionID string
	Deprecated      bool
	CreatedAt       time.Time
	UpdatedAt       time.Time
}

// Version is one immutable published version.
type Version struct {
	ID           string
	ArtifactID   string
	Version      string
	Digest       string
	ManifestMT   string
	ConfigDigest string
	SizeBytes    int64
	LayerCount   int
	PublishedBy  string
	PublishedAt  time.Time
	PolicyState  string
}

// TagRow is a version or channel tag row (§4.2).
type TagRow struct {
	VersionID string
	Tag       string
	Kind      string // version|channel
	MovedAt   *time.Time
	CreatedAt time.Time
}

// Curation is the artifact-level curation status (§4.3).
type Curation struct {
	ArtifactID string
	Status     string
	Reviewer   string
	Notes      string
	UpdatedAt  time.Time
}

// CurationHistoryEntry is one immutable transition record (§4.3).
type CurationHistoryEntry struct {
	ID         int64
	ArtifactID string
	FromStatus string
	ToStatus   string
	Actor      string
	Reason     string
	At         time.Time
}

// Verification records signature/SBOM/provenance/scan metadata (§4.3);
// the Registry records, Gate decides.
type Verification struct {
	VersionID        string
	CosignStatus     string
	CosignDetails    []byte
	SBOMDigest       string
	SBOMMT           string
	ProvenanceDigest string
	ProvenanceStatus string
	ScanSummary      []byte
	VerifiedAt       time.Time
}

// ShareGrant is an explicit cross-workspace grant (§4.3).
type ShareGrant struct {
	ID                 string
	ArtifactID         string
	GrantedToWorkspace string
	GrantedBy          string
	Scope              string
	CreatedAt          time.Time
	ExpiresAt          *time.Time
	RevokedAt          *time.Time
}

// Tombstone is the only form of deletion (§4.3); VersionID "" covers the
// whole artifact.
type Tombstone struct {
	ArtifactID   string
	VersionID    string
	Reason       string
	Detail       string
	TombstonedBy string
	At           time.Time
}

// PublishSession is one two-phase publish (§4.4).
type PublishSession struct {
	ID               string
	WorkspaceID      string
	ArtifactKey      string
	Version          string
	State            string
	SpecDigest       string
	ManifestDigest   string
	ValidationReport []byte
	RequestedBy      string
	CreatedAt        time.Time
	ExpiresAt        time.Time
	CommittedAt      *time.Time
}

// Quotas are per-workspace publish quotas (§4.4).
type Quotas struct {
	PublishesPerHour int
	MaxArtifactBytes int64
	MaxLayerBytes    int64
	MaxLayers        int
	MaxOpenSessions  int
}

// AuditEntry is one registry_audit row (§4.4).
type AuditEntry struct {
	Actor       string
	WorkspaceID string
	Action      string
	Subject     string
	Outcome     string
	Detail      []byte
	RequestID   string
	At          time.Time
}

// Viewer is the forwarded resolved context reduced to what
// visibility checks need. Every read path takes one (§7.4).
type Viewer struct {
	WorkspaceID string
	Role        string
	// Service is the SPIFFE-allowlisted service identity ("core", "gate"),
	// or "" for user traffic. Service identities pass the effective
	// workspace explicitly.
	Service string
}

// ArtifactRef identifies an artifact by its natural key.
type ArtifactRef struct {
	WorkspaceID string
	Type        spec.Type
	Name        string
}

// Store is the catalog persistence contract.
type Store interface {
	// Workspaces (mirror of Core-owned data, §4.1).
	UpsertWorkspace(ctx context.Context, w WorkspaceBackend) error
	GetWorkspace(ctx context.Context, workspaceID string) (*WorkspaceBackend, error)

	// Publish sessions (§4.4).
	CreateSession(ctx context.Context, s *PublishSession) error
	GetSession(ctx context.Context, id string) (*PublishSession, error)
	UpdateSession(ctx context.Context, s *PublishSession) error

	// Quotas and usage (§4.4). CountPublishes counts publishes in the
	// window starting at windowStart; BumpPublishUsage increments the same
	// window and returns the new count.
	GetQuotas(ctx context.Context, workspaceID string) (Quotas, error)
	CountOpenSessions(ctx context.Context, workspaceID string) (int, error)
	CountPublishes(ctx context.Context, workspaceID string, windowStart time.Time) (int, error)
	BumpPublishUsage(ctx context.Context, workspaceID string, windowStart time.Time) (int, error)

	// CommitVersion inserts the version race-safely: exactly one
	// caller wins; the loser receives ExistingVersion with its digest for
	// the 409 body. Side rows (tags, labels, referrals, verification,
	// curation) land atomically with the version row.
	CommitVersion(ctx context.Context, in *CommitInput) (*Version, *CommitConflict, error)
	GetVersionByID(ctx context.Context, viewer Viewer, versionID string) (*Version, *Artifact, error)

	// Artifact reads. All honor the visibility predicate and return
	// ErrNotFound for invisible or absent rows — byte-identical outcomes.
	GetArtifactByID(ctx context.Context, viewer Viewer, id string) (*Artifact, error)
	GetArtifactByRef(ctx context.Context, viewer Viewer, ref ArtifactRef) (*Artifact, error)
	GetVersion(ctx context.Context, viewer Viewer, artifactID, version string) (*Version, error)
	ListVersions(ctx context.Context, viewer Viewer, artifactID string, limit int, cursor string) ([]VersionEntry, string, error)
	GetVerification(ctx context.Context, viewer Viewer, versionID string) (*Verification, error)
	GetTags(ctx context.Context, viewer Viewer, versionID string) ([]TagRow, error)
	GetReferrals(ctx context.Context, viewer Viewer, versionID string) ([]ReferralRow, error)
	GetLabels(ctx context.Context, viewer Viewer, versionID string) ([]string, error)

	// Referral resolution scoped to one workspace: returns
	// resolved status per spec.Resolver.
	ResolveReferral(ctx context.Context, workspaceID string, t spec.Type, name, version, digest string) (resolvedVersion, resolvedDigest, status, detail string)

	// Resolve maps a ref to a version under deploy/read visibility
	// (§5.2 #11). Returns ErrNotFound (invisible/absent) or
	// *TombstoneError when the caller satisfies the visibility predicate.
	// For a channel ref the third value is the time the tag was bound to
	// that version (§6.4 resolvedAt, coalesce(moved_at, created_at)); it
	// is zero for version/digest refs.
	Resolve(ctx context.Context, viewer Viewer, t spec.Type, name string, selector RefSelector) (*Version, *Artifact, time.Time, error)

	// Search (§4.5, §5.2 #1).
	Search(ctx context.Context, viewer Viewer, q SearchQuery) (*SearchResult, error)

	// Curation (§5.2 #9).
	GetCuration(ctx context.Context, viewer Viewer, artifactID string) (*Curation, error)
	TransitionCuration(ctx context.Context, viewer Viewer, artifactID, toStatus, actor, reason string) (*Curation, error)
	GetCurationHistory(ctx context.Context, viewer Viewer, artifactID string) ([]CurationHistoryEntry, error)

	// Share grants (§5.2 #10).
	CreateGrant(ctx context.Context, viewer Viewer, g *ShareGrant) error
	ListGrants(ctx context.Context, viewer Viewer, artifactID string) ([]ShareGrant, error)
	RevokeGrant(ctx context.Context, viewer Viewer, grantID, actor string) error

	// Tombstones (§5.2 #14).
	CreateTombstone(ctx context.Context, viewer Viewer, tb *Tombstone, actor string) error
	GetTombstone(ctx context.Context, artifactID, versionID string) (*Tombstone, error)

	// Policy state (§5.2 #15).
	SetPolicyState(ctx context.Context, versionID, state, actor string) error

	// Verification writes (§6.1 post-commit hooks).
	UpsertVerification(ctx context.Context, v *Verification) error

	// Audit (§4.4).
	AppendAudit(ctx context.Context, e *AuditEntry) error

	// Idempotency: cross-replica replay storage for unsafe writes.
	// SaveIdempotency is a conditional insert — the first writer per key
	// wins and later writers are no-ops — so concurrent replicas can never
	// clobber a stored replay. Keys are server-scoped (method + path +
	// header value); bodies are replayed byte-identically.
	LoadIdempotency(ctx context.Context, key string) (status int, body []byte, ok bool, err error)
	SaveIdempotency(ctx context.Context, key string, status int, body []byte) error
}

// CommitInput carries everything a commit writes.
type CommitInput struct {
	Session       *PublishSession
	Artifact      *Artifact // existing or new (workspace, type, name)
	Version       *Version
	Tags          []TagRow
	Labels        []string
	Referrals     []ReferralRow
	Verification  *Verification
	ChannelDigest string // referral-report blob digest annotation, if any
}

// CommitConflict reports an existing (artifact, version) with a different
// digest — the 409 version-conflict body (§5.2 error model).
type CommitConflict struct {
	ExistingDigest string
}

// ReferralRow is one resolved referral (§4.3).
type ReferralRow struct {
	Kind           string
	ToName         string
	ToVersion      string
	ToDigest       string
	ResolvedVerID  string
	ResolvedDigest string
	ReportIndex    int
}

// RefSelector is exactly one of Version, Digest, Channel (§5.2 #11).
type RefSelector struct {
	Version string
	Digest  string
	Channel string
}

// VersionEntry is a version list item with its channels (§5.2 #3).
type VersionEntry struct {
	Version
	Channels []string
}

// TombstoneError carries the 410 body for entitled callers (§4.3).
type TombstoneError struct {
	Reason       string
	Detail       string
	TombstonedBy string
}

func (e *TombstoneError) Error() string { return "tombstoned: " + e.Reason }

// SearchQuery is a workspace-scoped search (§5.2 #1). Labels is
// conjunctive: every listed label must match.
type SearchQuery struct {
	Q           string
	Type        string
	Curation    string
	Labels      []string
	SigVerified bool
	Limit       int
	Cursor      string
}

// Facets are counts consistent with the scoping predicate.
type Facets struct {
	Types       map[string]int `json:"types"`
	Curations   map[string]int `json:"curations"`
	Labels      map[string]int `json:"labels"`
	SigVerified int            `json:"sigVerified"`
}

// SearchItem is one result row.
type SearchItem struct {
	Artifact     *Artifact
	Latest       *Version
	Curation     string
	CosignStatus string
	Score        float64
}

// SearchResult is a page of results with facets and cursor.
type SearchResult struct {
	Items      []SearchItem
	Facets     Facets
	NextCursor string
	Truncated  bool
}

// Sentinel errors. ErrNotFound is deliberately untyped: not-visible and
// absent are the same outcome (no existence oracle).
var (
	ErrNotFound     = errors.New("not found")
	ErrConflict     = errors.New("conflict")
	ErrNoWorkspace  = errors.New("workspace mapping missing")
	ErrNoSuchEntity = errors.New("no such entity")
	ErrForbidden    = errors.New("forbidden")
	ErrIllegalState = errors.New("illegal transition or state")
	// ErrPolicyPending maps to 422 policy-pending: promotion
	// while the version's policy_state is 'pending'.
	ErrPolicyPending = errors.New("policy state pending")
	// ErrPrecondition maps to 422 validation-failed on curation promotion
	// with unmet preconditions (cosign verified, scan freshness §5.3).
	ErrPrecondition = errors.New("precondition unmet")
)
