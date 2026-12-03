package store

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/weftplane/weftplane-registry/internal/spec"
)

// NewUUID returns a random RFC 4122 v4 UUID string.
func NewUUID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// MemoryStore is an in-process Store for tests; a single mutex models the
// single-writer DB so the commit race arbiter behaves like the UNIQUE
// constraint.
type MemoryStore struct {
	mu sync.Mutex

	workspaces    map[string]*WorkspaceBackend
	artifacts     map[string]*Artifact
	artifactByKey map[ArtifactRef]string
	versions      map[string]*Version
	versionByKey  map[string]string
	tags          map[string][]TagRow
	channelTags   map[string]string
	labels        map[string][]string
	curations     map[string]*Curation
	curationHist  map[string][]CurationHistoryEntry
	verifications map[string]*Verification
	grants        map[string]*ShareGrant
	tombstones    map[string]*Tombstone
	sessions      map[string]*PublishSession
	referrals     map[string][]ReferralRow
	quotas        map[string]Quotas
	usage         map[string]map[time.Time]int
	audit         []AuditEntry
	idempotency   map[string]idempotencyRecord
}

// NewMemoryStore returns an empty store.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		idempotency:   map[string]idempotencyRecord{},
		workspaces:    map[string]*WorkspaceBackend{},
		artifacts:     map[string]*Artifact{},
		artifactByKey: map[ArtifactRef]string{},
		versions:      map[string]*Version{},
		versionByKey:  map[string]string{},
		tags:          map[string][]TagRow{},
		channelTags:   map[string]string{},
		labels:        map[string][]string{},
		curations:     map[string]*Curation{},
		curationHist:  map[string][]CurationHistoryEntry{},
		verifications: map[string]*Verification{},
		grants:        map[string]*ShareGrant{},
		tombstones:    map[string]*Tombstone{},
		sessions:      map[string]*PublishSession{},
		referrals:     map[string][]ReferralRow{},
		quotas:        map[string]Quotas{},
		usage:         map[string]map[time.Time]int{},
	}
}

func tombKey(artifactID, versionID string) string { return artifactID + "|" + versionID }

func (m *MemoryStore) tombstoned(artifactID, versionID string) *Tombstone {
	if tb, ok := m.tombstones[tombKey(artifactID, versionID)]; ok {
		return tb
	}
	if tb, ok := m.tombstones[tombKey(artifactID, "")]; ok {
		return tb
	}
	return nil
}

// hasGrant implements deploy-implies-read for active, unexpired grants.
func (m *MemoryStore) hasGrant(artifactID, toWorkspace, need string) bool {
	now := time.Now()
	for _, g := range m.grants {
		if g.ArtifactID != artifactID || g.GrantedToWorkspace != toWorkspace || g.RevokedAt != nil {
			continue
		}
		if g.ExpiresAt != nil && g.ExpiresAt.Before(now) {
			continue
		}
		if g.Scope == need || (need == ScopeRead && g.Scope == ScopeDeploy) {
			return true
		}
	}
	return false
}

// visible is the visibility predicate: own workspace ∪ grants ∪ platform-shared.
// maxScanAge is the policy max result age (default 7 d).
const maxScanAge = 7 * 24 * time.Hour

// checkPromotion enforces §5.3 preconditions: policy_state must be clear,
// cosign verified for the verified badge, and an existing scan result
// younger than the policy max age. A missing scan is allowed — the Trivy
// scan trigger supplies the result.
func (m *MemoryStore) checkPromotion(a *Artifact, toStatus string) error {
	if a.LatestVersionID != "" {
		// §5.2 #9: pending gates only verified/featured promotion.
		if toStatus == CurationVerified || toStatus == CurationFeatured {
			if v, ok := m.versions[a.LatestVersionID]; ok && v.PolicyState == PolicyPending {
				return ErrPolicyPending
			}
		}
		if toStatus == CurationVerified {
			ver, ok := m.verifications[a.LatestVersionID]
			if !ok {
				return fmt.Errorf("%w: cosign status must be verified, have none", ErrPrecondition)
			}
			if ver.CosignStatus != CosignVerified {
				return fmt.Errorf("%w: cosign status must be verified, have %q", ErrPrecondition, ver.CosignStatus)
			}
			var scan struct {
				ScannedAt time.Time `json:"scanned_at"`
			}
			if len(ver.ScanSummary) > 0 && json.Unmarshal(ver.ScanSummary, &scan) == nil && !scan.ScannedAt.IsZero() {
				if time.Since(scan.ScannedAt) > maxScanAge {
					return fmt.Errorf("%w: scan result older than policy max age", ErrPrecondition)
				}
			}
		}
	}
	return nil
}

func (m *MemoryStore) visible(v Viewer, a *Artifact, scope string) bool {
	if a == nil {
		return false
	}
	if v.WorkspaceID != "" && a.WorkspaceID == v.WorkspaceID {
		return true
	}
	if m.hasGrant(a.ID, v.WorkspaceID, scope) {
		return true
	}
	if c, ok := m.curations[a.ID]; ok && (c.Status == CurationVerified || c.Status == CurationFeatured) {
		return true
	}
	return false
}

func (m *MemoryStore) UpsertWorkspace(_ context.Context, w WorkspaceBackend) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	copied := w
	m.workspaces[w.WorkspaceID] = &copied
	return nil
}

func (m *MemoryStore) GetWorkspace(_ context.Context, workspaceID string) (*WorkspaceBackend, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	w, ok := m.workspaces[workspaceID]
	if !ok {
		return nil, ErrNoWorkspace
	}
	return w, nil
}

func (m *MemoryStore) CreateSession(_ context.Context, s *PublishSession) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	copied := *s
	m.sessions[s.ID] = &copied
	return nil
}

func (m *MemoryStore) GetSession(_ context.Context, id string) (*PublishSession, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.sessions[id]
	if !ok {
		return nil, ErrNotFound
	}
	return s, nil
}

func (m *MemoryStore) UpdateSession(_ context.Context, s *PublishSession) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.sessions[s.ID]; !ok {
		return ErrNotFound
	}
	copied := *s
	m.sessions[s.ID] = &copied
	return nil
}

func (m *MemoryStore) GetQuotas(_ context.Context, workspaceID string) (Quotas, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if q, ok := m.quotas[workspaceID]; ok {
		return q, nil
	}
	return Quotas{PublishesPerHour: 60, MaxArtifactBytes: 268435456, MaxLayerBytes: 33554432, MaxLayers: 8, MaxOpenSessions: 5}, nil
}

func (m *MemoryStore) CountOpenSessions(_ context.Context, workspaceID string) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for _, s := range m.sessions {
		if s.WorkspaceID == workspaceID && (s.State == SessionValidating || s.State == SessionValidated) {
			n++
		}
	}
	return n, nil
}

func (m *MemoryStore) CountPublishes(_ context.Context, workspaceID string, windowStart time.Time) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.usage[workspaceID][windowStart.UTC().Truncate(time.Hour)], nil
}

func (m *MemoryStore) BumpPublishUsage(_ context.Context, workspaceID string, windowStart time.Time) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ws := windowStart.UTC().Truncate(time.Hour)
	if m.usage[workspaceID] == nil {
		m.usage[workspaceID] = map[time.Time]int{}
	}
	m.usage[workspaceID][ws]++
	return m.usage[workspaceID][ws], nil
}

func (m *MemoryStore) CommitVersion(_ context.Context, in *CommitInput) (*Version, *CommitConflict, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	a := in.Artifact
	existing, ok := m.artifactByKey[ArtifactRef{a.WorkspaceID, a.Type, a.Name}]
	if ok {
		a = m.artifacts[existing]
		a.Description = in.Artifact.Description
		a.UpdatedAt = time.Now().UTC()
	} else {
		a = in.Artifact
		a.ID = NewUUID()
		now := time.Now().UTC()
		a.CreatedAt, a.UpdatedAt = now, now
		m.artifacts[a.ID] = a
		m.artifactByKey[ArtifactRef{a.WorkspaceID, a.Type, a.Name}] = a.ID
		m.curations[a.ID] = &Curation{ArtifactID: a.ID, Status: CurationCommunity, UpdatedAt: now}
	}

	if priorID, ok := m.versionByKey[a.ID+"|"+in.Version.Version]; ok {
		return nil, &CommitConflict{ExistingDigest: m.versions[priorID].Digest}, nil
	}
	ver := in.Version
	ver.ID = NewUUID()
	ver.ArtifactID = a.ID
	ver.PublishedAt = time.Now().UTC()
	m.versions[ver.ID] = ver
	m.versionByKey[a.ID+"|"+ver.Version] = ver.ID

	for _, t := range in.Tags {
		if t.Kind == "channel" {
			// Mirror pg supersession: mark prior bindings of this channel on
			// the artifact moved before rebinding (newest-wins on resolve).
			moved := time.Now().UTC()
			for vID, rows := range m.tags {
				if v := m.versions[vID]; v == nil || v.ArtifactID != a.ID {
					continue
				}
				for i := range rows {
					if rows[i].Kind == "channel" && rows[i].Tag == t.Tag {
						m.tags[vID][i].MovedAt = &moved
					}
				}
			}
			m.channelTags[t.Tag] = ver.ID
		}
		m.tags[ver.ID] = append(m.tags[ver.ID], TagRow{VersionID: ver.ID, Tag: t.Tag, Kind: t.Kind, CreatedAt: time.Now().UTC()})
	}
	m.labels[ver.ID] = append([]string{}, in.Labels...)
	m.referrals[ver.ID] = append([]ReferralRow{}, in.Referrals...)
	if in.Verification != nil {
		v := *in.Verification
		v.VersionID = ver.ID
		m.verifications[ver.ID] = &v
	}
	a.LatestVersionID = ver.ID
	return ver, nil, nil
}

func (m *MemoryStore) GetVersionByID(_ context.Context, viewer Viewer, versionID string) (*Version, *Artifact, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.versions[versionID]
	if !ok {
		return nil, nil, ErrNotFound
	}
	a := m.artifacts[v.ArtifactID]
	if !m.visible(viewer, a, ScopeRead) {
		return nil, nil, ErrNotFound
	}
	return v, a, nil
}

func (m *MemoryStore) GetArtifactByID(_ context.Context, viewer Viewer, id string) (*Artifact, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	a, ok := m.artifacts[id]
	if !ok || !m.visible(viewer, a, ScopeRead) {
		return nil, ErrNotFound
	}
	return a, nil
}

func (m *MemoryStore) GetArtifactByRef(_ context.Context, viewer Viewer, ref ArtifactRef) (*Artifact, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	id, ok := m.artifactByKey[ref]
	if !ok {
		// Same name elsewhere must stay invisible: scope the ref by the
		// caller's workspace and fall through to the shared check.
		for _, a := range m.artifacts {
			if a.Type == ref.Type && a.Name == ref.Name && m.visible(viewer, a, ScopeRead) {
				return a, nil
			}
		}
		return nil, ErrNotFound
	}
	a := m.artifacts[id]
	if !m.visible(viewer, a, ScopeRead) {
		return nil, ErrNotFound
	}
	return a, nil
}

func (m *MemoryStore) GetVersion(_ context.Context, viewer Viewer, artifactID, version string) (*Version, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	a, ok := m.artifacts[artifactID]
	if !ok || !m.visible(viewer, a, ScopeRead) {
		return nil, ErrNotFound
	}
	id, ok := m.versionByKey[artifactID+"|"+version]
	if !ok {
		return nil, ErrNotFound
	}
	return m.versions[id], nil
}

// ListVersions returns a tombstone-free, publish-date-descending page of a
// version's visibility-filtered list (§5.2 #3) with an opaque offset cursor.
func (m *MemoryStore) ListVersions(_ context.Context, viewer Viewer, artifactID string, limit int, cursor string) ([]VersionEntry, string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	a, ok := m.artifacts[artifactID]
	if !ok || !m.visible(viewer, a, ScopeRead) {
		return nil, "", ErrNotFound
	}
	offset := 0
	if cursor != "" {
		var c struct {
			O int `json:"o"`
		}
		b, err := base64.StdEncoding.DecodeString(cursor)
		if err != nil || json.Unmarshal(b, &c) != nil || c.O < 0 {
			return nil, "", fmt.Errorf("%w: malformed cursor", ErrIllegalState)
		}
		offset = c.O
	}
	var vers []*Version
	for _, v := range m.versions {
		if v.ArtifactID != artifactID || m.tombstoned(artifactID, v.ID) != nil {
			continue
		}
		vers = append(vers, v)
	}
	sort.Slice(vers, func(i, j int) bool { return vers[i].PublishedAt.After(vers[j].PublishedAt) })
	end := offset + limit
	truncated := end < len(vers)
	if end > len(vers) {
		end = len(vers)
	}
	entries := make([]VersionEntry, 0, end-offset)
	for _, v := range vers[offset:end] {
		entry := VersionEntry{Version: *v}
		for _, t := range m.tags[v.ID] {
			if t.Kind == "channel" {
				entry.Channels = append(entry.Channels, strings.TrimPrefix(t.Tag, "channel-"))
			}
		}
		entries = append(entries, entry)
	}
	next := ""
	if truncated {
		b, _ := json.Marshal(map[string]int{"o": end})
		next = base64.StdEncoding.EncodeToString(b)
	}
	return entries, next, nil
}

func (m *MemoryStore) GetTags(_ context.Context, viewer Viewer, versionID string) ([]TagRow, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if v, ok := m.versions[versionID]; ok {
		if a := m.artifacts[v.ArtifactID]; a == nil || !m.visible(viewer, a, ScopeRead) {
			return nil, ErrNotFound
		}
	}
	return append([]TagRow{}, m.tags[versionID]...), nil
}

func (m *MemoryStore) GetReferrals(_ context.Context, viewer Viewer, versionID string) ([]ReferralRow, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if v, ok := m.versions[versionID]; ok {
		if a := m.artifacts[v.ArtifactID]; a == nil || !m.visible(viewer, a, ScopeRead) {
			return nil, ErrNotFound
		}
	}
	return append([]ReferralRow{}, m.referrals[versionID]...), nil
}

func (m *MemoryStore) GetLabels(_ context.Context, viewer Viewer, versionID string) ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if v, ok := m.versions[versionID]; ok {
		if a := m.artifacts[v.ArtifactID]; a == nil || !m.visible(viewer, a, ScopeRead) {
			return nil, ErrNotFound
		}
	}
	return append([]string{}, m.labels[versionID]...), nil
}

func (m *MemoryStore) GetVerification(_ context.Context, viewer Viewer, versionID string) (*Verification, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.versions[versionID]
	if !ok {
		return nil, ErrNotFound
	}
	if a := m.artifacts[v.ArtifactID]; a == nil || !m.visible(viewer, a, ScopeRead) {
		return nil, ErrNotFound
	}
	if ver, ok := m.verifications[versionID]; ok {
		return ver, nil
	}
	return &Verification{VersionID: versionID, CosignStatus: CosignUnsigned, ProvenanceStatus: ProvenanceAbsent, VerifiedAt: v.PublishedAt}, nil
}

func (m *MemoryStore) UpsertVerification(_ context.Context, v *Verification) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.versions[v.VersionID]; !ok {
		return ErrNotFound
	}
	copied := *v
	m.verifications[v.VersionID] = &copied
	return nil
}

// ResolveReferral implements spec.Resolver scoped to the publishing
// workspace: a same-named artifact in another workspace never satisfies a
// referral.
func (m *MemoryStore) ResolveReferral(_ context.Context, workspaceID string, t spec.Type, name, version, digest string) (string, string, string, string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ref := ArtifactRef{workspaceID, t, name}
	id, ok := m.artifactByKey[ref]
	if !ok {
		return "", "", spec.StatusMissing, "no artifact " + string(t) + "/" + name + " in workspace"
	}
	if m.tombstoned(id, "") != nil {
		return "", "", spec.StatusTombstoned, "artifact is tombstoned"
	}
	nearest := ""
	if version != "" {
		vid, ok := m.versionByKey[id+"|"+version]
		if !ok {
			for _, v := range m.versions {
				if v.ArtifactID != id {
					continue
				}
				if nearest == "" || compareSemVer(v.Version, nearest) > 0 {
					nearest = v.Version
				}
			}
			return "", "", spec.StatusMissingVersion, "no version " + version + " of " + string(t) + "/" + name + " in workspace; nearest: " + nearest
		}
		v := m.versions[vid]
		if m.tombstoned(id, v.ID) != nil {
			return "", "", spec.StatusTombstoned, "version " + version + " is tombstoned"
		}
		if digest != "" && v.Digest != digest {
			return "", "", spec.StatusDigestMismatch, "version " + version + " has digest " + v.Digest + "; immutable"
		}
		return v.Version, v.Digest, spec.StatusResolved, ""
	}
	for _, v := range m.versions {
		if v.ArtifactID == id && v.Digest == digest {
			if m.tombstoned(id, v.ID) != nil {
				return "", "", spec.StatusTombstoned, "tombstoned"
			}
			return v.Version, v.Digest, spec.StatusResolved, ""
		}
	}
	return "", "", spec.StatusMissing, "no version with digest " + digest
}

// Resolve maps a ref under visibility: deploy scope requires deploy grants
// or platform-shared; read scope accepts read grants (§6.3 rules). A
// channel ref additionally returns the tag's binding time (§6.4 resolvedAt).
func (m *MemoryStore) Resolve(_ context.Context, viewer Viewer, t spec.Type, name string, sel RefSelector) (*Version, *Artifact, time.Time, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	scope := ScopeRead
	if viewer.Role == RoleDeployer || viewer.Role == RoleAdmin || sel.Channel != "" {
		scope = ScopeDeploy
	}
	// Own-workspace matches take precedence, then grants, then shared.
	var art *Artifact
	for _, a := range m.artifacts {
		if a.Type == t && a.Name == name && a.WorkspaceID == viewer.WorkspaceID {
			art = a
			break
		}
	}
	if art == nil {
		for _, a := range m.artifacts {
			if a.Type == t && a.Name == name && m.visible(viewer, a, scope) {
				art = a
				break
			}
		}
	}
	if art == nil {
		return nil, nil, time.Time{}, ErrNotFound
	}
	var ver *Version
	var resolvedAt time.Time
	switch {
	case sel.Version != "":
		id, ok := m.versionByKey[art.ID+"|"+sel.Version]
		if !ok {
			return nil, nil, time.Time{}, ErrNotFound
		}
		ver = m.versions[id]
	case sel.Digest != "":
		for _, v := range m.versions {
			if v.ArtifactID == art.ID && v.Digest == sel.Digest {
				ver = v
				break
			}
		}
	case sel.Channel != "":
		vid, ok := m.channelTags[ChannelTagName(sel.Channel)]
		if !ok {
			return nil, nil, time.Time{}, ErrNotFound
		}
		// A channel tag only resolves within the artifact being resolved.
		if v := m.versions[vid]; v != nil && v.ArtifactID == art.ID {
			ver = v
		} else {
			return nil, nil, time.Time{}, ErrNotFound
		}
		for _, tr := range m.tags[ver.ID] {
			if tr.Kind == "channel" && tr.Tag == ChannelTagName(sel.Channel) {
				resolvedAt = tr.CreatedAt
				if tr.MovedAt != nil {
					resolvedAt = *tr.MovedAt
				}
			}
		}
	}
	if ver == nil {
		return nil, nil, time.Time{}, ErrNotFound
	}
	if tb := m.tombstoned(art.ID, ver.ID); tb != nil {
		// 410 with reason only for callers satisfying the visibility
		// predicate; everyone else gets the byte-identical 404.
		return nil, nil, time.Time{}, &TombstoneError{Reason: tb.Reason, Detail: tb.Detail, TombstonedBy: tb.TombstonedBy}
	}
	return ver, art, resolvedAt, nil
}

// ChannelTagName maps a channel name to its tag (mirrors spec.ChannelTag;
// kept here to avoid an import cycle in method signatures).
func ChannelTagName(channel string) string { return "channel-" + channel }

func (m *MemoryStore) GetCuration(_ context.Context, viewer Viewer, artifactID string) (*Curation, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	a, ok := m.artifacts[artifactID]
	if !ok || !m.visible(viewer, a, ScopeRead) {
		return nil, ErrNotFound
	}
	if c, ok := m.curations[artifactID]; ok {
		return c, nil
	}
	return &Curation{ArtifactID: artifactID, Status: CurationCommunity, UpdatedAt: time.Now().UTC()}, nil
}

var allowedTransitions = map[string][]string{
	CurationCommunity:  {CurationReviewed, CurationDeprecated},
	CurationReviewed:   {CurationVerified, CurationDeprecated},
	CurationVerified:   {CurationFeatured, CurationDeprecated},
	CurationFeatured:   {CurationDeprecated},
	CurationDeprecated: {CurationVerified},
}

func (m *MemoryStore) TransitionCuration(_ context.Context, viewer Viewer, artifactID, toStatus, actor, reason string) (*Curation, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	a, ok := m.artifacts[artifactID]
	if !ok {
		return nil, ErrNotFound
	}
	// Role is evaluated before the transition graph or artifact state:
	// the 403 never depends on existence.
	ownWorkspace := viewer.WorkspaceID == a.WorkspaceID
	switch toStatus {
	case CurationReviewed, CurationDeprecated:
		if !(viewer.Role == RoleAdmin || (viewer.Role == RolePublisher && ownWorkspace)) {
			return nil, ErrForbidden
		}
	case CurationVerified:
		if viewer.Role != RoleApprover && viewer.Role != RoleAdmin {
			return nil, ErrForbidden
		}
	case CurationFeatured:
		if viewer.Role != RoleAdmin {
			return nil, ErrForbidden
		}
	default:
		return nil, fmt.Errorf("%w: unknown status %q", ErrIllegalState, toStatus)
	}
	cur, ok := m.curations[artifactID]
	if !ok {
		cur = &Curation{ArtifactID: artifactID, Status: CurationCommunity}
	}
	from := cur.Status
	legal := false
	for _, to := range allowedTransitions[from] {
		if to == toStatus {
			legal = true
			break
		}
	}
	if !legal {
		return nil, fmt.Errorf("%w: %s -> %s", ErrIllegalState, from, toStatus)
	}
	if err := m.checkPromotion(a, toStatus); err != nil {
		return nil, err
	}
	cur.Status = toStatus
	cur.Reviewer = actor
	cur.UpdatedAt = time.Now().UTC()
	m.curations[artifactID] = cur
	m.curationHist[artifactID] = append(m.curationHist[artifactID], CurationHistoryEntry{
		ID: int64(len(m.curationHist[artifactID]) + 1), ArtifactID: artifactID,
		FromStatus: from, ToStatus: toStatus, Actor: actor, Reason: reason, At: time.Now().UTC(),
	})
	copied := *cur
	return &copied, nil
}

func (m *MemoryStore) GetCurationHistory(_ context.Context, viewer Viewer, artifactID string) ([]CurationHistoryEntry, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	a, ok := m.artifacts[artifactID]
	if !ok || !m.visible(viewer, a, ScopeRead) {
		return nil, ErrNotFound
	}
	return append([]CurationHistoryEntry{}, m.curationHist[artifactID]...), nil
}

func (m *MemoryStore) CreateGrant(_ context.Context, viewer Viewer, g *ShareGrant) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	a, ok := m.artifacts[g.ArtifactID]
	if !ok {
		return ErrNotFound
	}
	if viewer.Role != RoleApprover && viewer.Role != RoleAdmin {
		return ErrForbidden
	}
	// The granting workspace is the artifact's own workspace; a grant
	// attempt from outside it is indistinguishable from absence (no oracle).
	if viewer.WorkspaceID != a.WorkspaceID {
		return ErrNotFound
	}
	if g.Scope != ScopeRead && g.Scope != ScopeDeploy {
		return fmt.Errorf("%w: scope must be read or deploy", ErrIllegalState)
	}
	for _, ex := range m.grants {
		if ex.ArtifactID == g.ArtifactID && ex.GrantedToWorkspace == g.GrantedToWorkspace && ex.RevokedAt == nil {
			return fmt.Errorf("%w: active grant already exists", ErrConflict)
		}
	}
	g.ID = NewUUID()
	g.GrantedBy = viewer.WorkspaceID
	now := time.Now().UTC()
	g.CreatedAt = now
	copied := *g
	m.grants[g.ID] = &copied
	return nil
}

func (m *MemoryStore) ListGrants(_ context.Context, viewer Viewer, artifactID string) ([]ShareGrant, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	a, ok := m.artifacts[artifactID]
	if !ok || !m.visible(viewer, a, ScopeRead) {
		return nil, ErrNotFound
	}
	out := []ShareGrant{}
	for _, g := range m.grants {
		if g.ArtifactID == artifactID {
			out = append(out, *g)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out, nil
}

func (m *MemoryStore) RevokeGrant(_ context.Context, viewer Viewer, grantID, _ string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	g, ok := m.grants[grantID]
	if !ok {
		return ErrNotFound
	}
	if viewer.Role != RoleApprover && viewer.Role != RoleAdmin {
		return ErrForbidden
	}
	a := m.artifacts[g.ArtifactID]
	if viewer.WorkspaceID != a.WorkspaceID {
		return ErrNotFound
	}
	now := time.Now().UTC()
	g.RevokedAt = &now
	return nil
}

func (m *MemoryStore) CreateTombstone(_ context.Context, viewer Viewer, tb *Tombstone, _ string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if viewer.Role != RoleAdmin {
		return ErrForbidden
	}
	if _, ok := m.artifacts[tb.ArtifactID]; !ok {
		return ErrNotFound
	}
	now := time.Now().UTC()
	tb.At = now
	m.tombstones[tombKey(tb.ArtifactID, tb.VersionID)] = tb
	return nil
}

func (m *MemoryStore) GetTombstone(_ context.Context, artifactID, versionID string) (*Tombstone, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if tb, ok := m.tombstones[tombKey(artifactID, versionID)]; ok {
		return tb, nil
	}
	if tb, ok := m.tombstones[tombKey(artifactID, "")]; ok {
		return tb, nil
	}
	return nil, ErrNotFound
}

func (m *MemoryStore) SetPolicyState(_ context.Context, versionID, state, _ string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.versions[versionID]
	if !ok {
		return ErrNotFound
	}
	v.PolicyState = state
	return nil
}

func (m *MemoryStore) AppendAudit(_ context.Context, e *AuditEntry) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	copied := *e
	copied.At = time.Now().UTC()
	m.audit = append(m.audit, copied)
	return nil
}

// AuditEntries returns accumulated audit rows (test helper).
func (m *MemoryStore) AuditEntries() []AuditEntry {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]AuditEntry{}, m.audit...)
}

// compareSemVer orders two SemVer strings by numeric segments, prerelease
// sorting only coarsely (detail strings only — never load-bearing).
func compareSemVer(a, b string) int {
	as, bs := strings.SplitN(a, "-", 2)[0], strings.SplitN(b, "-", 2)[0]
	ap := strings.Split(as, ".")
	bp := strings.Split(bs, ".")
	for i := 0; i < 3; i++ {
		ai, _ := strconv.Atoi(seg(ap, i))
		bi, _ := strconv.Atoi(seg(bp, i))
		if ai != bi {
			return ai - bi
		}
	}
	return strings.Compare(a, b)
}

func seg(p []string, i int) string {
	if i < len(p) {
		return p[i]
	}
	return "0"
}

// --- search ---

func (m *MemoryStore) Search(_ context.Context, viewer Viewer, q SearchQuery) (*SearchResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	limit := q.Limit
	if limit <= 0 || limit > 100 {
		limit = 50
	}
	var cursor struct {
		R float64 `json:"r"`
		I string  `json:"i"`
	}
	if q.Cursor != "" {
		raw, err := base64.StdEncoding.DecodeString(q.Cursor)
		if err != nil {
			return nil, fmt.Errorf("cursor: %w", ErrIllegalState)
		}
		if err := json.Unmarshal(raw, &cursor); err != nil {
			return nil, fmt.Errorf("cursor: %w", ErrIllegalState)
		}
	}

	type scored struct {
		a      *Artifact
		latest *Version
		cur    string
		cosign string
		score  float64
	}
	ql := strings.ToLower(q.Q)
	var rows []scored
	for _, a := range m.artifacts {
		if !m.visible(viewer, a, ScopeRead) {
			continue
		}
		if q.Type != "" && string(a.Type) != q.Type {
			continue
		}
		cur := m.curations[a.ID]
		status := CurationCommunity
		if cur != nil {
			status = cur.Status
		}
		if q.Curation != "" && status != q.Curation {
			continue
		}
		latest := m.latestVisibleVersion(a.ID)
		if latest == nil {
			continue
		}
		ver := m.verifications[latest.ID]
		cosign := CosignUnsigned
		if ver != nil {
			cosign = ver.CosignStatus
		}
		if q.SigVerified && cosign != CosignVerified {
			continue
		}
		if len(q.Labels) > 0 {
			// Conjunctive: every requested label must be present.
			has := make(map[string]struct{}, len(m.labels[latest.ID]))
			for _, l := range m.labels[latest.ID] {
				has[l] = struct{}{}
			}
			match := true
			for _, want := range q.Labels {
				if _, ok := has[want]; !ok {
					match = false
					break
				}
			}
			if !match {
				continue
			}
		}
		s := score(ql, a, m.labels[latest.ID])
		if q.Q != "" && s <= 0 {
			continue
		}
		rows = append(rows, scored{a: a, latest: latest, cur: status, cosign: cosign, score: s})
	}

	sort.Slice(rows, func(i, j int) bool {
		if rows[i].score != rows[j].score {
			return rows[i].score > rows[j].score
		}
		return rows[i].a.ID < rows[j].a.ID
	})

	// Cursor: strictly-after (score, id).
	start := 0
	if q.Cursor != "" {
		found := false
		for i, r := range rows {
			if r.score == cursor.R && r.a.ID == cursor.I {
				start = i + 1
				found = true
				break
			}
		}
		if !found {
			return nil, fmt.Errorf("cursor does not match a page boundary: %w", ErrIllegalState)
		}
	}

	facets := Facets{Types: map[string]int{}, Curations: map[string]int{}, Labels: map[string]int{}}
	for _, r := range rows {
		facets.Types[string(r.a.Type)]++
		facets.Curations[r.cur]++
		if r.cosign == CosignVerified {
			facets.SigVerified++
		}
		for _, l := range m.labels[r.latest.ID] {
			facets.Labels[l]++
		}
	}

	end := start + limit
	next := ""
	if start < len(rows) {
		if end < len(rows) {
			next = encodeCursor(rows[end].score, rows[end].a.ID)
		}
	}
	if end > len(rows) {
		end = len(rows)
	}
	if start > len(rows) {
		start = len(rows)
	}
	items := []SearchItem{}
	for _, r := range rows[start:end] {
		items = append(items, SearchItem{Artifact: r.a, Latest: r.latest, Curation: r.cur, CosignStatus: r.cosign, Score: r.score})
	}
	return &SearchResult{Items: items, Facets: facets, NextCursor: next}, nil
}

func (m *MemoryStore) latestVisibleVersion(artifactID string) *Version {
	// A tombstoned version disappears from search; fall back to the newest
	// non-tombstoned version.
	var best *Version
	for _, v := range m.versions {
		if v.ArtifactID != artifactID {
			continue
		}
		if m.tombstoned(artifactID, v.ID) != nil {
			continue
		}
		if best == nil || v.PublishedAt.After(best.PublishedAt) {
			best = v
		}
	}
	return best
}

func score(q string, a *Artifact, labels []string) float64 {
	if q == "" {
		return 0
	}
	name := strings.ToLower(a.Name)
	desc := strings.ToLower(a.Description)
	switch {
	case name == q:
		return 3
	case strings.HasPrefix(name, q):
		return 2
	case strings.Contains(name, q):
		return 1.5
	}
	for _, l := range labels {
		if strings.Contains(strings.ToLower(l), q) {
			return 1.2
		}
	}
	if strings.Contains(desc, q) {
		return 1
	}
	return 0
}

func encodeCursor(score float64, id string) string {
	b, _ := json.Marshal(struct {
		R float64 `json:"r"`
		I string  `json:"i"`
	}{score, id})
	return base64.StdEncoding.EncodeToString(b)
}

type idempotencyRecord struct {
	status int
	body   []byte
}

func (m *MemoryStore) LoadIdempotency(_ context.Context, key string) (int, []byte, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, ok := m.idempotency[key]
	if !ok {
		return 0, nil, false, nil
	}
	return rec.status, rec.body, true, nil
}

// SaveIdempotency is first-writer-wins: a concurrent duplicate cannot
// clobber the stored replay.
func (m *MemoryStore) SaveIdempotency(_ context.Context, key string, status int, body []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.idempotency[key]; exists {
		return nil
	}
	m.idempotency[key] = idempotencyRecord{status: status, body: body}
	return nil
}
