package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/weftplane/weftplane-registry/internal/spec"
)

func testCtx() context.Context { return context.Background() }

func freshScanSummary() []byte {
	b, _ := json.Marshal(map[string]any{"scanned_at": time.Now().UTC(), "status": "ok"})
	return b
}

func seed(t *testing.T) *MemoryStore {
	t.Helper()
	m := NewMemoryStore()
	ctx := testCtx()
	for _, ws := range []string{"ws-a", "ws-b"} {
		if err := m.UpsertWorkspace(ctx, WorkspaceBackend{WorkspaceID: ws, DisplayName: ws, BackendNS: "acme", BackendKind: "distribution"}); err != nil {
			t.Fatal(err)
		}
	}
	return m
}

func commit(t *testing.T, m *MemoryStore, ws, name, version, digest string) (*Version, *CommitConflict, error) {
	t.Helper()
	return m.CommitVersion(testCtx(), &CommitInput{
		Artifact:     &Artifact{WorkspaceID: ws, Type: spec.TypeAgent, Name: name, Description: "d"},
		Version:      &Version{Version: version, Digest: digest, ManifestMT: spec.ConfigMediaType(spec.TypeAgent), ConfigDigest: "sha256:" + strings.Repeat("ab", 32), SizeBytes: 10, LayerCount: 1, PublishedBy: "u1", PolicyState: PolicyClear},
		Tags:         []TagRow{{Tag: spec.VersionTag(version), Kind: "version"}},
		Verification: &Verification{CosignStatus: CosignVerified, ProvenanceStatus: ProvenanceAbsent, ScanSummary: freshScanSummary()},
	})
}

const (
	dig1 = "sha256:" + "11"
	dig2 = "sha256:" + "22"
)

// Regression: mirrors TestPGChannelNewestWins — a re-publish to the same
// channel rebinds the channel to the newest version and stamps the loser.
func TestChannelResolveNewestWins(t *testing.T) {
	m := seed(t)
	ctx := testCtx()
	com := func(version, digest string) *Version {
		v, conflict, err := m.CommitVersion(ctx, &CommitInput{
			Artifact:     &Artifact{WorkspaceID: "ws-a", Type: spec.TypeAgent, Name: "chan-move", Description: "d"},
			Version:      &Version{Version: version, Digest: digest, ManifestMT: spec.ConfigMediaType(spec.TypeAgent), ConfigDigest: "sha256:" + strings.Repeat("ab", 32), SizeBytes: 10, LayerCount: 1, PublishedBy: "u1", PolicyState: PolicyClear},
			Tags:         []TagRow{{Tag: spec.VersionTag(version), Kind: "version"}, {Tag: spec.ChannelTag("stable"), Kind: "channel"}},
			Verification: &Verification{CosignStatus: CosignVerified, ProvenanceStatus: ProvenanceAbsent},
		})
		if err != nil || conflict != nil {
			t.Fatalf("commit %s: %v %v", version, err, conflict)
		}
		return v
	}
	v1 := com("1.0.0", dig1)
	v2 := com("2.0.0", dig2)

	ver, _, resolvedAt, err := m.Resolve(ctx, Viewer{WorkspaceID: "ws-a", Role: RoleDeployer}, spec.TypeAgent, "chan-move", RefSelector{Channel: "stable"})
	if err != nil {
		t.Fatal(err)
	}
	if ver.Digest != dig2 {
		t.Fatalf("channel resolve = %s, want newest %s", ver.Digest, dig2)
	}
	if resolvedAt.IsZero() {
		t.Fatal("channel resolve returned zero resolvedAt")
	}
	for vid, want := range map[string]bool{v1.ID: true, v2.ID: false} {
		for _, tr := range m.tags[vid] {
			if tr.Kind != "channel" || tr.Tag != spec.ChannelTag("stable") {
				continue
			}
			if want && tr.MovedAt == nil {
				t.Fatalf("superseded binding on %s has no moved_at", vid)
			}
			if !want && tr.MovedAt != nil {
				t.Fatalf("fresh binding on %s must not carry moved_at", vid)
			}
		}
	}
}

func TestCommitVersionImmutability(t *testing.T) {
	m := seed(t)
	v, conflict, err := commit(t, m, "ws-a", "sre-assistant", "1.0.0", dig1)
	if err != nil || conflict != nil {
		t.Fatalf("first commit: %v %v", err, conflict)
	}
	if v.ID == "" || v.ArtifactID == "" {
		t.Fatal("version not populated")
	}
	_, conflict, err = commit(t, m, "ws-a", "sre-assistant", "1.0.0", dig2)
	if err != nil || conflict == nil || conflict.ExistingDigest != dig1 {
		t.Fatalf("republish should conflict with existing digest: %v %v", err, conflict)
	}
}

func TestCommitVersionRaceSingleWinner(t *testing.T) {
	m := seed(t)
	const goroutines = 50
	var wg sync.WaitGroup
	winners := make([]*Version, goroutines)
	conflicts := make([]*CommitConflict, goroutines)
	for i := 0; i < goroutines; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			d := dig1
			if i != 0 {
				d = dig2
			}
			winners[i], conflicts[i], _ = commit(t, m, "ws-a", "raced", "1.0.0", d)
		}(i)
	}
	wg.Wait()
	won, conflicted := 0, 0
	winnerDigest := ""
	for i := range winners {
		if winners[i] != nil {
			won++
			winnerDigest = winners[i].Digest
		}
	}
	for i := range conflicts {
		if conflicts[i] != nil {
			conflicted++
			if conflicts[i].ExistingDigest != winnerDigest {
				t.Errorf("loser saw digest %q, want winner digest %q", conflicts[i].ExistingDigest, winnerDigest)
			}
		}
	}
	if won != 1 || conflicted != goroutines-1 {
		t.Errorf("won=%d conflicted=%d, want 1/%d", won, conflicted, goroutines-1)
	}
}

func TestVisibilityMatrix(t *testing.T) {
	m := seed(t)
	ctx := testCtx()
	_, _, _ = commit(t, m, "ws-a", "private-thing", "1.0.0", dig1)
	a, err := m.GetArtifactByRef(ctx, Viewer{WorkspaceID: "ws-a", Role: RoleAdmin}, ArtifactRef{"ws-a", spec.TypeAgent, "private-thing"})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := m.GetArtifactByID(ctx, Viewer{WorkspaceID: "ws-a", Role: RoleViewer}, a.ID); err != nil {
		t.Errorf("own workspace read denied: %v", err)
	}
	if _, err := m.GetArtifactByID(ctx, Viewer{WorkspaceID: "ws-b", Role: RoleViewer}, a.ID); err != ErrNotFound {
		t.Errorf("cross-workspace read = %v, want ErrNotFound (byte-identical 404)", err)
	}
	if _, err := m.GetArtifactByID(ctx, Viewer{}, a.ID); err != ErrNotFound {
		t.Errorf("context-less read = %v, want ErrNotFound", err)
	}

	// Read grant opens read but not deploy-resolve.
	if err := m.CreateGrant(ctx, Viewer{WorkspaceID: "ws-a", Role: RoleApprover}, &ShareGrant{ArtifactID: a.ID, GrantedToWorkspace: "ws-b", Scope: ScopeRead}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.GetArtifactByID(ctx, Viewer{WorkspaceID: "ws-b", Role: RoleViewer}, a.ID); err != nil {
		t.Errorf("granted read denied: %v", err)
	}
	if _, _, _, err := m.Resolve(ctx, Viewer{WorkspaceID: "ws-b", Role: RoleDeployer}, spec.TypeAgent, "private-thing", RefSelector{Version: "1.0.0"}); err != ErrNotFound {
		t.Errorf("read grant allowed deploy-resolve, want ErrNotFound: %v", err)
	}

	// Deploy grant allows resolve-for-deploy; revoke is immediate.
	grants, _ := m.ListGrants(ctx, Viewer{WorkspaceID: "ws-a", Role: RoleAdmin}, a.ID)
	if err := m.RevokeGrant(ctx, Viewer{WorkspaceID: "ws-a", Role: RoleApprover}, grants[0].ID, "approver"); err != nil {
		t.Fatal(err)
	}
	if err := m.CreateGrant(ctx, Viewer{WorkspaceID: "ws-a", Role: RoleApprover}, &ShareGrant{ArtifactID: a.ID, GrantedToWorkspace: "ws-b", Scope: ScopeDeploy}); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := m.Resolve(ctx, Viewer{WorkspaceID: "ws-b", Role: RoleDeployer}, spec.TypeAgent, "private-thing", RefSelector{Version: "1.0.0"}); err != nil {
		t.Errorf("deploy-granted resolve denied: %v", err)
	}
	grants, _ = m.ListGrants(ctx, Viewer{WorkspaceID: "ws-a", Role: RoleAdmin}, a.ID)
	if err := m.RevokeGrant(ctx, Viewer{WorkspaceID: "ws-a", Role: RoleApprover}, grants[1].ID, "approver"); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := m.Resolve(ctx, Viewer{WorkspaceID: "ws-b", Role: RoleDeployer}, spec.TypeAgent, "private-thing", RefSelector{Version: "1.0.0"}); err != ErrNotFound {
		t.Errorf("resolve after revoke = %v, want ErrNotFound", err)
	}
}

func TestReferralResolutionScopedToWorkspace(t *testing.T) {
	m := seed(t)
	ctx := testCtx()
	_, _, _ = commit(t, m, "ws-a", "github-tools", "2.1.0", dig1)
	_, _, _ = commit(t, m, "ws-b", "github-tools", "9.9.9", dig2)

	// ws-a publisher resolves against ws-a only.
	v, d, status, detail := m.ResolveReferral(ctx, "ws-a", spec.TypeAgent, "github-tools", "2.1.0", "")
	if status != spec.StatusResolved || v != "2.1.0" || d != dig1 {
		t.Fatalf("resolve = %s %s %s %s", v, d, status, detail)
	}
	// Same name in ws-b never satisfies ws-a.
	_, _, status, _ = m.ResolveReferral(ctx, "ws-a", spec.TypeAgent, "github-tools", "9.9.9", "")
	if status != spec.StatusMissingVersion {
		t.Errorf("status = %s, want missing-version", status)
	}
	_, _, status, _ = m.ResolveReferral(ctx, "ws-a", spec.TypeAgent, "github-tools", "", dig2)
	if status != spec.StatusMissing {
		t.Errorf("digest-only cross-ws status = %s, want missing", status)
	}
	// Digest mismatch fails closed.
	_, _, status, detail = m.ResolveReferral(ctx, "ws-a", spec.TypeAgent, "github-tools", "2.1.0", dig2)
	if status != spec.StatusDigestMismatch || detail == "" {
		t.Errorf("digest mismatch: %s %q", status, detail)
	}
}

func TestCurationLadder(t *testing.T) {
	m := seed(t)
	ctx := testCtx()
	v, _, _ := commit(t, m, "ws-a", "curated-thing", "1.0.0", dig1)

	pub := Viewer{WorkspaceID: "ws-a", Role: RolePublisher}
	app := Viewer{WorkspaceID: "ws-a", Role: RoleApprover}
	admin := Viewer{WorkspaceID: "ws-a", Role: RoleAdmin}
	foreignPub := Viewer{WorkspaceID: "ws-b", Role: RolePublisher}

	if _, err := m.TransitionCuration(ctx, pub, v.ArtifactID, CurationVerified, "pub", ""); !errors.Is(err, ErrForbidden) {
		t.Errorf("community->verified must be forbidden: %v", err)
	}
	if _, err := m.TransitionCuration(ctx, admin, v.ArtifactID, CurationVerified, "admin", ""); !errors.Is(err, ErrIllegalState) {
		t.Errorf("community->verified is graph-illegal even for admin: %v", err)
	}
	if _, err := m.TransitionCuration(ctx, foreignPub, v.ArtifactID, CurationReviewed, "pub", ""); !errors.Is(err, ErrForbidden) {
		t.Errorf("publisher outside owning workspace must be forbidden: %v", err)
	}
	if _, err := m.TransitionCuration(ctx, pub, v.ArtifactID, CurationReviewed, "pub", "looks good"); err != nil {
		t.Fatalf("community->reviewed: %v", err)
	}
	if _, err := m.TransitionCuration(ctx, app, v.ArtifactID, CurationFeatured, "app", ""); !errors.Is(err, ErrForbidden) {
		t.Errorf("approver requesting featured must be forbidden before graph check: %v", err)
	}
	if _, err := m.TransitionCuration(ctx, admin, v.ArtifactID, CurationFeatured, "admin", ""); !errors.Is(err, ErrIllegalState) {
		t.Errorf("reviewed->featured must be illegal: %v", err)
	}
	if _, err := m.TransitionCuration(ctx, app, v.ArtifactID, CurationVerified, "app", "signed+scanned"); err != nil {
		t.Fatalf("reviewed->verified: %v", err)
	}
	if _, err := m.TransitionCuration(ctx, admin, v.ArtifactID, CurationFeatured, "admin", ""); err != nil {
		t.Fatalf("verified->featured: %v", err)
	}
	if _, err := m.TransitionCuration(ctx, admin, v.ArtifactID, CurationDeprecated, "admin", "bad"); err != nil {
		t.Fatalf("featured->deprecated: %v", err)
	}
	if _, err := m.TransitionCuration(ctx, app, v.ArtifactID, CurationVerified, "app", "re-verified"); err != nil {
		t.Fatalf("deprecated->verified (reviewer action): %v", err)
	}
	hist, err := m.GetCurationHistory(ctx, admin, v.ArtifactID)
	if err != nil || len(hist) != 5 {
		t.Fatalf("history = %v (%d entries)", err, len(hist))
	}
}

func TestCurationScanGateRequiresFreshScan(t *testing.T) {
	stale := func() []byte {
		b, _ := json.Marshal(map[string]any{"scanned_at": time.Now().Add(-8 * 24 * time.Hour)})
		return b
	}()
	future := func() []byte {
		b, _ := json.Marshal(map[string]any{"scanned_at": time.Now().Add(10 * time.Minute)})
		return b
	}()
	cases := []struct {
		name    string
		summary []byte
		want    string
	}{
		{"missing", nil, "scan result missing"},
		{"malformed", []byte(`{not-json`), "scan result unparseable"},
		{"missing_scanned_at", []byte(`{"status":"ok"}`), "missing scanned_at"},
		{"stale", stale, "older than policy max age"},
		{"future", future, "scanned_at is in the future"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := seed(t)
			ctx := testCtx()
			v, conflict, err := m.CommitVersion(ctx, &CommitInput{
				Artifact:     &Artifact{WorkspaceID: "ws-a", Type: spec.TypeAgent, Name: "gate-" + tc.name, Description: "d"},
				Version:      &Version{Version: "1.0.0", Digest: dig1, ManifestMT: spec.ConfigMediaType(spec.TypeAgent), ConfigDigest: "sha256:" + strings.Repeat("ab", 32), SizeBytes: 10, LayerCount: 1, PublishedBy: "u1", PolicyState: PolicyClear},
				Tags:         []TagRow{{Tag: spec.VersionTag("1.0.0"), Kind: "version"}},
				Verification: &Verification{CosignStatus: CosignVerified, ProvenanceStatus: ProvenanceAbsent, ScanSummary: tc.summary},
			})
			if err != nil || conflict != nil {
				t.Fatalf("commit: %v %v", err, conflict)
			}
			pub := Viewer{WorkspaceID: "ws-a", Role: RolePublisher}
			app := Viewer{WorkspaceID: "ws-a", Role: RoleApprover}
			if _, err := m.TransitionCuration(ctx, pub, v.ArtifactID, CurationReviewed, "pub", ""); err != nil {
				t.Fatalf("reviewed: %v", err)
			}
			_, err = m.TransitionCuration(ctx, app, v.ArtifactID, CurationVerified, "app", "")
			if !errors.Is(err, ErrPrecondition) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("verified = %v, want ErrPrecondition containing %q", err, tc.want)
			}
		})
	}
}

func TestFeaturedRequiresFreshScan(t *testing.T) {
	m := seed(t)
	ctx := testCtx()
	v, _, err := commit(t, m, "ws-a", "featured-gate", "1.0.0", dig1)
	if err != nil {
		t.Fatal(err)
	}
	pub := Viewer{WorkspaceID: "ws-a", Role: RolePublisher}
	app := Viewer{WorkspaceID: "ws-a", Role: RoleApprover}
	admin := Viewer{WorkspaceID: "ws-a", Role: RoleAdmin}
	if _, err := m.TransitionCuration(ctx, pub, v.ArtifactID, CurationReviewed, "pub", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := m.TransitionCuration(ctx, app, v.ArtifactID, CurationVerified, "app", ""); err != nil {
		t.Fatalf("fresh scan should verify: %v", err)
	}
	stale, _ := json.Marshal(map[string]any{"scanned_at": time.Now().Add(-8 * 24 * time.Hour)})
	if err := m.UpsertVerification(ctx, &Verification{VersionID: v.ID, CosignStatus: CosignVerified, ProvenanceStatus: ProvenanceAbsent, ScanSummary: stale}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.TransitionCuration(ctx, admin, v.ArtifactID, CurationFeatured, "admin", ""); !errors.Is(err, ErrPrecondition) || !strings.Contains(err.Error(), "older than policy max age") {
		t.Fatalf("featured with stale scan = %v, want ErrPrecondition", err)
	}
}

func TestVerificationScanHistoryIdempotent(t *testing.T) {
	m := seed(t)
	ctx := testCtx()
	v, _, err := commit(t, m, "ws-a", "scan-history", "1.0.0", dig1)
	if err != nil {
		t.Fatal(err)
	}
	hist := m.ScanHistory(v.ID)
	if len(hist) != 1 {
		t.Fatalf("commit scan history = %d rows, want 1", len(hist))
	}
	ver, err := m.GetVerification(ctx, Viewer{WorkspaceID: "ws-a", Role: RoleViewer}, v.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.UpsertVerification(ctx, ver); err != nil {
		t.Fatal(err)
	}
	if len(m.ScanHistory(v.ID)) != 1 {
		t.Fatalf("identical scan replay appended history: %d", len(m.ScanHistory(v.ID)))
	}
	ver.ScanSummary = []byte(fmt.Sprintf(`{"scanned_at":%q,"status":"rescan"}`, time.Now().UTC().Format(time.RFC3339Nano)))
	if err := m.UpsertVerification(ctx, ver); err != nil {
		t.Fatal(err)
	}
	hist = m.ScanHistory(v.ID)
	if len(hist) != 2 || !strings.Contains(string(hist[1].ScanSummary), "rescan") {
		t.Fatalf("history after rescan = %+v", hist)
	}
}

func TestSweeperRetentionAndReconciliationQueries(t *testing.T) {
	m := seed(t)
	ctx := testCtx()
	now := time.Now().UTC()
	mk := func(id, state string, created, expires time.Time) {
		t.Helper()
		if err := m.CreateSession(ctx, &PublishSession{ID: id, WorkspaceID: "ws-a", ArtifactKey: "agent/a", Version: "1.0.0", State: state, CreatedAt: created, ExpiresAt: expires, ManifestDigest: dig1}); err != nil {
			t.Fatal(err)
		}
	}
	mk(NewUUID(), SessionValidating, now.Add(-2*time.Hour), now.Add(-time.Hour))
	mk(NewUUID(), SessionValidated, now.Add(-time.Hour), now.Add(time.Hour))
	mk(NewUUID(), SessionFailed, now.Add(-8*24*time.Hour), now.Add(-8*24*time.Hour))
	mk(NewUUID(), SessionExpired, now.Add(-8*24*time.Hour), now.Add(-8*24*time.Hour))
	mk(NewUUID(), SessionCommitted, now.Add(-time.Minute), now.Add(30*time.Minute))

	n, err := m.ExpireSessions(ctx, now)
	if err != nil || n != 1 {
		t.Fatalf("expire = %d %v, want 1", n, err)
	}
	res, err := m.PruneRetention(ctx, now)
	if err != nil || res.Sessions != 2 {
		t.Fatalf("retention = %+v %v, want 2 sessions", res, err)
	}
	committed, err := m.ListCommittedSessions(ctx, 10)
	if err != nil || len(committed) != 1 || committed[0].State != SessionCommitted {
		t.Fatalf("committed sessions = %+v %v", committed, err)
	}
	_, _ = m.BumpPublishUsage(ctx, "ws-a", now.Add(-72*time.Hour))
	_, _ = m.BumpPublishUsage(ctx, "ws-a", now.Add(-time.Hour))
	if res, _ = m.PruneRetention(ctx, now); res.UsageWindows != 1 {
		t.Fatalf("retention usage windows = %+v, want 1", res)
	}
}

func TestListStaleVerifications(t *testing.T) {
	m := seed(t)
	ctx := testCtx()
	fresh, _, _ := commit(t, m, "ws-a", "fresh-scan", "1.0.0", dig1)
	oldSummary, _ := json.Marshal(map[string]any{"scanned_at": time.Now().UTC().Add(-8 * 24 * time.Hour)})
	stale, _, _ := m.CommitVersion(ctx, &CommitInput{
		Artifact:     &Artifact{WorkspaceID: "ws-a", Type: spec.TypeAgent, Name: "stale-scan", Description: "d"},
		Version:      &Version{Version: "1.0.0", Digest: dig2, ManifestMT: spec.ConfigMediaType(spec.TypeAgent), ConfigDigest: "sha256:" + strings.Repeat("ab", 32), SizeBytes: 10, LayerCount: 1, PublishedBy: "u1", PolicyState: PolicyClear},
		Tags:         []TagRow{{Tag: spec.VersionTag("1.0.0"), Kind: "version"}},
		Verification: &Verification{CosignStatus: CosignVerified, ProvenanceStatus: ProvenanceAbsent, ScanSummary: oldSummary},
	})
	if stale == nil || fresh == nil {
		t.Fatal("commit failed")
	}
	targets, err := m.ListStaleVerifications(ctx, time.Now().UTC().Add(-7*24*time.Hour), 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(targets) != 1 || targets[0].VersionID != stale.ID {
		t.Fatalf("stale targets = %+v, want only %s", targets, stale.ID)
	}
}

func TestAuditHeadHash(t *testing.T) {
	m := seed(t)
	ctx := testCtx()
	h0, err := m.AuditHeadHash(ctx)
	if err != nil || len(h0) != 64 {
		t.Fatalf("empty hash = %q %v", h0, err)
	}
	_ = m.AppendAudit(ctx, &AuditEntry{Actor: "u1", Action: "publish", Subject: "x", Outcome: "ok"})
	h1, _ := m.AuditHeadHash(ctx)
	_ = m.AppendAudit(ctx, &AuditEntry{Actor: "u2", Action: "curate", Subject: "x", Outcome: "ok"})
	h2, _ := m.AuditHeadHash(ctx)
	if h1 == h0 || h2 == h1 || len(h2) != 64 {
		t.Fatalf("hashes did not chain: %q %q %q", h0, h1, h2)
	}
}

func TestTombstoneVisibility(t *testing.T) {
	m := seed(t)
	ctx := testCtx()
	v, _, _ := commit(t, m, "ws-a", "doomed", "1.0.0", dig1)
	admin := Viewer{WorkspaceID: "ws-a", Role: RoleAdmin}

	// Non-admin cannot tombstone.
	if err := m.CreateTombstone(ctx, Viewer{WorkspaceID: "ws-a", Role: RoleViewer}, &Tombstone{ArtifactID: v.ArtifactID, VersionID: v.ID, Reason: "security", Detail: "CVE"}, "x"); !errors.Is(err, ErrForbidden) {
		t.Errorf("non-admin tombstone = %v", err)
	}
	if err := m.CreateTombstone(ctx, admin, &Tombstone{ArtifactID: v.ArtifactID, VersionID: v.ID, Reason: "security", Detail: "CVE-1", TombstonedBy: "admin"}, "admin"); err != nil {
		t.Fatal(err)
	}

	// Entitled caller (would have seen it) gets the loud 410.
	_, _, _, err := m.Resolve(ctx, Viewer{WorkspaceID: "ws-a", Role: RoleDeployer}, spec.TypeAgent, "doomed", RefSelector{Version: "1.0.0"})
	tErr, ok := err.(*TombstoneError)
	if !ok || tErr.Reason != "security" {
		t.Fatalf("resolve tombstoned = %v, want *TombstoneError", err)
	}
	// Everyone else gets the byte-identical 404.
	if _, _, _, err := m.Resolve(ctx, Viewer{WorkspaceID: "ws-b", Role: RoleDeployer}, spec.TypeAgent, "doomed", RefSelector{Version: "1.0.0"}); err != ErrNotFound {
		t.Errorf("cross-ws resolve of tombstoned = %v, want ErrNotFound", err)
	}
}

func TestQuotaCounters(t *testing.T) {
	m := seed(t)
	ctx := testCtx()
	ws := time.Now().UTC().Truncate(time.Hour)
	n, err := m.BumpPublishUsage(ctx, "ws-a", ws)
	if err != nil || n != 1 {
		t.Fatalf("bump = %d %v", n, err)
	}
	if n, _ = m.CountPublishes(ctx, "ws-a", ws); n != 1 {
		t.Errorf("count = %d", n)
	}
	if n, _ = m.CountPublishes(ctx, "ws-b", ws); n != 0 {
		t.Errorf("cross-workspace leak: %d", n)
	}
}

func TestSearchScopingAndFacets(t *testing.T) {
	m := seed(t)
	ctx := testCtx()
	_, _, _ = commit(t, m, "ws-a", "sre-assistant", "1.0.0", dig1)
	_, _, _ = commit(t, m, "ws-b", "sre-assistant", "1.0.0", dig1)
	_, _, _ = commit(t, m, "ws-b", "shared-agent", "1.0.0", dig1)
	a, _ := m.GetArtifactByRef(ctx, Viewer{WorkspaceID: "ws-b", Role: RoleAdmin}, ArtifactRef{"ws-b", spec.TypeAgent, "shared-agent"})
	if _, err := m.TransitionCuration(ctx, Viewer{WorkspaceID: "ws-b", Role: RoleAdmin}, a.ID, CurationReviewed, "admin", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := m.TransitionCuration(ctx, Viewer{WorkspaceID: "ws-b", Role: RoleAdmin}, a.ID, CurationVerified, "admin", ""); err != nil {
		t.Fatal(err)
	}

	res, err := m.Search(ctx, Viewer{WorkspaceID: "ws-a", Role: RoleViewer}, SearchQuery{Q: "sre", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Items) != 1 {
		t.Fatalf("ws-a search saw %d items, want 1 (own only)", len(res.Items))
	}
	// Shared (verified) artifact is visible cross-workspace.
	res, err = m.Search(ctx, Viewer{WorkspaceID: "ws-a", Role: RoleViewer}, SearchQuery{Q: "agent", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Items) != 1 || res.Items[0].Artifact.Name != "shared-agent" {
		t.Fatalf("shared search = %+v", res.Items)
	}
	if res.Facets.Curations[CurationVerified] != 1 {
		t.Errorf("facets inconsistent: %+v", res.Facets)
	}
}

func TestSearchCursorTampering(t *testing.T) {
	m := seed(t)
	ctx := testCtx()
	_, _, _ = commit(t, m, "ws-a", "cursor-thing", "1.0.0", dig1)
	if _, err := m.Search(ctx, Viewer{WorkspaceID: "ws-a", Role: RoleViewer}, SearchQuery{Q: "", Cursor: "tampered!"}); err == nil {
		t.Error("tampered cursor accepted")
	}
}

func TestSessionLifecycle(t *testing.T) {
	m := seed(t)
	ctx := testCtx()
	s := &PublishSession{ID: NewUUID(), WorkspaceID: "ws-a", ArtifactKey: "agent/thing", Version: "1.0.0", State: SessionValidating, ExpiresAt: time.Now().Add(30 * time.Minute)}
	if err := m.CreateSession(ctx, s); err != nil {
		t.Fatal(err)
	}
	got, err := m.GetSession(ctx, s.ID)
	if err != nil || got.State != SessionValidating {
		t.Fatalf("get session: %v %v", got, err)
	}
	got.State = SessionValidated
	if err := m.UpdateSession(ctx, got); err != nil {
		t.Fatal(err)
	}
	got, _ = m.GetSession(ctx, s.ID)
	if got.State != SessionValidated {
		t.Fatal("update lost")
	}
}

func TestScanSummaryFutureSkewBoundary(t *testing.T) {
	now := time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC)
	mk := func(at time.Time) []byte {
		b, _ := json.Marshal(map[string]any{"scanned_at": at.Format(time.RFC3339)})
		return b
	}
	if err := CheckScanFresh(mk(now.Add(ScanClockSkew)), now, DefaultMaxScanAge); err != nil {
		t.Fatalf("scan at skew boundary rejected: %v", err)
	}
	if err := CheckScanFresh(mk(now.Add(ScanClockSkew+time.Second)), now, DefaultMaxScanAge); !errors.Is(err, ErrPrecondition) || !strings.Contains(err.Error(), "future") {
		t.Fatalf("scan beyond skew = %v, want future precondition error", err)
	}
	if _, err := ScanSummaryTime(mk(time.Now().UTC().Add(10 * time.Minute))); !errors.Is(err, ErrPrecondition) {
		t.Fatalf("ScanSummaryTime future = %v, want precondition error", err)
	}
}

func TestCheckScanFreshZeroNowUsesCurrentTime(t *testing.T) {
	old := []byte(`{"scanned_at":"2000-01-01T00:00:00Z"}`)
	if err := CheckScanFresh(old, time.Time{}, DefaultMaxScanAge); !errors.Is(err, ErrPrecondition) || !strings.Contains(err.Error(), "older") {
		t.Fatalf("zero-now stale scan = %v, want older precondition error", err)
	}
	if err := CheckScanFresh(freshScanSummary(), time.Time{}, DefaultMaxScanAge); err != nil {
		t.Fatalf("zero-now fresh scan rejected: %v", err)
	}
}
