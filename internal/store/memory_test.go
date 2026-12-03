package store

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/weftplane/weftplane-registry/internal/spec"
)

func testCtx() context.Context { return context.Background() }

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
		Verification: &Verification{CosignStatus: CosignVerified, ProvenanceStatus: ProvenanceAbsent},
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
