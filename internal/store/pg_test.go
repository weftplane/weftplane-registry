package store

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/weftplane/weftplane-registry/internal/spec"
)

// newPG returns a PGStore against REGISTRY_TEST_DSN with the §4 schema
// applied and all rows cleared. Skipped without the env: `go test` must
// pass standalone (no T0 dependency).
func newPG(t *testing.T) *PGStore {
	t.Helper()
	dsn := os.Getenv("REGISTRY_TEST_DSN")
	if dsn == "" {
		t.Skip("REGISTRY_TEST_DSN not set")
	}
	ctx := context.Background()
	s, err := NewPGStore(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	schemas, err := filepath.Glob(filepath.Join("..", "..", "migrations", "*.sql"))
	if err != nil {
		t.Fatal(err)
	}
	for _, schema := range schemas {
		raw, err := os.ReadFile(schema)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.pool.Exec(ctx, string(raw)); err != nil {
			t.Fatal(err)
		}
	}
	for _, tbl := range []string{
		"registry_audit", "publish_usage", "publish_quotas", "publish_sessions", "tombstones",
		"referrals", "scan_history", "verifications", "curation_history", "curations",
		"share_grants", "artifact_labels", "tags_channels", "idempotency",
	} {
		if _, err := s.pool.Exec(ctx, "DELETE FROM registry."+tbl); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.pool.Exec(ctx, "UPDATE registry.artifacts SET latest_version_id = NULL"); err != nil {
		t.Fatal(err)
	}
	for _, tbl := range []string{"artifact_versions", "artifacts", "workspace_backends"} {
		if _, err := s.pool.Exec(ctx, "DELETE FROM registry."+tbl); err != nil {
			t.Fatal(err)
		}
	}
	return s
}

const (
	pgWSA = "11111111-1111-4111-8111-111111111111"
	pgWSB = "22222222-2222-4222-8222-222222222222"
	pgDig = "sha256:" + "cd"
)

func pgSeed(t *testing.T, s *PGStore) {
	t.Helper()
	ctx := context.Background()
	for _, w := range []WorkspaceBackend{
		{WorkspaceID: pgWSA, DisplayName: "ws-a", BackendNS: "acme", BackendKind: "distribution"},
		{WorkspaceID: pgWSB, DisplayName: "ws-b", BackendNS: "acme", BackendKind: "distribution"},
	} {
		if err := s.UpsertWorkspace(ctx, w); err != nil {
			t.Fatal(err)
		}
	}
}

func pgCommit(t *testing.T, s *PGStore, ws, name, version, digest string, extra ...TagRow) (*Version, *CommitConflict, error) {
	t.Helper()
	tags := []TagRow{{Tag: spec.VersionTag(version), Kind: "version"}}
	tags = append(tags, extra...)
	return s.CommitVersion(context.Background(), &CommitInput{
		Artifact:     &Artifact{WorkspaceID: ws, Type: spec.TypeAgent, Name: name, Description: "pg test"},
		Version:      &Version{Version: version, Digest: digest, ManifestMT: spec.MediaTypeManifest, ConfigDigest: "sha256:" + strings.Repeat("ab", 32), SizeBytes: 10, LayerCount: 1, PublishedBy: "u1", PolicyState: PolicyClear},
		Tags:         tags,
		Verification: &Verification{CosignStatus: CosignVerified, ProvenanceStatus: ProvenanceAbsent},
	})
}

func TestPGCommitImmutability(t *testing.T) {
	s := newPG(t)
	pgSeed(t, s)
	v, conflict, err := pgCommit(t, s, pgWSA, "sre-assistant", "1.0.0", pgDig)
	if err != nil || conflict != nil {
		t.Fatalf("first commit: %v %v", err, conflict)
	}
	if v.ID == "" || v.ArtifactID == "" || v.PublishedAt.IsZero() {
		t.Fatal("version not populated")
	}
	_, conflict, err = pgCommit(t, s, pgWSA, "sre-assistant", "1.0.0", "sha256:ff")
	if err != nil || conflict == nil || conflict.ExistingDigest != pgDig {
		t.Fatalf("republish = %v %v, want conflict on %s", err, conflict, pgDig)
	}
}

func TestPGCommitRaceSingleWinner(t *testing.T) {
	s := newPG(t)
	pgSeed(t, s)
	const goroutines = 12
	var wg sync.WaitGroup
	winners := make([]*Version, goroutines)
	conflicts := make([]*CommitConflict, goroutines)
	for i := 0; i < goroutines; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			d := pgDig
			if i != 0 {
				d = "sha256:" + strings.Repeat("e", 64)
			}
			winners[i], conflicts[i], _ = pgCommit(t, s, pgWSA, "raced", "1.0.0", d)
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
	for _, c := range conflicts {
		if c == nil {
			continue
		}
		conflicted++
		if c.ExistingDigest != winnerDigest {
			t.Errorf("loser saw %q, want winner digest %q", c.ExistingDigest, winnerDigest)
		}
	}
	if won != 1 || conflicted != goroutines-1 {
		t.Errorf("won=%d conflicted=%d, want 1/%d", won, conflicted, goroutines-1)
	}
}

func TestPGVisibilityAndTombstone(t *testing.T) {
	s := newPG(t)
	pgSeed(t, s)
	ctx := context.Background()
	v, _, err := pgCommit(t, s, pgWSA, "private-thing", "1.0.0", pgDig)
	if err != nil {
		t.Fatal(err)
	}
	a, err := s.GetArtifactByID(ctx, Viewer{WorkspaceID: pgWSA, Role: RoleAdmin}, v.ArtifactID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetArtifactByID(ctx, Viewer{WorkspaceID: pgWSB, Role: RoleViewer}, a.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("cross-ws read = %v, want ErrNotFound", err)
	}
	if _, _, _, err := s.Resolve(ctx, Viewer{WorkspaceID: pgWSB, Role: RoleDeployer}, spec.TypeAgent, "private-thing", RefSelector{Version: "1.0.0"}); !errors.Is(err, ErrNotFound) {
		t.Errorf("cross-ws resolve = %v, want ErrNotFound", err)
	}

	if err := s.CreateGrant(ctx, Viewer{WorkspaceID: pgWSA, Role: RoleApprover}, &ShareGrant{ArtifactID: a.ID, GrantedToWorkspace: pgWSB, Scope: ScopeRead}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetArtifactByID(ctx, Viewer{WorkspaceID: pgWSB, Role: RoleViewer}, a.ID); err != nil {
		t.Errorf("granted read denied: %v", err)
	}
	if _, _, _, err := s.Resolve(ctx, Viewer{WorkspaceID: pgWSB, Role: RoleDeployer}, spec.TypeAgent, "private-thing", RefSelector{Version: "1.0.0"}); !errors.Is(err, ErrNotFound) {
		t.Errorf("read grant allowed deploy-resolve: %v", err)
	}
	grants, err := s.ListGrants(ctx, Viewer{WorkspaceID: pgWSA, Role: RoleAdmin}, a.ID)
	if err != nil || len(grants) != 1 {
		t.Fatalf("grants = %v (%d)", err, len(grants))
	}
	if err := s.RevokeGrant(ctx, Viewer{WorkspaceID: pgWSA, Role: RoleApprover}, grants[0].ID, "approver"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetArtifactByID(ctx, Viewer{WorkspaceID: pgWSB, Role: RoleViewer}, a.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("post-revoke read = %v, want ErrNotFound", err)
	}

	if err := s.CreateTombstone(ctx, Viewer{WorkspaceID: pgWSA, Role: RoleAdmin}, &Tombstone{ArtifactID: a.ID, VersionID: v.ID, Reason: "security", Detail: "CVE-1", TombstonedBy: "admin"}, "admin"); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := s.Resolve(ctx, Viewer{WorkspaceID: pgWSA, Role: RoleDeployer}, spec.TypeAgent, "private-thing", RefSelector{Version: "1.0.0"}); err == nil {
		t.Fatal("resolve of tombstoned succeeded")
	} else {
		tErr, ok := err.(*TombstoneError)
		if !ok || tErr.Reason != "security" {
			t.Fatalf("resolve err = %v, want *TombstoneError", err)
		}
	}
	if _, _, err := s.ListVersions(ctx, Viewer{WorkspaceID: pgWSA, Role: RoleAdmin}, a.ID, 10, ""); err != nil {
		t.Fatalf("list versions: %v", err)
	}
}

// Regression: two publishes to the same channel must resolve to the NEWEST
// digest, with moved_at stamped on the superseded binding. The Resolve
// channel leg previously had no ORDER BY, so QueryRow returned an arbitrary
// (in practice oldest) row.
func TestPGChannelNewestWins(t *testing.T) {
	s := newPG(t)
	pgSeed(t, s)
	ctx := context.Background()
	v1, _, err := pgCommit(t, s, pgWSA, "chan-move", "1.0.0", pgDig, TagRow{Tag: spec.ChannelTag("stable"), Kind: "channel"})
	if err != nil {
		t.Fatal(err)
	}
	v2, _, err := pgCommit(t, s, pgWSA, "chan-move", "2.0.0", "sha256:"+"ee", TagRow{Tag: spec.ChannelTag("stable"), Kind: "channel"})
	if err != nil {
		t.Fatal(err)
	}
	ver, _, _, err := s.Resolve(ctx, Viewer{WorkspaceID: pgWSA, Role: RoleDeployer}, spec.TypeAgent, "chan-move", RefSelector{Channel: "stable"})
	if err != nil {
		t.Fatal(err)
	}
	if ver.Digest != v2.Digest {
		t.Fatalf("channel resolve = %s, want newest %s", ver.Digest, v2.Digest)
	}
	for vid, want := range map[string]bool{v1.ID: true, v2.ID: false} {
		rows, err := s.GetTags(ctx, Viewer{WorkspaceID: pgWSA, Role: RoleAdmin}, vid)
		if err != nil {
			t.Fatal(err)
		}
		for _, tr := range rows {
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

func TestPGChannelScopedToArtifact(t *testing.T) {
	s := newPG(t)
	pgSeed(t, s)
	ctx := context.Background()
	if _, _, err := pgCommit(t, s, pgWSA, "chan-a", "1.0.0", pgDig, TagRow{Tag: spec.ChannelTag("stable"), Kind: "channel"}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := pgCommit(t, s, pgWSA, "chan-b", "1.0.0", "sha256:"+"dd", TagRow{Tag: spec.ChannelTag("stable"), Kind: "channel"}); err != nil {
		t.Fatal(err)
	}
	v, a, resolvedAt, err := s.Resolve(ctx, Viewer{WorkspaceID: pgWSA, Role: RoleDeployer}, spec.TypeAgent, "chan-b", RefSelector{Channel: "stable"})
	if err != nil {
		t.Fatal(err)
	}
	if a.Name != "chan-b" {
		t.Fatalf("channel resolve returned %s, want chan-b", a.Name)
	}
	if v.Digest != "sha256:"+"dd" {
		t.Fatalf("digest = %s", v.Digest)
	}
	if resolvedAt.IsZero() {
		t.Fatal("channel resolve returned zero resolvedAt")
	}
}

func TestPGCurationPreconditions(t *testing.T) {
	s := newPG(t)
	pgSeed(t, s)
	ctx := context.Background()
	v, _, err := pgCommit(t, s, pgWSA, "curated", "1.0.0", pgDig)
	if err != nil {
		t.Fatal(err)
	}
	admin := Viewer{WorkspaceID: pgWSA, Role: RoleAdmin}
	app := Viewer{WorkspaceID: pgWSA, Role: RoleApprover}
	pub := Viewer{WorkspaceID: pgWSA, Role: RolePublisher}

	if _, err := s.TransitionCuration(ctx, pub, v.ArtifactID, CurationVerified, "pub", ""); !errors.Is(err, ErrForbidden) {
		t.Errorf("community->verified by publisher = %v", err)
	}
	if _, err := s.TransitionCuration(ctx, admin, v.ArtifactID, CurationFeatured, "admin", ""); !errors.Is(err, ErrIllegalState) {
		t.Errorf("community->featured must be graph-illegal: %v", err)
	}
	if _, err := s.TransitionCuration(ctx, app, v.ArtifactID, CurationReviewed, "app", ""); !errors.Is(err, ErrForbidden) {
		t.Errorf("approver requesting reviewed = %v", err)
	}
	if _, err := s.TransitionCuration(ctx, pub, v.ArtifactID, CurationReviewed, "pub", ""); err != nil {
		t.Fatalf("community->reviewed: %v", err)
	}
	if err := s.SetPolicyState(ctx, v.ID, PolicyPending, "core"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.TransitionCuration(ctx, app, v.ArtifactID, CurationVerified, "app", ""); !errors.Is(err, ErrPolicyPending) {
		t.Fatalf("pending policy = %v, want ErrPolicyPending", err)
	}
	if err := s.SetPolicyState(ctx, v.ID, PolicyClear, "core"); err != nil {
		t.Fatal(err)
	}
	if err := s.UpsertVerification(ctx, &Verification{VersionID: v.ID, CosignStatus: CosignVerified, ProvenanceStatus: ProvenanceAbsent}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.TransitionCuration(ctx, app, v.ArtifactID, CurationVerified, "app", ""); !errors.Is(err, ErrPrecondition) {
		t.Fatalf("verified with missing scan = %v, want ErrPrecondition", err)
	}
	if err := s.UpsertVerification(ctx, &Verification{VersionID: v.ID, CosignStatus: CosignUntrusted, ProvenanceStatus: ProvenanceAbsent}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.TransitionCuration(ctx, app, v.ArtifactID, CurationVerified, "app", ""); !errors.Is(err, ErrPrecondition) {
		t.Fatalf("verified with untrusted cosign = %v, want ErrPrecondition", err)
	}
	if err := s.UpsertVerification(ctx, &Verification{VersionID: v.ID, CosignStatus: CosignVerified, ProvenanceStatus: ProvenanceAbsent, ScanSummary: []byte(`{"scanned_at":"2020-01-01T00:00:00Z"}`)}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.TransitionCuration(ctx, app, v.ArtifactID, CurationVerified, "app", ""); !errors.Is(err, ErrPrecondition) {
		t.Fatalf("stale scan = %v, want ErrPrecondition", err)
	}
	freshScan := []byte(`{"scanned_at":"` + time.Now().UTC().Format(time.RFC3339) + `"}`)
	if err := s.UpsertVerification(ctx, &Verification{VersionID: v.ID, CosignStatus: CosignVerified, ProvenanceStatus: ProvenanceAbsent, ScanSummary: freshScan}); err != nil {
		t.Fatal(err)
	}
	if err := s.UpsertVerification(ctx, &Verification{VersionID: v.ID, CosignStatus: CosignVerified, ProvenanceStatus: ProvenanceAbsent, ScanSummary: freshScan}); err != nil {
		t.Fatal(err)
	}
	var scanRows int
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM registry.scan_history`).Scan(&scanRows); err != nil {
		t.Fatal(err)
	}
	if scanRows != 2 {
		t.Fatalf("scan_history rows = %d, want 2 (stale + idempotent fresh)", scanRows)
	}
	if _, err := s.TransitionCuration(ctx, app, v.ArtifactID, CurationVerified, "app", ""); err != nil {
		t.Fatalf("reviewed->verified: %v", err)
	}
	if _, err := s.TransitionCuration(ctx, admin, v.ArtifactID, CurationFeatured, "admin", ""); err != nil {
		t.Fatalf("verified->featured: %v", err)
	}
	hist, err := s.GetCurationHistory(ctx, admin, v.ArtifactID)
	if err != nil || len(hist) != 3 {
		t.Fatalf("history = %v (%d)", err, len(hist))
	}
}

func TestPGSearchAndQuotas(t *testing.T) {
	s := newPG(t)
	pgSeed(t, s)
	ctx := context.Background()
	if _, _, err := pgCommit(t, s, pgWSA, "sre-assistant", "1.0.0", pgDig, TagRow{Tag: spec.ChannelTag("stable"), Kind: "channel"}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := pgCommit(t, s, pgWSB, "sre-assistant", "1.0.0", pgDig); err != nil {
		t.Fatal(err)
	}
	res, err := s.Search(ctx, Viewer{WorkspaceID: pgWSA, Role: RoleViewer}, SearchQuery{Q: "sre", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Items) != 1 || res.Items[0].Artifact.Name != "sre-assistant" || res.Items[0].Score != 2 {
		t.Fatalf("search = %+v", res.Items)
	}
	if _, err := s.Search(ctx, Viewer{WorkspaceID: pgWSA, Role: RoleViewer}, SearchQuery{Cursor: "tampered!"}); !errors.Is(err, ErrIllegalState) {
		t.Errorf("tampered cursor = %v", err)
	}
	q, err := s.GetQuotas(ctx, pgWSA)
	if err != nil || q.MaxOpenSessions != 5 || q.PublishesPerHour != 60 {
		t.Fatalf("quotas = %+v %v", q, err)
	}
	if n, err := s.BumpPublishUsage(ctx, pgWSA, time.Now().UTC().Truncate(time.Hour)); err != nil || n != 1 {
		t.Fatalf("bump = %d %v", n, err)
	}
	if n, _ := s.CountPublishes(ctx, pgWSA, time.Now().UTC().Truncate(time.Hour)); n != 1 {
		t.Errorf("count = %d", n)
	}
}

func TestPGSessionLifecycle(t *testing.T) {
	s := newPG(t)
	pgSeed(t, s)
	ctx := context.Background()
	sess := &PublishSession{
		ID: NewUUID(), WorkspaceID: pgWSA, ArtifactKey: "agent/thing", Version: "1.0.0",
		State: SessionValidating, SpecDigest: "sha256:ab", ValidationReport: []byte(`{}`),
		RequestedBy: "user:u1", ExpiresAt: time.Now().Add(30 * time.Minute),
	}
	if err := s.CreateSession(ctx, sess); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetSession(ctx, sess.ID)
	if err != nil || got.State != SessionValidating || got.WorkspaceID != pgWSA {
		t.Fatalf("get = %+v %v", got, err)
	}
	got.State = SessionValidated
	got.ManifestDigest = "sha256:cd"
	if err := s.UpdateSession(ctx, got); err != nil {
		t.Fatal(err)
	}
	got, _ = s.GetSession(ctx, sess.ID)
	if got.State != SessionValidated || got.ManifestDigest != "sha256:cd" {
		t.Fatal("update lost")
	}
	if _, err := s.GetSession(ctx, "99999999-9999-4999-8999-999999999999"); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing session = %v", err)
	}
}

// Regression: every verCols-scanned path must scan exactly the selected
// column count against a live schema. scanVer once delegated to scanVerAt
// (12 destinations), so resolve-by-version, resolve-by-digest, and
// GetVersion 500'd on a pgx scan mismatch — a runtime-only error CI (no
// postgres) cannot see. Pins all four shapes together.
func TestPGResolveScanShapes(t *testing.T) {
	s := newPG(t)
	pgSeed(t, s)
	ctx := context.Background()
	viewer := Viewer{WorkspaceID: pgWSA, Role: RoleViewer}
	dig := func(s string) string { return "sha256:" + strings.Repeat(s, 32) }

	v1, _, err := pgCommit(t, s, pgWSA, "scan-shape", "1.0.0", dig("aa"))
	if err != nil {
		t.Fatal(err)
	}
	v2, _, err := pgCommit(t, s, pgWSA, "scan-shape", "2.0.0", dig("bb"), TagRow{Tag: spec.ChannelTag("stable"), Kind: "channel"})
	if err != nil {
		t.Fatal(err)
	}

	ver, _, _, err := s.Resolve(ctx, viewer, spec.TypeAgent, "scan-shape", RefSelector{Version: "1.0.0"})
	if err != nil {
		t.Fatal("resolve by version: ", err)
	}
	if ver.ID != v1.ID {
		t.Fatalf("resolve by version = %s, want %s", ver.ID, v1.ID)
	}

	ver, _, _, err = s.Resolve(ctx, viewer, spec.TypeAgent, "scan-shape", RefSelector{Digest: v2.Digest})
	if err != nil {
		t.Fatal("resolve by digest: ", err)
	}
	if ver.ID != v2.ID {
		t.Fatalf("resolve by digest = %s, want %s", ver.ID, v2.ID)
	}

	ver, err = s.GetVersion(ctx, viewer, v1.ArtifactID, "2.0.0")
	if err != nil {
		t.Fatal("GetVersion: ", err)
	}
	if ver.ID != v2.ID {
		t.Fatalf("GetVersion = %s, want %s", ver.ID, v2.ID)
	}

	if ver, _, err := s.GetVersionByID(ctx, viewer, v2.ID); err != nil || ver.ID != v2.ID {
		t.Fatalf("GetVersionByID = %s, %v", ver.ID, err)
	}

	// The channel leg scans verCols plus the binding time (12 columns).
	ver, _, at, err := s.Resolve(ctx, viewer, spec.TypeAgent, "scan-shape", RefSelector{Channel: "stable"})
	if err != nil {
		t.Fatal("resolve by channel: ", err)
	}
	if ver.ID != v2.ID || at.IsZero() {
		t.Fatalf("channel resolve = %s at %v, want %s bound", ver.ID, at, v2.ID)
	}
}
