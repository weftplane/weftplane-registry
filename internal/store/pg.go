package store

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/weftplane/weftplane-registry/internal/spec"
)

// PGStore is the Postgres-backed Store: the single-writer truth (S1),
// schema `registry` per design-registry.md §4.
type PGStore struct {
	pool *pgxpool.Pool

	cfgMu         sync.RWMutex
	maxScanAge    time.Duration
	defaultQuotas Quotas
}

func NewPGStore(ctx context.Context, dsn string) (*PGStore, error) {
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		// ParseConfig errors embed the full DSN (incl. any password); the
		// caller logs err, so return a static message instead.
		return nil, errors.New("postgres: invalid REGISTRY_DSN (check host/port/user format)")
	}
	cfg.MaxConns = 8
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, err
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, err
	}
	return &PGStore{pool: pool, maxScanAge: DefaultMaxScanAge, defaultQuotas: DefaultQuotas}, nil
}

// SetDefaultQuotas overrides the fallback workspace quotas.
func (s *PGStore) SetDefaultQuotas(q Quotas) {
	s.cfgMu.Lock()
	s.defaultQuotas = q
	s.cfgMu.Unlock()
}

// SetMaxScanAge overrides the scan freshness window.
func (s *PGStore) SetMaxScanAge(d time.Duration) {
	if d <= 0 {
		return
	}
	s.cfgMu.Lock()
	s.maxScanAge = d
	s.cfgMu.Unlock()
}

func (s *PGStore) scanAge() time.Duration {
	s.cfgMu.RLock()
	defer s.cfgMu.RUnlock()
	if s.maxScanAge <= 0 {
		return DefaultMaxScanAge
	}
	return s.maxScanAge
}

func (s *PGStore) quotas() Quotas {
	s.cfgMu.RLock()
	defer s.cfgMu.RUnlock()
	q := s.defaultQuotas
	if q == (Quotas{}) {
		return DefaultQuotas
	}
	return q
}

func (s *PGStore) Close() { s.pool.Close() }

func (s *PGStore) Ping(ctx context.Context) error { return s.pool.Ping(ctx) }

// uid parses a UUID; ok=false means malformed, and lookups treat it as
// absence — never a distinct error (no existence oracle).
func uid(s string) (pgtype.UUID, bool) {
	var u pgtype.UUID
	if err := u.Scan(s); err != nil {
		return pgtype.UUID{}, false
	}
	return u, true
}

func nstr(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func jsonOrNil(b []byte) []byte {
	if len(b) == 0 {
		return []byte("{}")
	}
	return b
}

// qb accumulates SQL text and args in lockstep so parameter numbering
// can never drift from arg order.
type qb struct {
	b    strings.Builder
	args []any
}

func (q *qb) p(v any) string {
	q.args = append(q.args, v)
	return "$" + fmt.Sprint(len(q.args))
}

// vis is the visibility predicate over alias `a`: own workspace ∪
// active unexpired grants ∪ platform-shared (verified/featured).
func (q *qb) vis(viewer Viewer, scope string) string {
	var ws pgtype.UUID
	if u, ok := uid(viewer.WorkspaceID); ok {
		ws = u
	}
	w := q.p(ws)
	sc := q.p(scope)
	return "(" + w + " = a.workspace_id OR EXISTS (" +
		"SELECT 1 FROM registry.share_grants g WHERE g.artifact_id = a.id AND g.granted_to_workspace = " + w +
		" AND g.revoked_at IS NULL AND (g.expires_at IS NULL OR g.expires_at > now())" +
		" AND (g.scope = " + sc + " OR (" + sc + " = 'read' AND g.scope = 'deploy')))" +
		" OR EXISTS (SELECT 1 FROM registry.curations c WHERE c.artifact_id = a.id AND c.status IN ('verified','featured')))"
}

const verCols = "v.id, v.artifact_id, v.version, v.digest, v.manifest_mt, v.config_digest, v.size_bytes, v.layer_count, v.published_by, v.published_at, v.policy_state"

const artCols = "a.id, a.workspace_id, a.type, a.name, a.description, coalesce(a.latest_version_id::text, ''), a.deprecated, a.created_at, a.updated_at"

// scanVer scans exactly verCols (11 columns). It must not delegate to
// scanVerAt: a trailing destination for a column the SELECT does not
// return is a pgx scan error, which 500s every resolve-by-version/digest
// and GetVersion.
func scanVer(row pgx.Row) (*Version, error) {
	v := &Version{}
	if err := row.Scan(&v.ID, &v.ArtifactID, &v.Version, &v.Digest, &v.ManifestMT, &v.ConfigDigest,
		&v.SizeBytes, &v.LayerCount, &v.PublishedBy, &v.PublishedAt, &v.PolicyState); err != nil {
		return nil, err
	}
	return v, nil
}

// scanVerAt scans verCols plus a trailing timestamp (the channel binding
// time for §6.4 resolvedAt).
func scanVerAt(row pgx.Row) (*Version, time.Time, error) {
	v := &Version{}
	var at time.Time
	if err := row.Scan(&v.ID, &v.ArtifactID, &v.Version, &v.Digest, &v.ManifestMT, &v.ConfigDigest,
		&v.SizeBytes, &v.LayerCount, &v.PublishedBy, &v.PublishedAt, &v.PolicyState, &at); err != nil {
		return nil, time.Time{}, err
	}
	return v, at, nil
}

func scanArt(row pgx.Row) (*Artifact, error) {
	a := &Artifact{}
	var typ string
	var desc sql.Null[string]
	if err := row.Scan(&a.ID, &a.WorkspaceID, &typ, &a.Name, &desc, &a.LatestVersionID,
		&a.Deprecated, &a.CreatedAt, &a.UpdatedAt); err != nil {
		return nil, err
	}
	a.Type = spec.Type(typ)
	a.Description = desc.V
	return a, nil
}

func scanSession(row pgx.Row) (*PublishSession, error) {
	s := &PublishSession{}
	var md sql.Null[string]
	var ca sql.Null[time.Time]
	if err := row.Scan(&s.ID, &s.WorkspaceID, &s.ArtifactKey, &s.Version, &s.State, &s.SpecDigest,
		&md, &s.ValidationReport, &s.RequestedBy, &s.CreatedAt, &s.ExpiresAt, &ca); err != nil {
		return nil, err
	}
	s.ManifestDigest = md.V
	if ca.Valid {
		s.CommittedAt = &ca.V
	}
	return s, nil
}

func (s *PGStore) UpsertWorkspace(ctx context.Context, w WorkspaceBackend) error {
	id, ok := uid(w.WorkspaceID)
	if !ok {
		return fmt.Errorf("%w: workspace id %q is not a uuid", ErrIllegalState, w.WorkspaceID)
	}
	_, err := s.pool.Exec(ctx, `INSERT INTO registry.workspace_backends (workspace_id, display_name, backend_ns, backend_kind)
		VALUES ($1,$2,$3,$4)
		ON CONFLICT (workspace_id) DO UPDATE SET display_name = EXCLUDED.display_name, backend_ns = EXCLUDED.backend_ns,
			backend_kind = EXCLUDED.backend_kind, updated_at = now()`,
		id, w.DisplayName, w.BackendNS, w.BackendKind)
	return err
}

func (s *PGStore) GetWorkspace(ctx context.Context, workspaceID string) (*WorkspaceBackend, error) {
	id, ok := uid(workspaceID)
	if !ok {
		return nil, ErrNoWorkspace
	}
	w := &WorkspaceBackend{WorkspaceID: workspaceID}
	err := s.pool.QueryRow(ctx, `SELECT display_name, backend_ns, backend_kind FROM registry.workspace_backends WHERE workspace_id = $1`, id).
		Scan(&w.DisplayName, &w.BackendNS, &w.BackendKind)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNoWorkspace
	}
	if err != nil {
		return nil, err
	}
	return w, nil
}

func (s *PGStore) CreateSession(ctx context.Context, sess *PublishSession) error {
	id, ok := uid(sess.ID)
	if !ok {
		return fmt.Errorf("%w: session id %q is not a uuid", ErrIllegalState, sess.ID)
	}
	ws, ok := uid(sess.WorkspaceID)
	if !ok {
		return fmt.Errorf("%w: workspace id %q is not a uuid", ErrIllegalState, sess.WorkspaceID)
	}
	created := sess.CreatedAt
	if created.IsZero() {
		created = time.Now().UTC()
	}
	var committed any
	if sess.CommittedAt != nil {
		committed = *sess.CommittedAt
	}
	_, err := s.pool.Exec(ctx, `INSERT INTO registry.publish_sessions
		(id, workspace_id, artifact_key, version, state, spec_digest, manifest_digest, validation_report, requested_by, created_at, expires_at, committed_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`,
		id, ws, sess.ArtifactKey, sess.Version, sess.State, sess.SpecDigest, nstr(sess.ManifestDigest),
		jsonOrNil(sess.ValidationReport), sess.RequestedBy, created, sess.ExpiresAt, committed)
	return err
}

func (s *PGStore) GetSession(ctx context.Context, id string) (*PublishSession, error) {
	u, ok := uid(id)
	if !ok {
		return nil, ErrNotFound
	}
	sess, err := scanSession(s.pool.QueryRow(ctx, `SELECT id::text, workspace_id::text, artifact_key, version, state, spec_digest,
		manifest_digest, validation_report, requested_by, created_at, expires_at, committed_at
		FROM registry.publish_sessions WHERE id = $1`, u))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return sess, nil
}

func (s *PGStore) UpdateSession(ctx context.Context, sess *PublishSession) error {
	id, ok := uid(sess.ID)
	if !ok {
		return ErrNotFound
	}
	var committed any
	if sess.CommittedAt != nil {
		committed = *sess.CommittedAt
	}
	tag, err := s.pool.Exec(ctx, `UPDATE registry.publish_sessions
		SET state = $1, manifest_digest = $2, validation_report = $3, expires_at = $4, committed_at = $5
		WHERE id = $6`,
		sess.State, nstr(sess.ManifestDigest), jsonOrNil(sess.ValidationReport), sess.ExpiresAt, committed, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *PGStore) GetQuotas(ctx context.Context, workspaceID string) (Quotas, error) {
	id, ok := uid(workspaceID)
	if !ok {
		return Quotas{}, ErrNoWorkspace
	}
	var exists bool
	if err := s.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM registry.workspace_backends WHERE workspace_id = $1)`, id).Scan(&exists); err != nil {
		return Quotas{}, err
	}
	if !exists {
		return Quotas{}, ErrNoWorkspace
	}
	qd := s.quotas()
	if _, err := s.pool.Exec(ctx, `INSERT INTO registry.publish_quotas
		(workspace_id, publishes_per_hour, max_artifact_bytes, max_layer_bytes, max_layers, max_open_sessions)
		VALUES ($1,$2,$3,$4,$5,$6) ON CONFLICT (workspace_id) DO NOTHING`,
		id, qd.PublishesPerHour, qd.MaxArtifactBytes, qd.MaxLayerBytes, qd.MaxLayers, qd.MaxOpenSessions); err != nil {
		return Quotas{}, err
	}
	var q Quotas
	err := s.pool.QueryRow(ctx, `SELECT publishes_per_hour, max_artifact_bytes, max_layer_bytes, max_layers, max_open_sessions
		FROM registry.publish_quotas WHERE workspace_id = $1`, id).
		Scan(&q.PublishesPerHour, &q.MaxArtifactBytes, &q.MaxLayerBytes, &q.MaxLayers, &q.MaxOpenSessions)
	return q, err
}

func (s *PGStore) CountOpenSessions(ctx context.Context, workspaceID string) (int, error) {
	id, ok := uid(workspaceID)
	if !ok {
		return 0, nil
	}
	var n int
	err := s.pool.QueryRow(ctx, `SELECT count(*) FROM registry.publish_sessions
		WHERE workspace_id = $1 AND state IN ('validating','validated')`, id).Scan(&n)
	return n, err
}

func (s *PGStore) CountPublishes(ctx context.Context, workspaceID string, windowStart time.Time) (int, error) {
	id, ok := uid(workspaceID)
	if !ok {
		return 0, nil
	}
	var n int
	err := s.pool.QueryRow(ctx, `SELECT publishes FROM registry.publish_usage WHERE workspace_id = $1 AND window_start = $2`,
		id, windowStart.UTC().Truncate(time.Hour)).Scan(&n)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, nil
	}
	return n, err
}

func (s *PGStore) BumpPublishUsage(ctx context.Context, workspaceID string, windowStart time.Time) (int, error) {
	id, ok := uid(workspaceID)
	if !ok {
		return 0, ErrNoWorkspace
	}
	var n int
	err := s.pool.QueryRow(ctx, `INSERT INTO registry.publish_usage (workspace_id, window_start, publishes) VALUES ($1,$2,1)
		ON CONFLICT (workspace_id, window_start) DO UPDATE SET publishes = registry.publish_usage.publishes + 1
		RETURNING publishes`, id, windowStart.UTC().Truncate(time.Hour)).Scan(&n)
	return n, err
}

func (s *PGStore) CommitVersion(ctx context.Context, in *CommitInput) (*Version, *CommitConflict, error) {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return nil, nil, err
	}
	defer tx.Rollback(ctx)

	a := in.Artifact
	ws, ok := uid(a.WorkspaceID)
	if !ok {
		return nil, nil, fmt.Errorf("%w: workspace id %q is not a uuid", ErrIllegalState, a.WorkspaceID)
	}
	var artID pgtype.UUID
	var createdAt, updatedAt time.Time
	exists := true
	err = tx.QueryRow(ctx, `SELECT id, created_at, updated_at FROM registry.artifacts
		WHERE workspace_id = $1 AND type = $2 AND name = $3`, ws, string(a.Type), a.Name).
		Scan(&artID, &createdAt, &updatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		// ON CONFLICT DO NOTHING, not a bare INSERT: concurrent
		// first-commits of the same artifact race the (workspace_id, type,
		// name) unique index, and a 23505 would abort this transaction
		// before the version-conflict check below.
		exists = false
		err = tx.QueryRow(ctx, `INSERT INTO registry.artifacts (workspace_id, type, name, description)
			VALUES ($1,$2,$3,$4) ON CONFLICT (workspace_id, type, name) DO NOTHING
			RETURNING id, created_at, updated_at`, ws, string(a.Type), a.Name, a.Description).
			Scan(&artID, &createdAt, &updatedAt)
		if errors.Is(err, pgx.ErrNoRows) {
			// Lost the artifact insert race; re-read the winner's row and
			// proceed to the version-conflict check.
			exists = true
			err = tx.QueryRow(ctx, `SELECT id, created_at, updated_at FROM registry.artifacts
				WHERE workspace_id = $1 AND type = $2 AND name = $3`, ws, string(a.Type), a.Name).
				Scan(&artID, &createdAt, &updatedAt)
		}
	}
	if err != nil {
		return nil, nil, err
	}
	if exists {
		if _, err := tx.Exec(ctx, `UPDATE registry.artifacts SET description = $1, updated_at = now() WHERE id = $2`, a.Description, artID); err != nil {
			return nil, nil, err
		}
	} else {
		if _, err := tx.Exec(ctx, `INSERT INTO registry.curations (artifact_id) VALUES ($1) ON CONFLICT (artifact_id) DO NOTHING`, artID); err != nil {
			return nil, nil, err
		}
	}
	aID, ok := uid(uuidText(artID))
	if !ok {
		return nil, nil, errors.New("generated artifact id is not a uuid")
	}
	a.ID = aID.String()
	a.CreatedAt, a.UpdatedAt = createdAt, updatedAt

	ver := in.Version
	var vid pgtype.UUID
	var publishedAt time.Time
	err = tx.QueryRow(ctx, `INSERT INTO registry.artifact_versions
		(artifact_id, version, digest, manifest_mt, config_digest, size_bytes, layer_count, published_by, policy_state)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
		ON CONFLICT (artifact_id, version) DO NOTHING
		RETURNING id, published_at`,
		aID, ver.Version, ver.Digest, ver.ManifestMT, ver.ConfigDigest, ver.SizeBytes, ver.LayerCount,
		ver.PublishedBy, orStr(ver.PolicyState, PolicyClear)).Scan(&vid, &publishedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		var digest string
		if err := tx.QueryRow(ctx, `SELECT digest FROM registry.artifact_versions WHERE artifact_id = $1 AND version = $2`,
			aID, ver.Version).Scan(&digest); err != nil {
			return nil, nil, err
		}
		return nil, &CommitConflict{ExistingDigest: digest}, nil
	}
	if err != nil {
		return nil, nil, err
	}
	ver.ID = uuidText(vid)
	ver.ArtifactID = a.ID
	ver.PublishedAt = publishedAt

	for _, t := range in.Tags {
		if t.Kind == "channel" {
			// Supersede prior bindings of this channel on the artifact before
			// inserting: the UPDATE must precede the INSERT so the loser's
			// moved_at (tx-start now()) never exceeds the winner's created_at.
			if _, err := tx.Exec(ctx, `UPDATE registry.tags_channels tc SET moved_at = now()
				FROM registry.artifact_versions v WHERE tc.version_id = v.id
				AND v.artifact_id = $1 AND tc.kind = 'channel' AND tc.tag = $2 AND tc.version_id <> $3`,
				aID, t.Tag, vid); err != nil {
				return nil, nil, err
			}
		}
		if _, err := tx.Exec(ctx, `INSERT INTO registry.tags_channels (version_id, tag, kind) VALUES ($1,$2,$3)`, vid, t.Tag, orStr(t.Kind, "version")); err != nil {
			return nil, nil, err
		}
	}
	for _, l := range in.Labels {
		if _, err := tx.Exec(ctx, `INSERT INTO registry.artifact_labels (version_id, label) VALUES ($1,$2) ON CONFLICT DO NOTHING`, vid, l); err != nil {
			return nil, nil, err
		}
	}
	for _, rf := range in.Referrals {
		var rv pgtype.UUID
		if rf.ResolvedVerID != "" {
			rv, _ = uid(rf.ResolvedVerID)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO registry.referrals
			(from_version_id, kind, to_name, to_version, to_digest, resolved_version_id, resolved_digest, report_index)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
			vid, rf.Kind, rf.ToName, nstr(rf.ToVersion), nstr(rf.ToDigest), rv, rf.ResolvedDigest, rf.ReportIndex); err != nil {
			return nil, nil, err
		}
	}
	if v := in.Verification; v != nil {
		if _, err := tx.Exec(ctx, `INSERT INTO registry.verifications
			(version_id, cosign_status, cosign_details, sbom_digest, sbom_mt, provenance_digest, provenance_status, scan_summary)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
			ON CONFLICT (version_id) DO UPDATE SET cosign_status = EXCLUDED.cosign_status, cosign_details = EXCLUDED.cosign_details,
				sbom_digest = EXCLUDED.sbom_digest, sbom_mt = EXCLUDED.sbom_mt, provenance_digest = EXCLUDED.provenance_digest,
				provenance_status = EXCLUDED.provenance_status, scan_summary = EXCLUDED.scan_summary, verified_at = now()`,
			vid, orStr(v.CosignStatus, CosignUnsigned), v.CosignDetails, nstr(v.SBOMDigest), nstr(v.SBOMMT),
			nstr(v.ProvenanceDigest), orStr(v.ProvenanceStatus, ProvenanceAbsent), v.ScanSummary); err != nil {
			return nil, nil, err
		}
		if len(v.ScanSummary) > 0 {
			at, perr := ScanSummaryTime(v.ScanSummary)
			if perr != nil {
				at = time.Now().UTC()
			}
			if _, err := tx.Exec(ctx, `INSERT INTO registry.scan_history (version_id, scan_summary, scanned_at) VALUES ($1,$2,$3)`,
				vid, v.ScanSummary, at); err != nil {
				return nil, nil, err
			}
		}
	}
	if _, err := tx.Exec(ctx, `UPDATE registry.artifacts SET latest_version_id = $1, updated_at = now() WHERE id = $2`, vid, aID); err != nil {
		return nil, nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, nil, err
	}
	a.LatestVersionID = ver.ID
	return ver, nil, nil
}

func uuidText(u pgtype.UUID) string {
	if !u.Valid {
		return ""
	}
	return u.String()
}

func orStr(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

func (s *PGStore) GetVersionByID(ctx context.Context, viewer Viewer, versionID string) (*Version, *Artifact, error) {
	id, ok := uid(versionID)
	if !ok {
		return nil, nil, ErrNotFound
	}
	q := &qb{}
	rows, err := s.pool.Query(ctx, `SELECT `+verCols+`, `+artCols+`
		FROM registry.artifact_versions v JOIN registry.artifacts a ON a.id = v.artifact_id
		WHERE v.id = `+q.p(id)+` AND `+q.vis(viewer, ScopeRead), q.args...)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	for rows.Next() {
		v := &Version{}
		a := &Artifact{}
		var typ string
		var desc sql.Null[string]
		if err := rows.Scan(&v.ID, &v.ArtifactID, &v.Version, &v.Digest, &v.ManifestMT, &v.ConfigDigest,
			&v.SizeBytes, &v.LayerCount, &v.PublishedBy, &v.PublishedAt, &v.PolicyState,
			&a.ID, &a.WorkspaceID, &typ, &a.Name, &desc, &a.LatestVersionID, &a.Deprecated, &a.CreatedAt, &a.UpdatedAt); err != nil {
			return nil, nil, err
		}
		a.Type = spec.Type(typ)
		a.Description = desc.V
		return v, a, nil
	}
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	return nil, nil, ErrNotFound
}

func (s *PGStore) GetArtifactByID(ctx context.Context, viewer Viewer, id string) (*Artifact, error) {
	u, ok := uid(id)
	if !ok {
		return nil, ErrNotFound
	}
	q := &qb{}
	row := s.pool.QueryRow(ctx, `SELECT `+artCols+` FROM registry.artifacts a WHERE a.id = `+q.p(u)+` AND `+q.vis(viewer, ScopeRead), q.args...)
	a, err := scanArt(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return a, err
}

func (s *PGStore) GetArtifactByRef(ctx context.Context, viewer Viewer, ref ArtifactRef) (*Artifact, error) {
	var visible bool
	if ws, ok := uid(ref.WorkspaceID); ok {
		q := &qb{}
		row := s.pool.QueryRow(ctx, `SELECT `+artCols+`, `+q.vis(viewer, ScopeRead)+` FROM registry.artifacts a
			WHERE a.workspace_id = `+q.p(ws)+` AND a.type = `+q.p(string(ref.Type))+` AND a.name = `+q.p(ref.Name), q.args...)
		a := &Artifact{}
		var typ string
		var desc sql.Null[string]
		err := row.Scan(&a.ID, &a.WorkspaceID, &typ, &a.Name, &desc, &a.LatestVersionID,
			&a.Deprecated, &a.CreatedAt, &a.UpdatedAt, &visible)
		if err == nil {
			if !visible {
				return nil, ErrNotFound
			}
			a.Type = spec.Type(typ)
			a.Description = desc.V
			return a, nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return nil, err
		}
	}
	q := &qb{}
	row := s.pool.QueryRow(ctx, `SELECT `+artCols+` FROM registry.artifacts a
		WHERE a.type = `+q.p(string(ref.Type))+` AND a.name = `+q.p(ref.Name)+` AND `+q.vis(viewer, ScopeRead)+`
		ORDER BY a.workspace_id LIMIT 1`, q.args...)
	a, err := scanArt(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return a, err
}

func (s *PGStore) GetVersion(ctx context.Context, viewer Viewer, artifactID, version string) (*Version, error) {
	aID, ok := uid(artifactID)
	if !ok {
		return nil, ErrNotFound
	}
	q := &qb{}
	row := s.pool.QueryRow(ctx, `SELECT `+verCols+` FROM registry.artifact_versions v
		JOIN registry.artifacts a ON a.id = v.artifact_id
		WHERE v.artifact_id = `+q.p(aID)+` AND v.version = `+q.p(version)+` AND `+q.vis(viewer, ScopeRead), q.args...)
	v, err := scanVer(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return v, err
}

func (s *PGStore) ListVersions(ctx context.Context, viewer Viewer, artifactID string, limit int, cursor string) ([]VersionEntry, string, error) {
	aID, ok := uid(artifactID)
	if !ok {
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
	if limit <= 0 || limit > 100 {
		limit = 50
	}
	q := &qb{}
	rows, err := s.pool.Query(ctx, `SELECT `+verCols+` FROM registry.artifact_versions v
		JOIN registry.artifacts a ON a.id = v.artifact_id
		WHERE v.artifact_id = `+q.p(aID)+` AND `+q.vis(viewer, ScopeRead)+`
		AND NOT EXISTS (SELECT 1 FROM registry.tombstones t
			WHERE t.artifact_id = v.artifact_id AND (t.version_id = v.id OR t.version_id IS NULL))
		ORDER BY v.published_at DESC, v.id DESC
		LIMIT `+q.p(limit+1)+` OFFSET `+q.p(offset), q.args...)
	if err != nil {
		return nil, "", err
	}
	defer rows.Close()
	var vers []Version
	for rows.Next() {
		v := &Version{}
		if err := rows.Scan(&v.ID, &v.ArtifactID, &v.Version, &v.Digest, &v.ManifestMT, &v.ConfigDigest,
			&v.SizeBytes, &v.LayerCount, &v.PublishedBy, &v.PublishedAt, &v.PolicyState); err != nil {
			return nil, "", err
		}
		vers = append(vers, *v)
	}
	if err := rows.Err(); err != nil {
		return nil, "", err
	}
	truncated := len(vers) > limit
	if truncated {
		vers = vers[:limit]
	}
	if len(vers) == 0 {
		return []VersionEntry{}, "", nil
	}
	ids := make([]string, len(vers))
	for i, v := range vers {
		ids[i] = v.ID
	}
	channels, err := s.channelTagsFor(ctx, ids)
	if err != nil {
		return nil, "", err
	}
	entries := make([]VersionEntry, 0, len(vers))
	for _, v := range vers {
		entries = append(entries, VersionEntry{Version: v, Channels: channels[v.ID]})
	}
	next := ""
	if truncated {
		b, _ := json.Marshal(map[string]int{"o": offset + limit})
		next = base64.StdEncoding.EncodeToString(b)
	}
	return entries, next, nil
}

func (s *PGStore) channelTagsFor(ctx context.Context, versionIDs []string) (map[string][]string, error) {
	out := map[string][]string{}
	if len(versionIDs) == 0 {
		return out, nil
	}
	rows, err := s.pool.Query(ctx, `SELECT version_id::text, tag FROM registry.tags_channels
		WHERE kind = 'channel' AND version_id::text = ANY($1)`, versionIDs)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var vid, tag string
		if err := rows.Scan(&vid, &tag); err != nil {
			return nil, err
		}
		out[vid] = append(out[vid], strings.TrimPrefix(tag, "channel-"))
	}
	return out, rows.Err()
}

func (s *PGStore) GetVerification(ctx context.Context, viewer Viewer, versionID string) (*Verification, error) {
	id, ok := uid(versionID)
	if !ok {
		return nil, ErrNotFound
	}
	q := &qb{}
	var cosign sql.Null[string]
	var cosignDetails, scanSummary []byte
	var sbomDigest, sbomMT, provDigest sql.Null[string]
	var provStatus sql.Null[string]
	var verifiedAt, publishedAt sql.Null[time.Time]
	err := s.pool.QueryRow(ctx, `SELECT x.cosign_status, x.cosign_details, x.sbom_digest, x.sbom_mt,
		x.provenance_digest, x.provenance_status, x.scan_summary, x.verified_at, v.published_at
		FROM registry.artifact_versions v
		JOIN registry.artifacts a ON a.id = v.artifact_id
		LEFT JOIN registry.verifications x ON x.version_id = v.id
		WHERE v.id = `+q.p(id)+` AND `+q.vis(viewer, ScopeRead), q.args...).
		Scan(&cosign, &cosignDetails, &sbomDigest, &sbomMT, &provDigest, &provStatus, &scanSummary, &verifiedAt, &publishedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	v := &Verification{VersionID: versionID}
	if cosign.Valid {
		v.CosignStatus = cosign.V
	} else {
		v.CosignStatus = CosignUnsigned
	}
	v.CosignDetails = cosignDetails
	v.SBOMDigest = sbomDigest.V
	v.SBOMMT = sbomMT.V
	v.ProvenanceDigest = provDigest.V
	if provStatus.Valid {
		v.ProvenanceStatus = provStatus.V
	} else {
		v.ProvenanceStatus = ProvenanceAbsent
	}
	v.ScanSummary = scanSummary
	if verifiedAt.Valid {
		v.VerifiedAt = verifiedAt.V
	} else {
		v.VerifiedAt = publishedAt.V
	}
	return v, nil
}

// versionVisible mirrors memory: an unknown version id yields empty rows,
// an existing-but-invisible one yields ErrNotFound.
func (s *PGStore) versionVisible(ctx context.Context, viewer Viewer, versionID string) (bool, bool, error) {
	id, ok := uid(versionID)
	if !ok {
		return false, false, nil
	}
	q := &qb{}
	var vis sql.Null[bool]
	err := s.pool.QueryRow(ctx, `SELECT `+q.vis(viewer, ScopeRead)+` FROM registry.artifact_versions v
		JOIN registry.artifacts a ON a.id = v.artifact_id WHERE v.id = `+q.p(id), q.args...).Scan(&vis)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, false, nil
	}
	if err != nil {
		return false, false, err
	}
	return true, vis.V, nil
}

func (s *PGStore) GetTags(ctx context.Context, viewer Viewer, versionID string) ([]TagRow, error) {
	exists, vis, err := s.versionVisible(ctx, viewer, versionID)
	if err != nil || !exists {
		return []TagRow{}, err
	}
	if !vis {
		return nil, ErrNotFound
	}
	rows, err := s.pool.Query(ctx, `SELECT version_id::text, tag, kind, moved_at, created_at FROM registry.tags_channels WHERE version_id::text = $1 ORDER BY created_at`, versionID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []TagRow{}
	for rows.Next() {
		var t TagRow
		var moved sql.Null[time.Time]
		if err := rows.Scan(&t.VersionID, &t.Tag, &t.Kind, &moved, &t.CreatedAt); err != nil {
			return nil, err
		}
		if moved.Valid {
			mv := moved.V
			t.MovedAt = &mv
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (s *PGStore) GetReferrals(ctx context.Context, viewer Viewer, versionID string) ([]ReferralRow, error) {
	exists, vis, err := s.versionVisible(ctx, viewer, versionID)
	if err != nil || !exists {
		return []ReferralRow{}, err
	}
	if !vis {
		return nil, ErrNotFound
	}
	rows, err := s.pool.Query(ctx, `SELECT kind, to_name, coalesce(to_version,''), coalesce(to_digest,''),
		coalesce(resolved_version_id::text,''), resolved_digest, report_index
		FROM registry.referrals WHERE from_version_id::text = $1 ORDER BY report_index`, versionID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ReferralRow{}
	for rows.Next() {
		var r ReferralRow
		if err := rows.Scan(&r.Kind, &r.ToName, &r.ToVersion, &r.ToDigest, &r.ResolvedVerID, &r.ResolvedDigest, &r.ReportIndex); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *PGStore) GetLabels(ctx context.Context, viewer Viewer, versionID string) ([]string, error) {
	exists, vis, err := s.versionVisible(ctx, viewer, versionID)
	if err != nil || !exists {
		return []string{}, err
	}
	if !vis {
		return nil, ErrNotFound
	}
	rows, err := s.pool.Query(ctx, `SELECT label FROM registry.artifact_labels WHERE version_id::text = $1 ORDER BY label`, versionID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var l string
		if err := rows.Scan(&l); err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

func (s *PGStore) ResolveReferral(ctx context.Context, workspaceID string, t spec.Type, name, version, digest string) (string, string, string, string) {
	ws, ok := uid(workspaceID)
	if !ok {
		return "", "", spec.StatusMissing, "no artifact " + string(t) + "/" + name + " in workspace"
	}
	var artID pgtype.UUID
	err := s.pool.QueryRow(ctx, `SELECT id FROM registry.artifacts WHERE workspace_id = $1 AND type = $2 AND name = $3`,
		ws, string(t), name).Scan(&artID)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", "", spec.StatusMissing, "no artifact " + string(t) + "/" + name + " in workspace"
	}
	if err != nil {
		return "", "", spec.StatusMissing, "internal: " + err.Error()
	}
	var tomb bool
	if err := s.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM registry.tombstones WHERE artifact_id = $1 AND version_id IS NULL)`, artID).Scan(&tomb); err != nil {
		return "", "", spec.StatusMissing, "internal: " + err.Error()
	}
	if tomb {
		return "", "", spec.StatusTombstoned, "artifact is tombstoned"
	}
	if version != "" {
		var vid pgtype.UUID
		var verDigest string
		err = s.pool.QueryRow(ctx, `SELECT id, digest FROM registry.artifact_versions WHERE artifact_id = $1 AND version = $2`,
			artID, version).Scan(&vid, &verDigest)
		if errors.Is(err, pgx.ErrNoRows) {
			nearest := ""
			rows, err2 := s.pool.Query(ctx, `SELECT version FROM registry.artifact_versions WHERE artifact_id = $1`, artID)
			if err2 != nil {
				return "", "", spec.StatusMissing, "internal: " + err2.Error()
			}
			defer rows.Close()
			for rows.Next() {
				var v string
				if err := rows.Scan(&v); err != nil {
					return "", "", spec.StatusMissing, "internal: " + err.Error()
				}
				if nearest == "" || compareSemVer(v, nearest) > 0 {
					nearest = v
				}
			}
			if err := rows.Err(); err != nil {
				return "", "", spec.StatusMissing, "internal: " + err.Error()
			}
			return "", "", spec.StatusMissingVersion, "no version " + version + " of " + string(t) + "/" + name + " in workspace; nearest: " + nearest
		}
		if err != nil {
			return "", "", spec.StatusMissing, "internal: " + err.Error()
		}
		var vtomb bool
		if err := s.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM registry.tombstones WHERE artifact_id = $1 AND version_id = $2)`, artID, vid).Scan(&vtomb); err != nil {
			return "", "", spec.StatusMissing, "internal: " + err.Error()
		}
		if vtomb {
			return "", "", spec.StatusTombstoned, "version " + version + " is tombstoned"
		}
		if digest != "" && verDigest != digest {
			return "", "", spec.StatusDigestMismatch, "version " + version + " has digest " + verDigest + "; immutable"
		}
		return version, verDigest, spec.StatusResolved, ""
	}
	var ver string
	var verDigest string
	err = s.pool.QueryRow(ctx, `SELECT version, digest FROM registry.artifact_versions WHERE artifact_id = $1 AND digest = $2`,
		artID, digest).Scan(&ver, &verDigest)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", "", spec.StatusMissing, "no version with digest " + digest
	}
	if err != nil {
		return "", "", spec.StatusMissing, "internal: " + err.Error()
	}
	var vtomb bool
	if err := s.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM registry.tombstones t JOIN registry.artifact_versions v ON v.id = t.version_id
		WHERE t.artifact_id = $1 AND v.digest = $2)`, artID, digest).Scan(&vtomb); err != nil {
		return "", "", spec.StatusMissing, "internal: " + err.Error()
	}
	if vtomb {
		return "", "", spec.StatusTombstoned, "tombstoned"
	}
	return ver, verDigest, spec.StatusResolved, ""
}

// Resolve maps a ref under visibility: deploy scope for deployer/admin or a
// channel selector, read otherwise (§6.3). Own-workspace matches take
// precedence, then grants, then platform-shared.
func (s *PGStore) Resolve(ctx context.Context, viewer Viewer, t spec.Type, name string, sel RefSelector) (*Version, *Artifact, time.Time, error) {
	scope := ScopeRead
	if viewer.Role == RoleDeployer || viewer.Role == RoleAdmin || sel.Channel != "" {
		scope = ScopeDeploy
	}
	var art *Artifact
	if ws, ok := uid(viewer.WorkspaceID); ok {
		q := &qb{}
		row := s.pool.QueryRow(ctx, `SELECT `+artCols+` FROM registry.artifacts a
			WHERE a.workspace_id = `+q.p(ws)+` AND a.type = `+q.p(string(t))+` AND a.name = `+q.p(name), q.args...)
		if a, err := scanArt(row); err == nil {
			art = a
		} else if !errors.Is(err, pgx.ErrNoRows) {
			return nil, nil, time.Time{}, err
		}
	}
	if art == nil {
		q := &qb{}
		row := s.pool.QueryRow(ctx, `SELECT `+artCols+` FROM registry.artifacts a
			WHERE a.type = `+q.p(string(t))+` AND a.name = `+q.p(name)+` AND `+q.vis(viewer, scope)+`
			ORDER BY a.workspace_id LIMIT 1`, q.args...)
		a, err := scanArt(row)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil, time.Time{}, ErrNotFound
		}
		if err != nil {
			return nil, nil, time.Time{}, err
		}
		art = a
	}
	aID, ok := uid(art.ID)
	if !ok {
		return nil, nil, time.Time{}, ErrNotFound
	}
	var ver *Version
	var resolvedAt time.Time
	var err error
	switch {
	case sel.Version != "":
		row := s.pool.QueryRow(ctx, `SELECT `+verCols+` FROM registry.artifact_versions v
			WHERE v.artifact_id = $1 AND v.version = $2`, aID, sel.Version)
		ver, err = scanVer(row)
	case sel.Digest != "":
		row := s.pool.QueryRow(ctx, `SELECT `+verCols+` FROM registry.artifact_versions v
			WHERE v.artifact_id = $1 AND v.digest = $2 ORDER BY v.published_at LIMIT 1`, aID, sel.Digest)
		ver, err = scanVer(row)
	case sel.Channel != "":
		// moved_at == created_at inside the superseding tx (now() is
		// transaction-start), so published_at breaks that exact tie toward
		// the newly bound version; without LIMIT this row is arbitrary.
		row := s.pool.QueryRow(ctx, `SELECT `+verCols+`, coalesce(tc.moved_at, tc.created_at) FROM registry.tags_channels tc
			JOIN registry.artifact_versions v ON v.id = tc.version_id
			WHERE tc.tag = $1 AND tc.kind = 'channel' AND v.artifact_id = $2
			ORDER BY coalesce(tc.moved_at, tc.created_at) DESC, v.published_at DESC LIMIT 1`, ChannelTagName(sel.Channel), aID)
		ver, resolvedAt, err = scanVerAt(row)
	default:
		return nil, nil, time.Time{}, ErrNotFound
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil, time.Time{}, ErrNotFound
	}
	if err != nil {
		return nil, nil, time.Time{}, err
	}
	var reason, detail, by string
	tErr := s.pool.QueryRow(ctx, `SELECT reason, detail, tombstoned_by FROM registry.tombstones
		WHERE artifact_id = $1 AND (version_id = $2 OR version_id IS NULL)
		ORDER BY version_id IS NULL LIMIT 1`, aID, ver.ID).Scan(&reason, &detail, &by)
	if errors.Is(tErr, pgx.ErrNoRows) {
		return ver, art, resolvedAt, nil
	}
	if tErr != nil {
		return nil, nil, time.Time{}, tErr
	}
	// 410 with reason only for callers satisfying the visibility predicate;
	// everyone else got the byte-identical 404 above.
	return nil, nil, time.Time{}, &TombstoneError{Reason: reason, Detail: detail, TombstonedBy: by}
}

func (s *PGStore) GetCuration(ctx context.Context, viewer Viewer, artifactID string) (*Curation, error) {
	aID, ok := uid(artifactID)
	if !ok {
		return nil, ErrNotFound
	}
	q := &qb{}
	var exists, vis bool
	err := s.pool.QueryRow(ctx, `SELECT `+q.vis(viewer, ScopeRead)+` FROM registry.artifacts a WHERE a.id = `+q.p(aID), q.args...).Scan(&vis)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	_ = exists
	if !vis {
		return nil, ErrNotFound
	}
	c := &Curation{ArtifactID: artifactID}
	err = s.pool.QueryRow(ctx, `SELECT status, coalesce(reviewer,''), coalesce(notes,''), updated_at
		FROM registry.curations WHERE artifact_id = $1`, aID).
		Scan(&c.Status, &c.Reviewer, &c.Notes, &c.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		c.Status = CurationCommunity
		c.UpdatedAt = time.Now().UTC()
		return c, nil
	}
	if err != nil {
		return nil, err
	}
	return c, nil
}

// curationRoleAllowed is the static role gate: it never depends
// on artifact existence.
func curationRoleAllowed(role, toStatus string) bool {
	return CurationRoleAllowed(role, toStatus)
}

func (s *PGStore) TransitionCuration(ctx context.Context, viewer Viewer, artifactID, toStatus, actor, reason string) (*Curation, error) {
	if !CurationTargetStatus(toStatus) {
		return nil, fmt.Errorf("%w: unknown status %q", ErrIllegalState, toStatus)
	}
	if !curationRoleAllowed(viewer.Role, toStatus) {
		return nil, ErrForbidden
	}
	aID, ok := uid(artifactID)
	if !ok {
		return nil, ErrNotFound
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)

	var wsID, latest sql.Null[string]
	if err := tx.QueryRow(ctx, `SELECT workspace_id::text, latest_version_id::text FROM registry.artifacts WHERE id = $1`, aID).
		Scan(&wsID, &latest); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	if toStatus == CurationReviewed || toStatus == CurationDeprecated {
		if viewer.Role == RolePublisher && viewer.WorkspaceID != wsID.V {
			return nil, ErrForbidden
		}
	}
	var from string
	err = tx.QueryRow(ctx, `SELECT status FROM registry.curations WHERE artifact_id = $1`, aID).Scan(&from)
	if errors.Is(err, pgx.ErrNoRows) {
		from = CurationCommunity
	} else if err != nil {
		return nil, err
	}
	if !CurationTransitionAllowed(from, toStatus) {
		return nil, fmt.Errorf("%w: %s -> %s", ErrIllegalState, from, toStatus)
	}
	if toStatus == CurationVerified || toStatus == CurationFeatured {
		if !latest.Valid || latest.V == "" {
			return nil, fmt.Errorf("%w: artifact has no version", ErrPrecondition)
		}
		lv, ok := uid(latest.V)
		if !ok {
			return nil, ErrIllegalState
		}
		var policy string
		var cosign sql.Null[string]
		var scanSummary []byte
		if err := tx.QueryRow(ctx, `SELECT v.policy_state, x.cosign_status, x.scan_summary
			FROM registry.artifact_versions v
			LEFT JOIN registry.verifications x ON x.version_id = v.id
			WHERE v.id = $1`, lv).Scan(&policy, &cosign, &scanSummary); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return nil, fmt.Errorf("%w: latest version not found", ErrPrecondition)
			}
			return nil, err
		}
		// §5.2 #9: pending gates only verified/featured promotion.
		if policy == PolicyPending {
			return nil, ErrPolicyPending
		}
		if !cosign.Valid || cosign.V != CosignVerified {
			return nil, fmt.Errorf("%w: cosign status must be verified, have %q", ErrPrecondition, cosign.V)
		}
		if err := CheckScanFresh(scanSummary, time.Now().UTC(), s.scanAge()); err != nil {
			return nil, err
		}
	}
	var updatedAt time.Time
	if err := tx.QueryRow(ctx, `INSERT INTO registry.curations (artifact_id, status, reviewer, notes)
		VALUES ($1,$2,$3,$4)
		ON CONFLICT (artifact_id) DO UPDATE SET status = EXCLUDED.status, reviewer = EXCLUDED.reviewer,
			notes = EXCLUDED.notes, updated_at = now()
		RETURNING updated_at`, aID, toStatus, actor, reason).Scan(&updatedAt); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO registry.curation_history (artifact_id, from_status, to_status, actor, reason)
		VALUES ($1,$2,$3,$4,$5)`, aID, from, toStatus, actor, reason); err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return &Curation{ArtifactID: artifactID, Status: toStatus, Reviewer: actor, Notes: reason, UpdatedAt: updatedAt}, nil
}

func (s *PGStore) GetCurationHistory(ctx context.Context, viewer Viewer, artifactID string) ([]CurationHistoryEntry, error) {
	aID, ok := uid(artifactID)
	if !ok {
		return nil, ErrNotFound
	}
	q := &qb{}
	var vis bool
	if err := s.pool.QueryRow(ctx, `SELECT `+q.vis(viewer, ScopeRead)+` FROM registry.artifacts a WHERE a.id = `+q.p(aID), q.args...).Scan(&vis); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	if !vis {
		return nil, ErrNotFound
	}
	rows, err := s.pool.Query(ctx, `SELECT id, artifact_id::text, coalesce(from_status,''), to_status, actor, coalesce(reason,''), at
		FROM registry.curation_history WHERE artifact_id = $1 ORDER BY id`, aID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []CurationHistoryEntry{}
	for rows.Next() {
		var e CurationHistoryEntry
		if err := rows.Scan(&e.ID, &e.ArtifactID, &e.FromStatus, &e.ToStatus, &e.Actor, &e.Reason, &e.At); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func (s *PGStore) CreateGrant(ctx context.Context, viewer Viewer, g *ShareGrant) error {
	if viewer.Role != RoleApprover && viewer.Role != RoleAdmin {
		return ErrForbidden
	}
	aID, ok := uid(g.ArtifactID)
	if !ok {
		return ErrNotFound
	}
	var wsID string
	err := s.pool.QueryRow(ctx, `SELECT workspace_id::text FROM registry.artifacts WHERE id = $1`, aID).Scan(&wsID)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if viewer.WorkspaceID != wsID {
		return ErrNotFound
	}
	if g.Scope != ScopeRead && g.Scope != ScopeDeploy {
		return fmt.Errorf("%w: scope must be read or deploy", ErrIllegalState)
	}
	to, ok := uid(g.GrantedToWorkspace)
	if !ok {
		return fmt.Errorf("%w: granted-to workspace id %q is not a uuid", ErrIllegalState, g.GrantedToWorkspace)
	}
	now := time.Now().UTC()
	var id pgtype.UUID
	var createdAt time.Time
	err = s.pool.QueryRow(ctx, `INSERT INTO registry.share_grants (artifact_id, granted_to_workspace, granted_by, scope, created_at)
		VALUES ($1,$2,$3,$4,$5)
		ON CONFLICT (artifact_id, granted_to_workspace) WHERE revoked_at IS NULL DO NOTHING
		RETURNING id, created_at`, aID, to, viewer.WorkspaceID, g.Scope, now).Scan(&id, &createdAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("%w: active grant already exists", ErrConflict)
	}
	if err != nil {
		return err
	}
	g.ID = id.String()
	g.GrantedBy = viewer.WorkspaceID
	g.CreatedAt = createdAt
	return nil
}

func (s *PGStore) ListGrants(ctx context.Context, viewer Viewer, artifactID string) ([]ShareGrant, error) {
	aID, ok := uid(artifactID)
	if !ok {
		return nil, ErrNotFound
	}
	q := &qb{}
	var vis bool
	if err := s.pool.QueryRow(ctx, `SELECT `+q.vis(viewer, ScopeRead)+` FROM registry.artifacts a WHERE a.id = `+q.p(aID), q.args...).Scan(&vis); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	if !vis {
		return nil, ErrNotFound
	}
	rows, err := s.pool.Query(ctx, `SELECT id::text, artifact_id::text, granted_to_workspace::text, granted_by, scope, created_at, expires_at, revoked_at
		FROM registry.share_grants WHERE artifact_id = $1 ORDER BY created_at, id`, aID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ShareGrant{}
	for rows.Next() {
		var g ShareGrant
		var expires, revoked sql.Null[time.Time]
		if err := rows.Scan(&g.ID, &g.ArtifactID, &g.GrantedToWorkspace, &g.GrantedBy, &g.Scope, &g.CreatedAt, &expires, &revoked); err != nil {
			return nil, err
		}
		if expires.Valid {
			e := expires.V
			g.ExpiresAt = &e
		}
		if revoked.Valid {
			r := revoked.V
			g.RevokedAt = &r
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

func (s *PGStore) RevokeGrant(ctx context.Context, viewer Viewer, grantID, _ string) error {
	if viewer.Role != RoleApprover && viewer.Role != RoleAdmin {
		return ErrForbidden
	}
	gID, ok := uid(grantID)
	if !ok {
		return ErrNotFound
	}
	var artifactID string
	err := s.pool.QueryRow(ctx, `SELECT artifact_id::text FROM registry.share_grants WHERE id = $1`, gID).Scan(&artifactID)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	aID, ok := uid(artifactID)
	if !ok {
		return ErrIllegalState
	}
	var wsID string
	if err := s.pool.QueryRow(ctx, `SELECT workspace_id::text FROM registry.artifacts WHERE id = $1`, aID).Scan(&wsID); err != nil {
		return err
	}
	if viewer.WorkspaceID != wsID {
		return ErrNotFound
	}
	tag, err := s.pool.Exec(ctx, `UPDATE registry.share_grants SET revoked_at = now() WHERE id = $1 AND revoked_at IS NULL`, gID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *PGStore) CreateTombstone(ctx context.Context, viewer Viewer, tb *Tombstone, _ string) error {
	if viewer.Role != RoleAdmin {
		return ErrForbidden
	}
	aID, ok := uid(tb.ArtifactID)
	if !ok {
		return ErrNotFound
	}
	var exists bool
	if err := s.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM registry.artifacts WHERE id = $1)`, aID).Scan(&exists); err != nil {
		return err
	}
	if !exists {
		return ErrNotFound
	}
	var vID pgtype.UUID
	if tb.VersionID != "" {
		vID, ok = uid(tb.VersionID)
		if !ok {
			return ErrNotFound
		}
	}
	now := time.Now().UTC()
	_, err := s.pool.Exec(ctx, `INSERT INTO registry.tombstones (artifact_id, version_id, reason, detail, tombstoned_by, at)
		VALUES ($1,$2,$3,$4,$5,$6)
		ON CONFLICT (artifact_id, coalesce(version_id, '00000000-0000-0000-0000-000000000000'::uuid))
		DO UPDATE SET reason = EXCLUDED.reason, detail = EXCLUDED.detail, tombstoned_by = EXCLUDED.tombstoned_by, at = EXCLUDED.at`,
		aID, vID, tb.Reason, tb.Detail, tb.TombstonedBy, now)
	tb.At = now
	return err
}

func (s *PGStore) GetTombstone(ctx context.Context, artifactID, versionID string) (*Tombstone, error) {
	aID, ok := uid(artifactID)
	if !ok {
		return nil, ErrNotFound
	}
	scan := func(row pgx.Row) (*Tombstone, error) {
		tb := &Tombstone{ArtifactID: artifactID}
		if err := row.Scan(&tb.Reason, &tb.Detail, &tb.TombstonedBy, &tb.At); err != nil {
			return nil, err
		}
		return tb, nil
	}
	if versionID != "" {
		vID, vOK := uid(versionID)
		if !vOK {
			return nil, ErrNotFound
		}
		tb, err := scan(s.pool.QueryRow(ctx, `SELECT reason, detail, tombstoned_by, at FROM registry.tombstones
			WHERE artifact_id = $1 AND version_id = $2`, aID, vID))
		if err == nil {
			tb.VersionID = versionID
			return tb, nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return nil, err
		}
	}
	tb, err := scan(s.pool.QueryRow(ctx, `SELECT reason, detail, tombstoned_by, at FROM registry.tombstones
		WHERE artifact_id = $1 AND version_id IS NULL`, aID))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return tb, nil
}

func (s *PGStore) SetPolicyState(ctx context.Context, versionID, state, _ string) error {
	if state != PolicyClear && state != PolicyPending {
		return fmt.Errorf("%w: state must be clear or pending", ErrIllegalState)
	}
	id, ok := uid(versionID)
	if !ok {
		return ErrNotFound
	}
	tag, err := s.pool.Exec(ctx, `UPDATE registry.artifact_versions SET policy_state = $1 WHERE id = $2`, state, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *PGStore) UpsertVerification(ctx context.Context, v *Verification) error {
	id, ok := uid(v.VersionID)
	if !ok {
		return ErrNotFound
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	var exists bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM registry.artifact_versions WHERE id = $1)`, id).Scan(&exists); err != nil {
		return err
	}
	if !exists {
		return ErrNotFound
	}
	var prev []byte
	err = tx.QueryRow(ctx, `SELECT scan_summary FROM registry.verifications WHERE version_id = $1`, id).Scan(&prev)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO registry.verifications
		(version_id, cosign_status, cosign_details, sbom_digest, sbom_mt, provenance_digest, provenance_status, scan_summary)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
		ON CONFLICT (version_id) DO UPDATE SET cosign_status = EXCLUDED.cosign_status, cosign_details = EXCLUDED.cosign_details,
			sbom_digest = EXCLUDED.sbom_digest, sbom_mt = EXCLUDED.sbom_mt, provenance_digest = EXCLUDED.provenance_digest,
			provenance_status = EXCLUDED.provenance_status, scan_summary = EXCLUDED.scan_summary, verified_at = now()`,
		id, orStr(v.CosignStatus, CosignUnsigned), v.CosignDetails, nstr(v.SBOMDigest), nstr(v.SBOMMT),
		nstr(v.ProvenanceDigest), orStr(v.ProvenanceStatus, ProvenanceAbsent), v.ScanSummary); err != nil {
		return err
	}
	if len(v.ScanSummary) > 0 && !bytes.Equal(prev, v.ScanSummary) {
		at, perr := ScanSummaryTime(v.ScanSummary)
		if perr != nil {
			at = time.Now().UTC()
		}
		if _, err := tx.Exec(ctx, `INSERT INTO registry.scan_history (version_id, scan_summary, scanned_at) VALUES ($1,$2,$3)`,
			id, v.ScanSummary, at); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

func (s *PGStore) AppendAudit(ctx context.Context, e *AuditEntry) error {
	var ws pgtype.UUID
	if u, ok := uid(e.WorkspaceID); ok {
		ws = u
	}
	now := time.Now().UTC()
	_, err := s.pool.Exec(ctx, `INSERT INTO registry.registry_audit (at, actor, workspace_id, action, subject, outcome, detail, request_id)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
		now, e.Actor, ws, e.Action, e.Subject, e.Outcome, e.Detail, e.RequestID)
	e.At = now
	return err
}

func (s *PGStore) Search(ctx context.Context, viewer Viewer, sq SearchQuery) (*SearchResult, error) {
	limit := sq.Limit
	if limit <= 0 || limit > 100 {
		limit = 50
	}
	var cursor struct {
		R float64 `json:"r"`
		I string  `json:"i"`
	}
	if sq.Cursor != "" {
		raw, err := base64.StdEncoding.DecodeString(sq.Cursor)
		if err != nil {
			return nil, fmt.Errorf("cursor: %w", ErrIllegalState)
		}
		if json.Unmarshal(raw, &cursor) != nil {
			return nil, fmt.Errorf("cursor: %w", ErrIllegalState)
		}
	}
	b := &qb{}
	// Param order must match the p() calls below: vis adds $1/$2.
	vis := b.vis(viewer, ScopeRead)
	tP := b.p(sq.Type)
	cP := b.p(sq.Curation)
	sP := b.p(sq.SigVerified)
	// Conjunctive labels: every requested label must exist on the
	// latest version. Bound after sP so placeholder order matches the text.
	labelCond := ""
	for _, l := range sq.Labels {
		lP := b.p(l)
		labelCond += `
	  AND EXISTS (SELECT 1 FROM registry.artifact_labels l
	        WHERE l.version_id = v.id AND l.label = ` + lP + `)`
	}
	query := `WITH base AS MATERIALIZED (
		SELECT a.id, a.workspace_id, a.type, a.name, a.description, a.deprecated, a.created_at, a.updated_at,
			coalesce(c.status, '` + CurationCommunity + `') AS curation,
			(SELECT v.id FROM registry.artifact_versions v
			  WHERE v.artifact_id = a.id
			    AND NOT EXISTS (SELECT 1 FROM registry.tombstones t
			      WHERE t.artifact_id = v.artifact_id AND (t.version_id = v.id OR t.version_id IS NULL))
			  ORDER BY v.published_at DESC LIMIT 1) AS latest_vid
		FROM registry.artifacts a
		LEFT JOIN registry.curations c ON c.artifact_id = a.id
		WHERE ` + vis + `
	)
	SELECT b.id::text, b.workspace_id::text, b.type, b.name, coalesce(b.description,''), b.deprecated,
		b.created_at, b.updated_at, b.curation, b.latest_vid::text, v.version, v.digest, v.manifest_mt,
		v.config_digest, v.size_bytes, v.layer_count, v.published_by, v.published_at, v.policy_state,
		coalesce(x.cosign_status, '` + CosignUnsigned + `')
	FROM base b
	JOIN registry.artifact_versions v ON v.id = b.latest_vid
	LEFT JOIN registry.verifications x ON x.version_id = v.id
	WHERE (` + tP + ` = '' OR b.type = ` + tP + `)
	  AND (` + cP + ` = '' OR b.curation = ` + cP + `)
	  AND (` + sP + ` = false OR coalesce(x.cosign_status, 'unsigned') = 'verified')` + labelCond

	rows, err := s.pool.Query(ctx, query, b.args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	type row struct {
		a         Artifact
		ver       Version
		cur       string
		cosign    string
		latestVID string
	}
	var rowsAll []row
	for rows.Next() {
		var r row
		var typ string
		var desc sql.Null[string]
		if err := rows.Scan(&r.a.ID, &r.a.WorkspaceID, &typ, &r.a.Name, &desc, &r.a.Deprecated,
			&r.a.CreatedAt, &r.a.UpdatedAt, &r.cur, &r.latestVID, &r.ver.Version, &r.ver.Digest,
			&r.ver.ManifestMT, &r.ver.ConfigDigest, &r.ver.SizeBytes, &r.ver.LayerCount,
			&r.ver.PublishedBy, &r.ver.PublishedAt, &r.ver.PolicyState, &r.cosign); err != nil {
			return nil, err
		}
		r.a.Type = spec.Type(typ)
		r.a.Description = desc.V
		rowsAll = append(rowsAll, r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	labels := map[string][]string{}
	ids := make([]string, 0, len(rowsAll))
	for _, r := range rowsAll {
		ids = append(ids, r.latestVID)
	}
	lb := &qb{}
	lrows, err := s.pool.Query(ctx, `SELECT version_id::text, label FROM registry.artifact_labels
		WHERE version_id::text = ANY(`+lb.p(ids)+`)`, lb.args...)
	if err != nil {
		return nil, err
	}
	defer lrows.Close()
	for lrows.Next() {
		var vid, l string
		if err := lrows.Scan(&vid, &l); err != nil {
			return nil, err
		}
		labels[vid] = append(labels[vid], l)
	}
	if err := lrows.Err(); err != nil {
		return nil, err
	}

	ql := strings.ToLower(sq.Q)
	type scored struct {
		row
		score float64
	}
	var matched []scored
	for _, r := range rowsAll {
		sc := score(ql, &r.a, labels[r.latestVID])
		if sq.Q != "" && sc <= 0 {
			continue
		}
		matched = append(matched, scored{row: r, score: sc})
	}
	sort.Slice(matched, func(i, j int) bool {
		if matched[i].score != matched[j].score {
			return matched[i].score > matched[j].score
		}
		return matched[i].a.ID < matched[j].a.ID
	})

	// Cursor: strictly-after (score, id); a cursor that matches no page
	// boundary is tampering or staleness (ErrIllegalState).
	start := 0
	if sq.Cursor != "" {
		found := false
		for i, m := range matched {
			if m.score == cursor.R && m.a.ID == cursor.I {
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
	for _, m := range matched {
		facets.Types[string(m.a.Type)]++
		facets.Curations[m.cur]++
		if m.cosign == CosignVerified {
			facets.SigVerified++
		}
		for _, l := range labels[m.latestVID] {
			facets.Labels[l]++
		}
	}

	end := start + limit
	next := ""
	if start < len(matched) && end < len(matched) {
		next = encodeCursor(matched[end].score, matched[end].a.ID)
	}
	if start > len(matched) {
		start = len(matched)
	}
	if end > len(matched) {
		end = len(matched)
	}
	items := []SearchItem{}
	for _, m := range matched[start:end] {
		items = append(items, SearchItem{Artifact: &m.a, Latest: &m.ver, Curation: m.cur, CosignStatus: m.cosign, Score: m.score})
	}
	return &SearchResult{Items: items, Facets: facets, NextCursor: next}, nil
}

func (s *PGStore) LoadIdempotency(ctx context.Context, key string) (status int, body []byte, ok bool, err error) {
	err = s.pool.QueryRow(ctx,
		`SELECT status_code, body FROM registry.idempotency WHERE key = $1`, key,
	).Scan(&status, &body)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, nil, false, nil
	}
	if err != nil {
		return 0, nil, false, err
	}
	return status, body, true, nil
}

// SaveIdempotency is a conditional insert: ON CONFLICT DO NOTHING makes
// the first writer per key authoritative, and a lost race is an intentional
// silent no-op — the authoritative replay is already stored. Both outcomes
// return nil.
func (s *PGStore) SaveIdempotency(ctx context.Context, key string, status int, body []byte) error {
	ct, err := s.pool.Exec(ctx,
		`INSERT INTO registry.idempotency (key, status_code, body) VALUES ($1, $2, $3)
		 ON CONFLICT (key) DO NOTHING`,
		key, status, body)
	if err != nil {
		return err
	}
	if ct.RowsAffected() == 0 {
		// Lost the race: an authoritative replay already exists for this key.
		return nil
	}
	return nil
}

// SessionStateCounts returns current publish session counts by state.
func (s *PGStore) SessionStateCounts(ctx context.Context) (map[string]int, error) {
	rows, err := s.pool.Query(ctx, `SELECT state, count(*) FROM registry.publish_sessions GROUP BY state`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var state string
		var n int
		if err := rows.Scan(&state, &n); err != nil {
			return nil, err
		}
		out[state] = n
	}
	return out, rows.Err()
}

// ExpireSessions marks validating/validated sessions past their TTL expired.
func (s *PGStore) ExpireSessions(ctx context.Context, now time.Time) (int, error) {
	ct, err := s.pool.Exec(ctx, `UPDATE registry.publish_sessions SET state = 'expired'
		WHERE state IN ('validating','validated') AND expires_at < $1`, now.UTC())
	if err != nil {
		return 0, err
	}
	return int(ct.RowsAffected()), nil
}

// PruneRetention removes failed/expired sessions older than 7 d and usage
// windows older than 48 h (§6.5).
func (s *PGStore) PruneRetention(ctx context.Context, now time.Time) (RetentionResult, error) {
	var res RetentionResult
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return res, err
	}
	defer tx.Rollback(ctx)
	ct, err := tx.Exec(ctx, `DELETE FROM registry.publish_sessions
		WHERE state IN ('failed','expired') AND created_at < $1`, now.Add(-7*24*time.Hour).UTC())
	if err != nil {
		return res, err
	}
	res.Sessions = ct.RowsAffected()
	ct, err = tx.Exec(ctx, `DELETE FROM registry.publish_usage WHERE window_start < $1`, now.Add(-48*time.Hour).UTC())
	if err != nil {
		return res, err
	}
	res.UsageWindows = ct.RowsAffected()
	return res, tx.Commit(ctx)
}

// ListCommittedSessions returns the newest committed sessions for tag-drift
// reconciliation.
func (s *PGStore) ListCommittedSessions(ctx context.Context, limit int) ([]PublishSession, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := s.pool.Query(ctx, `SELECT id::text, workspace_id::text, artifact_key, version, state, spec_digest,
		manifest_digest, validation_report, requested_by, created_at, expires_at, committed_at
		FROM registry.publish_sessions WHERE state = 'committed'
		ORDER BY created_at DESC, id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []PublishSession{}
	for rows.Next() {
		sess, err := scanSession(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *sess)
	}
	return out, rows.Err()
}

// ListStaleVerifications selects versions whose scan is missing or older
// than olderThan for the budgeted nightly rescan sweep (§6.1).
func (s *PGStore) ListStaleVerifications(ctx context.Context, olderThan time.Time, limit int) ([]ScanTarget, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := s.pool.Query(ctx, `SELECT v.id::text, a.workspace_id::text, a.type, a.name, v.digest, x.scan_summary
		FROM registry.artifact_versions v
		JOIN registry.artifacts a ON a.id = v.artifact_id
		LEFT JOIN registry.verifications x ON x.version_id = v.id
		WHERE NOT EXISTS (SELECT 1 FROM registry.tombstones t
			WHERE t.artifact_id = v.artifact_id AND (t.version_id = v.id OR t.version_id IS NULL))
		ORDER BY v.published_at ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ScanTarget{}
	for rows.Next() {
		var t ScanTarget
		var typ string
		var summary []byte
		if err := rows.Scan(&t.VersionID, &t.WorkspaceID, &typ, &t.Name, &t.Digest, &summary); err != nil {
			return nil, err
		}
		t.Type = spec.Type(typ)
		stale := len(summary) == 0
		if !stale {
			if at, err := ScanSummaryTime(summary); err != nil || at.Before(olderThan) {
				stale = true
			}
		}
		if stale {
			out = append(out, t)
			if len(out) >= limit {
				break
			}
		}
	}
	return out, rows.Err()
}

// AuditHeadHash returns the hash over all audit rows in append order.
func (s *PGStore) AuditHeadHash(ctx context.Context) (string, error) {
	rows, err := s.pool.Query(ctx, `SELECT at, actor, workspace_id::text, action, subject, outcome, detail, coalesce(request_id,'')
		FROM registry.registry_audit ORDER BY id`)
	if err != nil {
		return "", err
	}
	defer rows.Close()
	var entries []AuditEntry
	for rows.Next() {
		var e AuditEntry
		var ws sql.Null[string]
		if err := rows.Scan(&e.At, &e.Actor, &ws, &e.Action, &e.Subject, &e.Outcome, &e.Detail, &e.RequestID); err != nil {
			return "", err
		}
		e.WorkspaceID = ws.V
		entries = append(entries, e)
	}
	if err := rows.Err(); err != nil {
		return "", err
	}
	return HashAuditEntries(entries), nil
}
