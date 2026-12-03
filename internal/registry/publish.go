package registry

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/weftplane/weftplane-registry/internal/oci"
	"github.com/weftplane/weftplane-registry/internal/spec"
	"github.com/weftplane/weftplane-registry/internal/store"
	"github.com/weftplane/weftplane-registry/internal/verify"
)

// publishReport is the machine-readable validation report persisted on the
// session (§4.4 validation_report) and returned to Core.
type publishReport struct {
	Referrals *spec.ReferralReport `json:"referrals"`
	Labels    []string             `json:"labels"`
	Channels  []string             `json:"channels"`
}

type pushPlan struct {
	Repo             string   `json:"repo"`
	VersionTag       string   `json:"versionTag"`
	Channels         []string `json:"channels,omitempty"`
	MaxArtifactBytes int64    `json:"maxArtifactBytes"`
	MaxLayerBytes    int64    `json:"maxLayerBytes"`
	MaxLayers        int      `json:"maxLayers"`
}

type sessionDTO struct {
	ID             string `json:"id"`
	WorkspaceID    string `json:"workspaceId"`
	ArtifactKey    string `json:"artifactKey"`
	Version        string `json:"version"`
	State          string `json:"state"`
	SpecDigest     string `json:"specDigest"`
	ManifestDigest string `json:"manifestDigest,omitempty"`
	RequestedBy    string `json:"requestedBy"`
	CreatedAt      string `json:"createdAt"`
	ExpiresAt      string `json:"expiresAt"`
	CommittedAt    string `json:"committedAt,omitempty"`
}

func sessionOf(s *store.PublishSession) sessionDTO {
	dto := sessionDTO{
		ID: s.ID, WorkspaceID: s.WorkspaceID, ArtifactKey: s.ArtifactKey,
		Version: s.Version, State: s.State, SpecDigest: s.SpecDigest,
		ManifestDigest: s.ManifestDigest, RequestedBy: s.RequestedBy,
		CreatedAt: s.CreatedAt.UTC().Format(time.RFC3339),
		ExpiresAt: s.ExpiresAt.UTC().Format(time.RFC3339),
	}
	if s.CommittedAt != nil {
		dto.CommittedAt = s.CommittedAt.UTC().Format(time.RFC3339)
	}
	return dto
}

func descriptorView(d *spec.Descriptor) (name, version string, labels []string) {
	switch {
	case d.Agent != nil:
		return d.Agent.Name, d.Agent.Version, d.Agent.Labels
	case d.MCP != nil:
		return d.MCP.Name, d.MCP.Version, d.MCP.Labels
	case d.Skill != nil:
		return d.Skill.Name, d.Skill.Version, d.Skill.Labels
	case d.Prompt != nil:
		return d.Prompt.Name, d.Prompt.Version, d.Prompt.Labels
	}
	return "", "", nil
}

func descriptorReferrals(d *spec.Descriptor) []spec.Referral {
	var refs []spec.Referral
	if d.Agent != nil && d.Agent.References != nil {
		r := d.Agent.References
		refs = append(refs, r.Tools...)
		refs = append(refs, r.MCP...)
		refs = append(refs, r.Skills...)
		refs = append(refs, r.Prompts...)
		refs = append(refs, r.SubAgents...)
	}
	if d.Skill != nil {
		refs = append(refs, d.Skill.RequiredTools...)
	}
	return refs
}

// sessionOwned loads a session and applies workspace-scoped 404 semantics:
// a session from another workspace is invisible (no cross-workspace oracle).
func (s *Server) sessionOwned(w http.ResponseWriter, r *http.Request, v store.Viewer) (*store.PublishSession, bool) {
	sess, err := s.Store.GetSession(r.Context(), r.PathValue("id"))
	if s.storeErr(w, err) {
		return nil, false
	}
	if sess.WorkspaceID != v.WorkspaceID {
		writeProblem(w, http.StatusNotFound, PNotFound, "not found", nil)
		return nil, false
	}
	return sess, true
}

// sessionExpired rejects expired-but-unswept sessions.
func sessionExpired(sess *store.PublishSession, now time.Time) bool {
	return sess.ExpiresAt.Before(now)
}

func (s *Server) handleSessionCreate(w http.ResponseWriter, r *http.Request) {
	v, ok := s.requireWorkspace(w, r, r.PathValue("ws"))
	if !ok {
		return
	}
	if v.Role != store.RolePublisher && v.Role != store.RoleAdmin {
		writeProblem(w, http.StatusForbidden, PForbidden, "insufficient role", nil)
		return
	}
	if !s.requireBackendUp(w) {
		return
	}
	var req struct {
		Type       string          `json:"type"`
		Name       string          `json:"name"`
		Version    string          `json:"version"`
		Descriptor json.RawMessage `json:"descriptor"`
		Channels   []string        `json:"channels"`
	}
	if err := decodeStrict(r, &req, 2<<20); err != nil {
		writeProblem(w, http.StatusBadRequest, PStrictSchema, err.Error(), nil)
		return
	}
	t, err := spec.ValidateType(req.Type)
	if err != nil {
		writeProblem(w, http.StatusUnprocessableEntity, PValidationFailed, err.Error(), nil)
		return
	}
	if err := spec.ValidateName(req.Name); err != nil {
		writeProblem(w, http.StatusUnprocessableEntity, PValidationFailed, err.Error(), nil)
		return
	}
	d, err := spec.ParseDescriptor(req.Descriptor, t)
	if err != nil {
		writeProblem(w, http.StatusUnprocessableEntity, PValidationFailed, err.Error(),
			map[string]any{"stage": "shape"})
		return
	}
	name, version, labels := descriptorView(d)
	if name != req.Name || version != req.Version {
		writeProblem(w, http.StatusUnprocessableEntity, PValidationFailed,
			"request name/version must match the descriptor", nil)
		return
	}
	channels := dedupe(req.Channels)
	for _, c := range channels {
		if err := spec.ValidateChannelTag(spec.ChannelTag(c)); err != nil {
			writeProblem(w, http.StatusUnprocessableEntity, PValidationFailed, err.Error(), nil)
			return
		}
	}

	// Quotas: rate window, open sessions.
	q, err := s.Store.GetQuotas(r.Context(), v.WorkspaceID)
	if s.storeErr(w, err) {
		return
	}
	windowStart := s.now().UTC().Truncate(time.Hour)
	n, err := s.Store.CountPublishes(r.Context(), v.WorkspaceID, windowStart)
	if s.storeErr(w, err) {
		return
	}
	if n+1 > q.PublishesPerHour {
		w.Header().Set("Retry-After", retryAfterTopOfHour(s.now()))
		writeProblem(w, http.StatusTooManyRequests, PQuotaExceeded, "publishes_per_hour exceeded",
			map[string]any{"quotaKey": "publishes_per_hour"})
		return
	}
	open, err := s.Store.CountOpenSessions(r.Context(), v.WorkspaceID)
	if s.storeErr(w, err) {
		return
	}
	if open >= q.MaxOpenSessions {
		w.Header().Set("Retry-After", "300")
		writeProblem(w, http.StatusTooManyRequests, PQuotaExceeded, "max_open_sessions exceeded",
			map[string]any{"quotaKey": "max_open_sessions"})
		return
	}

	// Workspace backend mapping must exist (fail closed, §4.1).
	wsRec, err := s.Store.GetWorkspace(r.Context(), v.WorkspaceID)
	if errors.Is(err, store.ErrNotFound) || errors.Is(err, store.ErrNoWorkspace) {
		writeProblem(w, http.StatusUnprocessableEntity, PValidationFailed, "no backend mapping for workspace", nil)
		return
	}
	if s.storeErr(w, err) {
		return
	}
	repo := spec.RepoPath(wsRec.BackendNS, t, name)

	// Referral resolution scoped to the publishing workspace.
	refs := descriptorReferrals(d)
	report := publishReport{
		Referrals: spec.ValidateReferrals(refs, wsResolver{s: s, ws: v.WorkspaceID}, v.WorkspaceID),
		Labels:    labels,
		Channels:  channels,
	}
	if report.Referrals.Failures > 0 {
		raw, _ := json.Marshal(report.Referrals)
		writeProblem(w, http.StatusUnprocessableEntity, PValidationFailed, "referral validation failed",
			map[string]any{"stage": "referrals", "report": json.RawMessage(raw)})
		return
	}

	sess := &store.PublishSession{
		ID:          store.NewUUID(),
		WorkspaceID: v.WorkspaceID,
		ArtifactKey: string(t) + "/" + name,
		Version:     version,
		State:       store.SessionValidating,
		SpecDigest:  spec.SHA256Hex(req.Descriptor),
		RequestedBy: actorOf(v),
		CreatedAt:   s.now().UTC(),
		ExpiresAt:   s.now().UTC().Add(30 * time.Minute),
	}
	reportRaw, _ := json.Marshal(report)
	sess.ValidationReport = reportRaw
	if err := s.Store.CreateSession(r.Context(), sess); s.storeErr(w, err) {
		return
	}
	if _, err := s.Store.BumpPublishUsage(r.Context(), v.WorkspaceID, windowStart); err != nil {
		s.Log.Error("publish usage bump failed", "err", err)
	}
	s.audit(v, "publish.validate", sess.ArtifactKey+"@"+version, "allowed",
		map[string]any{"sessionId": sess.ID}, requestIDOf(r))
	writeJSON(w, http.StatusCreated, map[string]any{
		"session": sessionOf(sess),
		"report":  report,
		"pushPlan": pushPlan{
			Repo: repo, VersionTag: spec.VersionTag(version), Channels: channels,
			MaxArtifactBytes: q.MaxArtifactBytes, MaxLayerBytes: q.MaxLayerBytes, MaxLayers: q.MaxLayers,
		},
	})
}

func retryAfterTopOfHour(now time.Time) string {
	next := now.UTC().Truncate(time.Hour).Add(time.Hour)
	return fmt.Sprintf("%d", int(next.Sub(now).Seconds())+1)
}

func dedupe(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// wsResolver adapts store.ResolveReferral to spec.Resolver, scoped to the
// publishing workspace (referrals never use grants).
type wsResolver struct {
	s  *Server
	ws string
}

func (r wsResolver) Resolve(t spec.Type, name, version, digest string) (string, string, string, string) {
	return r.s.Store.ResolveReferral(context.Background(), r.ws, t, name, version, digest)
}

func (s *Server) handleSessionGet(w http.ResponseWriter, r *http.Request) {
	v, ok := s.requireRole(w, r, store.RolePublisher, store.RoleAdmin)
	if !ok {
		return
	}
	sess, ok := s.sessionOwned(w, r, v)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"session": sessionOf(sess)})
}

func (s *Server) handleSessionCancel(w http.ResponseWriter, r *http.Request) {
	v, ok := s.requireRole(w, r, store.RolePublisher, store.RoleAdmin)
	if !ok {
		return
	}
	sess, ok := s.sessionOwned(w, r, v)
	if !ok {
		return
	}
	if sess.State != store.SessionValidating && sess.State != store.SessionValidated {
		writeProblem(w, http.StatusConflict, PSessionState, "session in state "+sess.State+" cannot be cancelled", nil)
		return
	}
	sess.State = store.SessionFailed
	if err := s.Store.UpdateSession(r.Context(), sess); s.storeErr(w, err) {
		return
	}
	s.audit(v, "publish.cancel", sess.ArtifactKey+"@"+sess.Version, "allowed", nil, requestIDOf(r))
	writeJSON(w, http.StatusOK, map[string]any{"session": sessionOf(sess)})
}

func (s *Server) handleSessionManifest(w http.ResponseWriter, r *http.Request) {
	v, ok := s.requireRole(w, r, store.RolePublisher, store.RoleAdmin)
	if !ok {
		return
	}
	if !s.requireBackendUp(w) {
		return
	}
	sess, ok := s.sessionOwned(w, r, v)
	if !ok {
		return
	}
	if sessionExpired(sess, s.now()) {
		writeProblem(w, http.StatusGone, PSessionExpired, "session expired", nil)
		return
	}
	if sess.State != store.SessionValidating {
		writeProblem(w, http.StatusConflict, PSessionState, "session must be validating", nil)
		return
	}
	var req struct {
		ManifestDigest string `json:"manifestDigest"`
	}
	if err := decodeStrict(r, &req, 16<<10); err != nil {
		writeProblem(w, http.StatusBadRequest, PStrictSchema, err.Error(), nil)
		return
	}
	t, name, _ := splitArtifactKey(sess.ArtifactKey)
	repo, err := s.repoFor(r.Context(), &store.Artifact{WorkspaceID: sess.WorkspaceID, Type: t, Name: name})
	if s.storeErr(w, err) {
		return
	}
	mf, computed, err := s.Backend.PullManifest(r.Context(), repo, req.ManifestDigest)
	if errors.Is(err, oci.ErrNotFound) || (err == nil && computed != req.ManifestDigest) {
		writeProblem(w, http.StatusUnprocessableEntity, PValidationFailed, "manifest not found in backend at reported digest", nil)
		return
	}
	if s.storeErr(w, err) {
		return
	}
	if mf.Config.Digest == "" {
		writeProblem(w, http.StatusUnprocessableEntity, PValidationFailed,
			"manifest carries no config: OCI indexes and attachment manifests are not publishable artifacts (§3.4)", nil)
		return
	}

	// Config blob = descriptor; must match the spec digest pinned at
	// validate time, then the manifest is reconciled against it (§6.1 step 6).
	cfgBlob, err := s.Backend.PullBlob(r.Context(), repo, mf.Config.Digest)
	if s.storeErr(w, err) {
		return
	}
	if spec.SHA256Hex(cfgBlob) != sess.SpecDigest {
		writeProblem(w, http.StatusUnprocessableEntity, PValidationFailed, "config blob does not match the session spec digest", nil)
		return
	}
	if _, err := spec.ParseDescriptor(cfgBlob, t); err != nil {
		writeProblem(w, http.StatusUnprocessableEntity, PValidationFailed, "config blob is not a valid descriptor", nil)
		return
	}
	if errs := spec.ReconcileManifest(mf, t, spec.SHA256Hex(cfgBlob)); len(errs) > 0 {
		raw, _ := json.Marshal(errs)
		writeProblem(w, http.StatusUnprocessableEntity, PValidationFailed, "manifest does not satisfy the declared spec",
			map[string]any{"errors": json.RawMessage(raw)})
		return
	}

	// Blob presence and workspace quota caps.
	q, err := s.Store.GetQuotas(r.Context(), sess.WorkspaceID)
	if s.storeErr(w, err) {
		return
	}
	total := mf.Config.Size
	for _, l := range mf.Layers {
		exists, err := s.Backend.BlobExists(r.Context(), repo, l.Digest)
		if s.storeErr(w, err) {
			return
		}
		if !exists {
			writeProblem(w, http.StatusUnprocessableEntity, PValidationFailed, "layer blob missing in backend: "+l.Digest, nil)
			return
		}
		if l.Size > q.MaxLayerBytes {
			writeProblem(w, http.StatusUnprocessableEntity, PValidationFailed, "layer exceeds max_layer_bytes quota", nil)
			return
		}
		total += l.Size
	}
	if total > q.MaxArtifactBytes {
		writeProblem(w, http.StatusUnprocessableEntity, PValidationFailed, "artifact exceeds max_artifact_bytes quota", nil)
		return
	}

	sess.State = store.SessionValidated
	sess.ManifestDigest = computed
	if err := s.Store.UpdateSession(r.Context(), sess); s.storeErr(w, err) {
		return
	}
	s.audit(v, "publish.manifest", sess.ArtifactKey+"@"+sess.Version, "allowed", nil, requestIDOf(r))
	writeJSON(w, http.StatusOK, map[string]any{"session": sessionOf(sess)})
}

func splitArtifactKey(key string) (spec.Type, string, error) {
	for _, t := range []spec.Type{spec.TypeAgent, spec.TypeMCP, spec.TypeSkill, spec.TypePrompt} {
		prefix := string(t) + "/"
		if len(key) > len(prefix) && key[:len(prefix)] == prefix {
			return t, key[len(prefix):], nil
		}
	}
	return "", "", fmt.Errorf("malformed artifact key %q", key)
}

func (s *Server) handleSessionCommit(w http.ResponseWriter, r *http.Request) {
	v, ok := s.requireRole(w, r, store.RolePublisher, store.RoleAdmin)
	if !ok {
		return
	}
	if !s.requireBackendUp(w) {
		return
	}
	key := idempotencyKey(v.WorkspaceID, r)
	if key != "" {
		// Replay storage lives in the Store, so replays are
		// cross-replica and byte-identical.
		st, body, ok, err := s.Store.LoadIdempotency(r.Context(), key)
		if s.storeErr(w, err) {
			return
		}
		if ok {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(st)
			_, _ = w.Write(body)
			return
		}
	}
	sess, ok := s.sessionOwned(w, r, v)
	if !ok {
		return
	}
	if sessionExpired(sess, s.now()) {
		writeProblem(w, http.StatusGone, PSessionExpired, "session expired before commit", nil)
		return
	}
	if sess.State != store.SessionValidated {
		writeProblem(w, http.StatusConflict, PSessionState, "session must be validated before commit", nil)
		return
	}
	var req struct {
		PolicyPending bool `json:"policyPending"`
	}
	if err := decodeOptional(r, &req, 4<<10); err != nil {
		writeProblem(w, http.StatusBadRequest, PStrictSchema, err.Error(), nil)
		return
	}

	t, name, _ := splitArtifactKey(sess.ArtifactKey)
	repo, err := s.repoFor(r.Context(), &store.Artifact{WorkspaceID: sess.WorkspaceID, Type: t, Name: name})
	if s.storeErr(w, err) {
		return
	}

	// The adapter is the only actor that pushes tags (§6.1 step 9). Tags are
	// pointed at the already-stored manifest bytes via Retag — re-serializing
	// a parsed manifest could change its digest and detach the version tag
	// from the catalog digest the operator resolves by. The explicit 409
	// check keeps the conflict surfaced as PVersionConflict; Retag's own
	// immutability rule is defense in depth. The parsed manifest is fetched
	// only for commitInput's size/layer count.
	mf, _, err := s.Backend.PullManifest(r.Context(), repo, sess.ManifestDigest)
	if s.storeErr(w, err) {
		return
	}
	if existing, err := s.Backend.ResolveTag(r.Context(), repo, spec.VersionTag(sess.Version)); err == nil && existing != sess.ManifestDigest {
		writeProblem(w, http.StatusConflict, PVersionConflict, "version tag already points elsewhere",
			map[string]any{"existingDigest": existing})
		return
	}
	if _, err := s.Backend.Retag(r.Context(), repo, spec.VersionTag(sess.Version), sess.ManifestDigest); s.storeErr(w, err) {
		return
	}
	var report publishReport
	_ = json.Unmarshal(sess.ValidationReport, &report)
	for _, c := range report.Channels {
		if _, err := s.Backend.Retag(r.Context(), repo, spec.ChannelTag(c), sess.ManifestDigest); s.storeErr(w, err) {
			return
		}
	}

	input := s.commitInput(sess, t, name, report, mf, req.PolicyPending && v.Service == "core")
	ver, conflict, err := s.Store.CommitVersion(r.Context(), input)
	// CommitVersion reports an existing version as a conflict result with a
	// nil err, not via err — checking it inside `if err != nil` is dead.
	if conflict != nil {
		writeProblem(w, http.StatusConflict, PVersionConflict, "version already exists with a different digest",
			map[string]any{"existingDigest": conflict.ExistingDigest})
		return
	}
	if err != nil {
		s.storeErr(w, err)
		return
	}

	// Post-commit verification hook (§6.1): recorded, never decided.
	s.recordVerification(context.Background(), repo, ver)

	s.audit(v, "publish.commit", sess.ArtifactKey+"@"+ver.Version, "allowed",
		map[string]any{"digest": ver.Digest, "versionId": ver.ID}, requestIDOf(r))
	s.emit("io.weftplane.artifact.published", map[string]any{
		"artifactId": ver.ArtifactID, "versionId": ver.ID, "digest": ver.Digest,
		"workspaceId": sess.WorkspaceID, "actor": actorOf(v),
	})
	sess.State = store.SessionCommitted
	sess.CommittedAt = &ver.PublishedAt
	_ = s.Store.UpdateSession(r.Context(), sess)

	body, _ := json.Marshal(map[string]any{"version": versionOf(ver)})
	if key != "" {
		// The commit already happened; a replay-save failure must not
		// degrade the success response, only future replays.
		if err := s.Store.SaveIdempotency(r.Context(), key, http.StatusCreated, body); err != nil {
			s.Log.Warn("idempotency save failed", "err", err)
		}
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_, _ = w.Write(body)
}

// commitInput assembles the CommitInput from the session, the freshly pushed
// manifest, and the stored validation report.
func (s *Server) commitInput(sess *store.PublishSession, t spec.Type, name string, report publishReport, mf *spec.OCIManifest, policyPending bool) *store.CommitInput {
	art := &store.Artifact{WorkspaceID: sess.WorkspaceID, Type: t, Name: name}
	size := mf.Config.Size
	for _, l := range mf.Layers {
		size += l.Size
	}
	tags := []store.TagRow{{Tag: spec.VersionTag(sess.Version), Kind: "version"}}
	for _, c := range report.Channels {
		tags = append(tags, store.TagRow{Tag: spec.ChannelTag(c), Kind: "channel"})
	}
	rows := make([]store.ReferralRow, 0, len(report.Referrals.References))
	for _, e := range report.Referrals.References {
		rows = append(rows, store.ReferralRow{
			Kind: e.Kind, ToName: e.Name,
			ToVersion: e.Requested["version"], ToDigest: e.Requested["digest"],
			ResolvedDigest: e.ResolvedDigest, ReportIndex: e.Index,
		})
	}
	state := store.PolicyClear
	if policyPending {
		state = store.PolicyPending
	}
	now := s.now().UTC()
	return &store.CommitInput{
		Session:  sess,
		Artifact: art,
		Version: &store.Version{
			Version: sess.Version, Digest: sess.ManifestDigest,
			ManifestMT: spec.MediaTypeManifest, ConfigDigest: sess.SpecDigest,
			SizeBytes: size, LayerCount: len(mf.Layers),
			PublishedBy: sess.RequestedBy, PublishedAt: now, PolicyState: state,
		},
		Tags:      tags,
		Labels:    report.Labels,
		Referrals: rows,
	}
}

// recordVerification runs the §7.1 hook against the pushed manifest and
// upserts the result. Signature material is located via the cosign
// attachment conventions (sha256-<hex>.sig tag and the sha256-<hex>
// referrers index); every located layer is an independent bundle candidate.
func (s *Server) recordVerification(ctx context.Context, repo string, ver *store.Version) {
	status, details := verify.StatusError, []byte(`{"findings":["verification hook failed"]}`)
	bundles, found, err := s.Backend.FindSignature(ctx, repo, ver.Digest)
	switch {
	case err != nil:
	case !found:
		status, details = verify.StatusUnsigned, nil
	case s.Verifier.Empty():
		// Material present but no trust anchors configured: the hook
		// cannot evaluate — retriable error (§6.1), never "unsigned".
		status, details = verify.StatusError, []byte(`{"findings":["verification not configured"]}`)
	default:
		material := &verify.Material{Bundles: bundles}
		status, details = verify.Verify(material, ver.Digest, s.Verifier)
	}
	rec := &store.Verification{
		VersionID:        ver.ID,
		CosignStatus:     status,
		CosignDetails:    details,
		ProvenanceStatus: store.ProvenanceAbsent,
		VerifiedAt:       s.now().UTC(),
	}
	if err := s.Store.UpsertVerification(ctx, rec); err != nil {
		s.Log.Error("verification upsert failed", "err", err)
		return
	}
	s.emit("io.weftplane.artifact.verification.updated", map[string]any{
		"versionId": ver.ID, "cosignStatus": status,
	})
}
