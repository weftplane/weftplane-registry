package registry

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/weftplane/weftplane-registry/internal/oci"
	"github.com/weftplane/weftplane-registry/internal/spec"
	"github.com/weftplane/weftplane-registry/internal/store"
)

var (
	uuidRe          = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	workspaceSlugRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,30}[a-z0-9])$`)
)

var allRoles = []string{
	store.RoleViewer, store.RoleDeployer, store.RolePublisher,
	store.RoleApprover, store.RoleAdmin, store.RoleAuditor,
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func limitParam(r *http.Request, def, max int) int {
	raw := r.URL.Query().Get("limit")
	if raw == "" {
		return def
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1 {
		return def
	}
	if n > max {
		return max
	}
	return n
}

func (s *Server) storeErr(w http.ResponseWriter, err error) bool {
	switch {
	case err == nil:
		return false
	case errors.Is(err, store.ErrNotFound):
		// Byte-identical for invisible and absent (no existence oracle).
		writeProblem(w, http.StatusNotFound, PNotFound, "not found", nil)
	case errors.Is(err, store.ErrForbidden):
		writeProblem(w, http.StatusForbidden, PForbidden, "insufficient role", nil)
	case errors.Is(err, store.ErrPolicyPending):
		writeProblem(w, http.StatusUnprocessableEntity, PPolicyPending, "version policy_state is pending", nil)
	case errors.Is(err, store.ErrPrecondition):
		writeProblem(w, http.StatusUnprocessableEntity, PValidationFailed, err.Error(), nil)
	case errors.Is(err, store.ErrIllegalState):
		writeProblem(w, http.StatusUnprocessableEntity, PValidationFailed, err.Error(), nil)
	case errors.Is(err, store.ErrNoWorkspace):
		writeProblem(w, http.StatusUnprocessableEntity, PValidationFailed, "no backend mapping for workspace", nil)
	default:
		var dm *oci.DigestMismatchError
		if errors.As(err, &dm) {
			// Backend integrity event, not a client error: name it precisely
			// in the problem detail and log server-side (F-E, S2 storage leg).
			s.Log.Error("backend digest mismatch", "kind", dm.Kind, "repo", dm.Repo,
				"expected", dm.Expected, "actual", dm.Actual)
			writeProblem(w, http.StatusInternalServerError, PInternal, dm.Error(), nil)
			return true
		}
		writeProblem(w, http.StatusInternalServerError, PInternal, "internal error", nil)
	}
	return true
}

type versionDTO struct {
	ID           string   `json:"id"`
	ArtifactID   string   `json:"artifactId,omitempty"`
	Version      string   `json:"version"`
	Digest       string   `json:"digest"`
	ManifestMT   string   `json:"manifestMediaType"`
	ConfigDigest string   `json:"configDigest"`
	SizeBytes    int64    `json:"sizeBytes"`
	LayerCount   int      `json:"layerCount"`
	PublishedBy  string   `json:"publishedBy"`
	PublishedAt  string   `json:"publishedAt"`
	PolicyState  string   `json:"policyState"`
	Channels     []string `json:"channels,omitempty"`
}

func versionOf(v *store.Version) versionDTO {
	return versionDTO{
		ID: v.ID, ArtifactID: v.ArtifactID, Version: v.Version, Digest: v.Digest, ManifestMT: v.ManifestMT,
		ConfigDigest: v.ConfigDigest, SizeBytes: v.SizeBytes, LayerCount: v.LayerCount,
		PublishedBy: v.PublishedBy, PublishedAt: v.PublishedAt.UTC().Format(time.RFC3339),
		PolicyState: v.PolicyState,
	}
}

// repoFor maps an artifact to its backend repo path (§3.3): the workspace's
// backend namespace + the C3 naming scheme.
func (s *Server) repoFor(ctx context.Context, a *store.Artifact) (string, error) {
	ws, err := s.Store.GetWorkspace(ctx, a.WorkspaceID)
	if err != nil {
		return "", err
	}
	return spec.RepoPath(ws.BackendNS, a.Type, a.Name), nil
}

// ensureExternalHost initializes backends whose external host is discovered
// during authentication (ECR returns proxyEndpoint with the token refresh).
func (s *Server) ensureExternalHost(ctx context.Context) error {
	if s.BackendExternalHost != "" {
		return nil
	}
	if h, ok := s.Backend.(oci.ExternalHoster); ok && h.ExternalHost() != "" {
		return nil
	}
	ens, ok := s.Backend.(oci.HostEnsurer)
	if !ok {
		return nil
	}
	if err := ens.EnsureExternalHost(ctx); err != nil {
		return err
	}
	if h, ok := s.Backend.(oci.ExternalHoster); ok && h.ExternalHost() == "" {
		return errors.New("backend external host unavailable")
	}
	return nil
}

func (s *Server) backendUnavailable(w http.ResponseWriter, err error) {
	s.Log.Error("oci backend unavailable", "err", err)
	writeProblem(w, http.StatusServiceUnavailable, PBackendDown, "oci backend unavailable", nil)
}

// externalRepo prefixes the backend's external host for consumer-facing
// repo references (S2 H-1): the operator and CLI require host-ful refs.
// Adapter push/pull paths and /v2 stay host-less; only response shaping
// adds the host.
func (s *Server) externalRepo(repo string) string {
	host := s.BackendExternalHost
	if host == "" {
		if h, ok := s.Backend.(oci.ExternalHoster); ok {
			host = h.ExternalHost()
		}
	}
	if host == "" {
		return repo
	}
	return host + "/" + repo
}

func (s *Server) handleSearch(w http.ResponseWriter, r *http.Request) {
	v, ok := s.requireRole(w, r, allRoles...)
	if !ok {
		return
	}
	q := store.SearchQuery{
		Q:           r.URL.Query().Get("q"),
		Type:        r.URL.Query().Get("type"),
		Curation:    r.URL.Query().Get("curation"),
		Labels:      r.URL.Query()["label"],
		SigVerified: r.URL.Query().Get("sig") == "verified",
		Limit:       limitParam(r, 20, 100),
		Cursor:      r.URL.Query().Get("cursor"),
	}
	start := time.Now()
	res, err := s.Store.Search(r.Context(), v, q)
	outcome := "ok"
	if err != nil {
		outcome = "error"
	}
	s.metrics.observeSearch(time.Since(start), outcome)
	if s.storeErr(w, err) {
		return
	}
	items := make([]map[string]any, 0, len(res.Items))
	for _, it := range res.Items {
		items = append(items, map[string]any{
			"id":           it.Artifact.ID,
			"type":         string(it.Artifact.Type),
			"name":         it.Artifact.Name,
			"workspaceId":  it.Artifact.WorkspaceID,
			"description":  it.Artifact.Description,
			"deprecated":   it.Artifact.Deprecated,
			"latest":       versionOf(it.Latest),
			"curation":     it.Curation,
			"cosignStatus": it.CosignStatus,
			"score":        it.Score,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"results":    items,
		"facets":     res.Facets,
		"nextCursor": res.NextCursor,
	})
}

// fetchDescriptor pulls the config blob (the descriptor JSON) for a version
// from the backend. In degraded mode callers skip it (catalog-only).
func (s *Server) fetchDescriptor(r *http.Request, a *store.Artifact, ver *store.Version) json.RawMessage {
	if s.Degraded() {
		return nil
	}
	repo, err := s.repoFor(r.Context(), a)
	if err != nil {
		return nil
	}
	mf, _, err := s.Backend.PullManifest(r.Context(), repo, ver.Digest)
	if err != nil {
		return nil
	}
	blob, err := s.Backend.PullBlob(r.Context(), repo, mf.Config.Digest)
	if err != nil {
		return nil
	}
	return json.RawMessage(blob)
}

// fetchReadme pulls the optional first readme layer's text.
func (s *Server) fetchReadme(r *http.Request, a *store.Artifact, ver *store.Version) string {
	if s.Degraded() {
		return ""
	}
	repo, err := s.repoFor(r.Context(), a)
	if err != nil {
		return ""
	}
	mf, _, err := s.Backend.PullManifest(r.Context(), repo, ver.Digest)
	if err != nil || len(mf.Layers) == 0 {
		return ""
	}
	for _, l := range mf.Layers {
		if l.MediaType == "application/vnd.weftplane.readme.v1+markdown" {
			blob, err := s.Backend.PullBlob(r.Context(), repo, l.Digest)
			if err != nil {
				return ""
			}
			return string(blob)
		}
	}
	return ""
}

func (s *Server) handleArtifactDetail(w http.ResponseWriter, r *http.Request) {
	v, ok := s.requireRole(w, r, allRoles...)
	if !ok {
		return
	}
	artID := r.PathValue("artifactId")
	a, err := s.Store.GetArtifactByID(r.Context(), v, artID)
	if s.storeErr(w, err) {
		return
	}
	entries, _, err := s.Store.ListVersions(r.Context(), v, a.ID, 5, "")
	if s.storeErr(w, err) {
		return
	}
	dto := map[string]any{
		"id":          a.ID,
		"type":        string(a.Type),
		"name":        a.Name,
		"workspaceId": a.WorkspaceID,
		"description": a.Description,
		"deprecated":  a.Deprecated,
		"createdAt":   a.CreatedAt.UTC().Format(time.RFC3339),
		"updatedAt":   a.UpdatedAt.UTC().Format(time.RFC3339),
	}
	if len(entries) > 0 {
		latest := entries[0]
		dto["latestVersion"] = versionOf(&latest.Version)
		dto["versions"] = versionEntries(entries)
		if desc := s.fetchDescriptor(r, a, &latest.Version); desc != nil {
			dto["descriptor"] = desc
		}
		if readme := s.fetchReadme(r, a, &latest.Version); readme != "" {
			dto["readme"] = readme
		}
		refs, err := s.Store.GetReferrals(r.Context(), v, latest.ID)
		if !s.storeErr(w, err) {
			dto["referrals"] = referralsOf(refs)
		}
		verif, err := s.Store.GetVerification(r.Context(), v, latest.ID)
		if !s.storeErr(w, err) {
			dto["verification"] = verificationOf(verif)
		}
	}
	cur, err := s.Store.GetCuration(r.Context(), v, a.ID)
	if !s.storeErr(w, err) {
		dto["curation"] = map[string]any{
			"status": cur.Status, "reviewer": cur.Reviewer, "notes": cur.Notes,
			"updatedAt": cur.UpdatedAt.UTC().Format(time.RFC3339),
		}
	}
	if v.Role == store.RoleAdmin {
		grants, err := s.Store.ListGrants(r.Context(), v, a.ID)
		if !s.storeErr(w, err) {
			dto["shareGrants"] = grantsOf(grants)
		}
	}
	writeJSON(w, http.StatusOK, dto)
}

func (s *Server) handleVersions(w http.ResponseWriter, r *http.Request) {
	v, ok := s.requireRole(w, r, allRoles...)
	if !ok {
		return
	}
	entries, next, err := s.Store.ListVersions(r.Context(), v, r.PathValue("artifactId"),
		limitParam(r, 20, 100), r.URL.Query().Get("cursor"))
	if s.storeErr(w, err) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"versions":   versionEntries(entries),
		"nextCursor": next,
	})
}

func versionEntries(entries []store.VersionEntry) []versionDTO {
	out := make([]versionDTO, 0, len(entries))
	for i := range entries {
		dto := versionOf(&entries[i].Version)
		dto.Channels = entries[i].Channels
		out = append(out, dto)
	}
	return out
}

func (s *Server) handleVersionDetail(w http.ResponseWriter, r *http.Request) {
	v, ok := s.requireRole(w, r, allRoles...)
	if !ok {
		return
	}
	artifactID := r.PathValue("artifactId")
	ver, err := s.Store.GetVersion(r.Context(), v, artifactID, r.PathValue("version"))
	if s.storeErr(w, err) {
		return
	}
	// Tombstoned versions are hidden from the catalog list; detail matches.
	if _, err := s.Store.GetTombstone(r.Context(), artifactID, ver.ID); err == nil {
		writeProblem(w, http.StatusNotFound, PNotFound, "not found", nil)
		return
	} else if !errors.Is(err, store.ErrNotFound) {
		s.storeErr(w, err)
		return
	}
	tags, err := s.Store.GetTags(r.Context(), v, ver.ID)
	if s.storeErr(w, err) {
		return
	}
	dto := versionOf(ver)
	for _, t := range tags {
		if t.Kind == "channel" {
			dto.Channels = append(dto.Channels, strings.TrimPrefix(t.Tag, "channel-"))
		}
	}
	writeJSON(w, http.StatusOK, dto)
}

func (s *Server) handleVerification(w http.ResponseWriter, r *http.Request) {
	v, ok := s.requireRole(w, r, allRoles...)
	if !ok {
		return
	}
	ver, err := s.Store.GetVersion(r.Context(), v, r.PathValue("artifactId"), r.PathValue("version"))
	if s.storeErr(w, err) {
		return
	}
	rec, err := s.Store.GetVerification(r.Context(), v, ver.ID)
	if s.storeErr(w, err) {
		return
	}
	writeJSON(w, http.StatusOK, verificationOf(rec))
}

func verificationOf(rec *store.Verification) any {
	if rec == nil {
		return nil
	}
	details := json.RawMessage(rec.CosignDetails)
	if len(details) == 0 {
		details = nil
	}
	scan := json.RawMessage(rec.ScanSummary)
	if len(scan) == 0 {
		scan = nil
	}
	return map[string]any{
		"cosign": map[string]any{
			"status":  rec.CosignStatus,
			"details": details,
		},
		"sbom": map[string]any{
			"digest":    rec.SBOMDigest,
			"mediaType": rec.SBOMMT,
		},
		"provenance": map[string]any{
			"digest": rec.ProvenanceDigest,
			"status": rec.ProvenanceStatus,
		},
		"scan":       scan,
		"verifiedAt": rec.VerifiedAt.UTC().Format(time.RFC3339),
	}
}

func referralsOf(rows []store.ReferralRow) []map[string]any {
	out := make([]map[string]any, 0, len(rows))
	for _, rr := range rows {
		out = append(out, map[string]any{
			"kind": rr.Kind, "name": rr.ToName, "version": rr.ToVersion,
			"digest": rr.ToDigest, "resolvedDigest": rr.ResolvedDigest,
		})
	}
	return out
}

func grantsOf(grants []store.ShareGrant) []map[string]any {
	out := make([]map[string]any, 0, len(grants))
	for _, g := range grants {
		gdto := map[string]any{
			"id": g.ID, "grantedTo": g.GrantedToWorkspace, "scope": g.Scope,
			"grantedBy": g.GrantedBy, "createdAt": g.CreatedAt.UTC().Format(time.RFC3339),
		}
		if g.ExpiresAt != nil {
			gdto["expiresAt"] = g.ExpiresAt.UTC().Format(time.RFC3339)
		}
		if g.RevokedAt != nil {
			gdto["revokedAt"] = g.RevokedAt.UTC().Format(time.RFC3339)
		}
		out = append(out, gdto)
	}
	return out
}

func (s *Server) handleCurationGet(w http.ResponseWriter, r *http.Request) {
	v, ok := s.requireRole(w, r, allRoles...)
	if !ok {
		return
	}
	cur, err := s.Store.GetCuration(r.Context(), v, r.PathValue("artifactId"))
	if s.storeErr(w, err) {
		return
	}
	hist, err := s.Store.GetCurationHistory(r.Context(), v, r.PathValue("artifactId"))
	if s.storeErr(w, err) {
		return
	}
	history := make([]map[string]any, 0, len(hist))
	for _, h := range hist {
		history = append(history, map[string]any{
			"from": h.FromStatus, "to": h.ToStatus, "actor": h.Actor,
			"reason": h.Reason, "at": h.At.UTC().Format(time.RFC3339),
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status": cur.Status, "reviewer": cur.Reviewer, "notes": cur.Notes,
		"updatedAt": cur.UpdatedAt.UTC().Format(time.RFC3339), "history": history,
	})
}

func (s *Server) handleCurationPost(w http.ResponseWriter, r *http.Request) {
	v, ok := s.requireRole(w, r, allRoles...)
	if !ok {
		return
	}
	var req struct {
		To     string `json:"to"`
		Reason string `json:"reason"`
	}
	if err := decodeStrict(r, &req, 64<<10); err != nil {
		writeProblem(w, http.StatusBadRequest, PStrictSchema, err.Error(), nil)
		return
	}
	artID := r.PathValue("artifactId")
	if err := s.preflightCuration(r.Context(), v, artID, req.To); err != nil {
		s.audit(v, "curation.transition", artID, "denied", map[string]any{"to": req.To}, requestIDOf(r))
		s.storeErr(w, err)
		return
	}
	if (req.To == store.CurationVerified && (v.Role == store.RoleApprover || v.Role == store.RoleAdmin)) ||
		(req.To == store.CurationFeatured && v.Role == store.RoleAdmin) {
		if err := s.refreshScanForPromotion(r.Context(), v, artID); err != nil {
			s.Log.Warn("curation scan refresh failed", "artifactId", artID, "to", req.To, "err", err)
			s.audit(v, "curation.transition", artID, "denied", map[string]any{"to": req.To}, requestIDOf(r))
			writeProblem(w, http.StatusUnprocessableEntity, PValidationFailed, "validation failed", nil)
			return
		}
	}
	cur, err := s.Store.TransitionCuration(r.Context(), v, artID, req.To, actorOf(v), req.Reason)
	if s.storeErr(w, err) {
		s.audit(v, "curation.transition", artID, "denied", map[string]any{"to": req.To}, requestIDOf(r))
		return
	}
	s.audit(v, "curation.transition", artID, "allowed", map[string]any{"to": req.To}, requestIDOf(r))
	s.emit("io.weftplane.artifact.curation.changed", map[string]any{
		"artifactId": artID, "to": cur.Status, "actor": actorOf(v),
	})
	writeJSON(w, http.StatusOK, map[string]any{"status": cur.Status, "reviewer": cur.Reviewer})
}

// preflightCuration validates static role, ownership, and state-machine
// legality before any scanner refresh side effect. Publisher review/deprecate
// ownership is left to TransitionCuration when the artifact is not visible so
// foreign-workspace attempts keep the same 403 without scanning.
func (s *Server) preflightCuration(ctx context.Context, v store.Viewer, artifactID, to string) error {
	if !store.CurationTargetStatus(to) {
		return fmt.Errorf("%w: unknown status %q", store.ErrIllegalState, to)
	}
	if !store.CurationRoleAllowed(v.Role, to) {
		return store.ErrForbidden
	}
	a, err := s.Store.GetArtifactByID(ctx, v, artifactID)
	if err != nil {
		if v.Role == store.RolePublisher && (to == store.CurationReviewed || to == store.CurationDeprecated) {
			return nil
		}
		return err
	}
	if (to == store.CurationReviewed || to == store.CurationDeprecated) &&
		v.Role == store.RolePublisher && v.WorkspaceID != a.WorkspaceID {
		return store.ErrForbidden
	}
	cur, err := s.Store.GetCuration(ctx, v, artifactID)
	if err != nil {
		return err
	}
	if !store.CurationTransitionAllowed(cur.Status, to) {
		return fmt.Errorf("%w: %s -> %s", store.ErrIllegalState, cur.Status, to)
	}
	return nil
}

func (s *Server) handleShareList(w http.ResponseWriter, r *http.Request) {
	v, ok := s.requireRole(w, r, store.RoleApprover, store.RoleAdmin)
	if !ok {
		return
	}
	grants, err := s.Store.ListGrants(r.Context(), v, r.PathValue("artifactId"))
	if s.storeErr(w, err) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"grants": grantsOf(grants)})
}

func (s *Server) handleShareCreate(w http.ResponseWriter, r *http.Request) {
	v, ok := s.requireRole(w, r, store.RoleApprover, store.RoleAdmin)
	if !ok {
		return
	}
	var req struct {
		GrantedTo string `json:"grantedTo"`
		Scope     string `json:"scope"`
		ExpiresAt string `json:"expiresAt"`
	}
	if err := decodeStrict(r, &req, 16<<10); err != nil {
		writeProblem(w, http.StatusBadRequest, PStrictSchema, err.Error(), nil)
		return
	}
	if req.Scope != store.ScopeRead && req.Scope != store.ScopeDeploy {
		writeProblem(w, http.StatusUnprocessableEntity, PValidationFailed, "scope must be read or deploy", nil)
		return
	}
	g := &store.ShareGrant{
		ArtifactID:         r.PathValue("artifactId"),
		GrantedToWorkspace: req.GrantedTo,
		GrantedBy:          actorOf(v),
		Scope:              req.Scope,
	}
	if req.ExpiresAt != "" {
		t, err := time.Parse(time.RFC3339, req.ExpiresAt)
		if err != nil {
			writeProblem(w, http.StatusUnprocessableEntity, PValidationFailed, "expiresAt must be RFC 3339", nil)
			return
		}
		g.ExpiresAt = &t
	}
	if err := s.Store.CreateGrant(r.Context(), v, g); s.storeErr(w, err) {
		return
	}
	artID := g.ArtifactID
	s.audit(v, "share.grant", artID, "allowed", map[string]any{"grantedTo": req.GrantedTo, "scope": req.Scope}, requestIDOf(r))
	s.emit("io.weftplane.artifact.shared", map[string]any{
		"artifactId": artID, "grantedTo": req.GrantedTo, "scope": req.Scope,
	})
	writeJSON(w, http.StatusCreated, map[string]any{"id": g.ID, "scope": g.Scope})
}

func (s *Server) handleShareRevoke(w http.ResponseWriter, r *http.Request) {
	v, ok := s.requireRole(w, r, store.RoleApprover, store.RoleAdmin)
	if !ok {
		return
	}
	grantID := r.URL.Query().Get("grantId")
	if grantID == "" {
		writeProblem(w, http.StatusUnprocessableEntity, PValidationFailed, "grantId query parameter required", nil)
		return
	}
	if err := s.Store.RevokeGrant(r.Context(), v, grantID, actorOf(v)); s.storeErr(w, err) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"revoked": grantID})
}

func (s *Server) handleResolve(w http.ResponseWriter, r *http.Request) {
	v, ok := s.requireRole(w, r, allRoles...)
	if !ok {
		return
	}
	q := r.URL.Query()
	t, err := spec.ValidateType(q.Get("type"))
	if err != nil {
		writeProblem(w, http.StatusUnprocessableEntity, PValidationFailed, err.Error(), nil)
		return
	}
	name := q.Get("name")
	sel := store.RefSelector{
		Version: q.Get("version"), Digest: q.Get("digest"), Channel: q.Get("channel"),
	}
	if !exactlyOne(sel.Version, sel.Digest, sel.Channel) {
		writeProblem(w, http.StatusUnprocessableEntity, PValidationFailed, "exactly one of version, digest, channel required", nil)
		return
	}
	ver, a, resolvedAt, err := s.Store.Resolve(r.Context(), v, t, name, sel)
	if err != nil {
		var tb *store.TombstoneError
		if errors.As(err, &tb) {
			writeProblem(w, http.StatusGone, PTombstoned, tb.Detail, map[string]any{
				"reason": tb.Reason, "tombstonedBy": tb.TombstonedBy,
			})
			return
		}
		s.storeErr(w, err)
		return
	}
	repo, err := s.repoFor(r.Context(), a)
	if s.storeErr(w, err) {
		return
	}
	// Degraded catalog-only resolve skips external-host initialization because
	// discovering a lazy host (ECR) requires the backend; if none was learned
	// and BackendExternalHost is unset, repo stays host-less rather than 503.
	// Normal paths require a host and return backend-unavailable.
	if !s.Degraded() {
		if err := s.ensureExternalHost(r.Context()); err != nil {
			s.backendUnavailable(w, err)
			return
		}
	}
	// §5.8.6: the resolved version's own referral set — a gate verifying
	// the artifact it is admitting must see this digest's facts, never the
	// latest version's (S1 F2). Empty means none for this version; there is
	// deliberately no latest-version fallback.
	refs, err := s.Store.GetReferrals(r.Context(), v, ver.ID)
	if s.storeErr(w, err) {
		return
	}
	resp := map[string]any{
		"artifactId":        a.ID,
		"versionId":         ver.ID,
		"version":           ver.Version,
		"digest":            ver.Digest,
		"repo":              s.externalRepo(repo),
		"manifestMediaType": ver.ManifestMT,
		"policyState":       ver.PolicyState,
		"referrals":         referralsOf(refs),
	}
	// §6.4: the channel resolution carries the binding time and the audit
	// record names the resolved tag for release-write traceability.
	var auditDetail map[string]any
	if sel.Channel != "" {
		tag := spec.ChannelTag(sel.Channel)
		resp["resolvedTag"] = tag
		resp["resolvedAt"] = resolvedAt.UTC().Format(time.RFC3339)
		auditDetail = map[string]any{"resolvedTag": tag}
	}
	s.audit(v, "resolve", fmt.Sprintf("%s/%s@%s", t, name, ver.Digest), "allowed", auditDetail, requestIDOf(r))
	writeJSON(w, http.StatusOK, resp)
}

func exactlyOne(vals ...string) bool {
	n := 0
	for _, v := range vals {
		if v != "" {
			n++
		}
	}
	return n == 1
}

func (s *Server) handlePullCredentials(w http.ResponseWriter, r *http.Request) {
	v, ok := s.requireRole(w, r, allRoles...)
	if !ok {
		return
	}
	if !s.requireBackendUp(w) {
		return
	}
	var req struct {
		Type    string `json:"type"`
		Name    string `json:"name"`
		Version string `json:"version"`
		Digest  string `json:"digest"`
		Channel string `json:"channel"`
	}
	if err := decodeStrict(r, &req, 16<<10); err != nil {
		writeProblem(w, http.StatusBadRequest, PStrictSchema, err.Error(), nil)
		return
	}
	t, err := spec.ValidateType(req.Type)
	if err != nil {
		writeProblem(w, http.StatusUnprocessableEntity, PValidationFailed, err.Error(), nil)
		return
	}
	ver, a, _, err := s.Store.Resolve(r.Context(), v, t, req.Name, store.RefSelector{
		Version: req.Version, Digest: req.Digest, Channel: req.Channel,
	})
	if err != nil {
		var tb *store.TombstoneError
		if errors.As(err, &tb) {
			writeProblem(w, http.StatusGone, PTombstoned, tb.Detail, map[string]any{"reason": tb.Reason})
			return
		}
		s.storeErr(w, err)
		return
	}
	repo, err := s.repoFor(r.Context(), a)
	if s.storeErr(w, err) {
		return
	}
	if err := s.ensureExternalHost(r.Context()); err != nil {
		s.backendUnavailable(w, err)
		return
	}
	// No backend adapter implements scoped credential minting; readers use
	// platform-managed pull secrets (§3.2) until native minting lands.
	expires := s.now().UTC().Add(15 * time.Minute)
	s.audit(v, "pull.credentials", fmt.Sprintf("%s/%s@%s", t, req.Name, ver.Digest), "allowed", nil, requestIDOf(r))
	writeJSON(w, http.StatusCreated, map[string]any{
		"repo":      s.externalRepo(repo),
		"digest":    ver.Digest,
		"mode":      "platform-managed",
		"expiresAt": expires.Format(time.RFC3339),
	})
}

func (s *Server) handleQuotas(w http.ResponseWriter, r *http.Request) {
	v, ok := s.requireWorkspace(w, r, r.PathValue("ws"))
	if !ok {
		return
	}
	if v.Role != store.RoleAdmin {
		writeProblem(w, http.StatusForbidden, PForbidden, "insufficient role", nil)
		return
	}
	q, err := s.Store.GetQuotas(r.Context(), v.WorkspaceID)
	if s.storeErr(w, err) {
		return
	}
	open, err := s.Store.CountOpenSessions(r.Context(), v.WorkspaceID)
	if s.storeErr(w, err) {
		return
	}
	windowStart := s.now().UTC().Truncate(time.Hour)
	publishes, err := s.Store.CountPublishes(r.Context(), v.WorkspaceID, windowStart)
	if s.storeErr(w, err) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"publishesPerHour": q.PublishesPerHour,
		"maxArtifactBytes": q.MaxArtifactBytes,
		"maxLayerBytes":    q.MaxLayerBytes,
		"maxLayers":        q.MaxLayers,
		"maxOpenSessions":  q.MaxOpenSessions,
		"usage": map[string]any{
			"publishesThisHour": publishes,
			"openSessions":      open,
			"windowStart":       windowStart.Format(time.RFC3339),
		},
	})
}

func (s *Server) handleTombstoneCreate(w http.ResponseWriter, r *http.Request) {
	v, ok := s.requireRole(w, r, store.RoleAdmin)
	if !ok {
		return
	}
	var req struct {
		ArtifactID string `json:"artifactId"`
		VersionID  string `json:"versionId"`
		Reason     string `json:"reason"`
		Detail     string `json:"detail"`
	}
	if err := decodeStrict(r, &req, 64<<10); err != nil {
		writeProblem(w, http.StatusBadRequest, PStrictSchema, err.Error(), nil)
		return
	}
	switch req.Reason {
	case "security", "license", "author-request", "admin", "retention":
	default:
		writeProblem(w, http.StatusUnprocessableEntity, PValidationFailed, "unknown tombstone reason", nil)
		return
	}
	tb := &store.Tombstone{
		ArtifactID: req.ArtifactID, VersionID: req.VersionID,
		Reason: req.Reason, Detail: req.Detail, TombstonedBy: actorOf(v),
	}
	if err := s.Store.CreateTombstone(r.Context(), v, tb, actorOf(v)); s.storeErr(w, err) {
		return
	}
	s.audit(v, "tombstone.create", req.ArtifactID, "allowed", map[string]any{"reason": req.Reason}, requestIDOf(r))
	s.emit("io.weftplane.artifact.tombstoned", map[string]any{
		"artifactId": req.ArtifactID, "versionId": req.VersionID, "reason": req.Reason,
	})
	writeJSON(w, http.StatusCreated, map[string]any{"artifactId": req.ArtifactID, "versionId": req.VersionID})
}

func (s *Server) handleTombstoneGet(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireRole(w, r, store.RoleAdmin); !ok {
		return
	}
	tb, err := s.Store.GetTombstone(r.Context(), r.URL.Query().Get("artifactId"), r.URL.Query().Get("versionId"))
	if s.storeErr(w, err) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"artifactId": tb.ArtifactID, "versionId": tb.VersionID, "reason": tb.Reason,
		"detail": tb.Detail, "tombstonedBy": tb.TombstonedBy,
		"at": tb.At.UTC().Format(time.RFC3339),
	})
}

func (s *Server) handlePolicyState(w http.ResponseWriter, r *http.Request) {
	v, ok := s.requireAuth(w, r)
	if !ok {
		return
	}
	// Core service identity only.
	if v.Service != "core" {
		writeProblem(w, http.StatusForbidden, PForbidden, "core service identity required", nil)
		return
	}
	var req struct {
		VersionID string `json:"versionId"`
		State     string `json:"state"`
	}
	if err := decodeStrict(r, &req, 16<<10); err != nil {
		writeProblem(w, http.StatusBadRequest, PStrictSchema, err.Error(), nil)
		return
	}
	if req.State != store.PolicyClear && req.State != store.PolicyPending {
		writeProblem(w, http.StatusUnprocessableEntity, PValidationFailed, "state must be clear or pending", nil)
		return
	}
	if err := s.Store.SetPolicyState(r.Context(), req.VersionID, req.State, actorOf(v)); s.storeErr(w, err) {
		return
	}
	s.audit(v, "policy.state", req.VersionID, "allowed", map[string]any{"state": req.State}, requestIDOf(r))
	writeJSON(w, http.StatusOK, map[string]any{"versionId": req.VersionID, "policyState": req.State})
}

func (s *Server) handleWorkspaceUpsert(w http.ResponseWriter, r *http.Request) {
	v, ok := s.requireRole(w, r, store.RoleAdmin)
	if !ok {
		return
	}
	if v.Service != "core" {
		writeProblem(w, http.StatusForbidden, PForbidden, "core service identity required", nil)
		return
	}
	workspaceID := r.PathValue("workspaceId")
	if !uuidRe.MatchString(workspaceID) {
		writeProblem(w, http.StatusUnprocessableEntity, PValidationFailed, "workspaceId must be a UUID", nil)
		return
	}
	var req struct {
		Name        string `json:"name"`
		DisplayName string `json:"displayName"`
	}
	if err := decodeStrict(r, &req, 4<<10); err != nil {
		writeProblem(w, http.StatusBadRequest, PStrictSchema, err.Error(), nil)
		return
	}
	if !workspaceSlugRe.MatchString(req.Name) {
		writeProblem(w, http.StatusUnprocessableEntity, PValidationFailed,
			"name must match ^[a-z0-9]([a-z0-9-]{0,30}[a-z0-9])$", nil)
		return
	}
	if utf8.RuneCountInString(req.DisplayName) > 128 {
		writeProblem(w, http.StatusUnprocessableEntity, PValidationFailed, "displayName must be at most 128 characters", nil)
		return
	}
	displayName := req.DisplayName
	if displayName == "" {
		displayName = req.Name
	}
	kind := s.BackendKind
	if kind == "" {
		kind = "distribution"
	}
	wb := store.WorkspaceBackend{
		WorkspaceID: workspaceID,
		DisplayName: displayName,
		BackendNS:   req.Name,
		BackendKind: kind,
	}
	if err := s.Store.UpsertWorkspace(r.Context(), wb); s.storeErr(w, err) {
		return
	}
	s.audit(v, "workspace.upsert", workspaceID, "allowed",
		map[string]any{"backendNs": wb.BackendNS, "backendKind": wb.BackendKind}, requestIDOf(r))
	writeJSON(w, http.StatusOK, map[string]any{
		"workspaceId": wb.WorkspaceID,
		"displayName": wb.DisplayName,
		"backendNs":   wb.BackendNS,
		"backendKind": wb.BackendKind,
	})
}
