package registry

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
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

type publishValidation struct {
	typ         spec.Type
	name        string
	version     string
	descriptor  *spec.Descriptor
	channels    []string
	repo        string
	report      publishReport
	quotas      store.Quotas
	windowStart time.Time
}

// validatePublish applies the shared publish-session validation rules to
// both the two-phase and inline staging paths.
func (s *Server) validatePublish(w http.ResponseWriter, r *http.Request, v store.Viewer, rawType, rawName, rawVersion string, rawDescriptor json.RawMessage, rawChannels []string) (*publishValidation, bool) {
	t, err := spec.ValidateType(rawType)
	if err != nil {
		writeProblem(w, http.StatusUnprocessableEntity, PValidationFailed, err.Error(), nil)
		return nil, false
	}
	if err := spec.ValidateName(rawName); err != nil {
		writeProblem(w, http.StatusUnprocessableEntity, PValidationFailed, err.Error(), nil)
		return nil, false
	}
	d, err := spec.ParseDescriptor(rawDescriptor, t)
	if err != nil {
		writeProblem(w, http.StatusUnprocessableEntity, PValidationFailed, err.Error(),
			map[string]any{"stage": "shape"})
		return nil, false
	}
	name, version, labels := descriptorView(d)
	if name != rawName || version != rawVersion {
		writeProblem(w, http.StatusUnprocessableEntity, PValidationFailed,
			"request name/version must match the descriptor", nil)
		return nil, false
	}
	channels := dedupe(rawChannels)
	for _, c := range channels {
		if err := spec.ValidateChannelTag(spec.ChannelTag(c)); err != nil {
			writeProblem(w, http.StatusUnprocessableEntity, PValidationFailed, err.Error(), nil)
			return nil, false
		}
	}

	// Workspace backend mapping must exist (fail closed, §4.1) and is
	// checked before quota counters so missing mappings stay 422.
	wsRec, err := s.Store.GetWorkspace(r.Context(), v.WorkspaceID)
	if errors.Is(err, store.ErrNotFound) || errors.Is(err, store.ErrNoWorkspace) {
		writeProblem(w, http.StatusUnprocessableEntity, PValidationFailed, "no backend mapping for workspace", nil)
		return nil, false
	}
	if s.storeErr(w, err) {
		return nil, false
	}
	repo := spec.RepoPath(wsRec.BackendNS, t, name)

	// Quotas: rate window, open sessions.
	q, err := s.Store.GetQuotas(r.Context(), v.WorkspaceID)
	if s.storeErr(w, err) {
		return nil, false
	}
	windowStart := s.now().UTC().Truncate(time.Hour)
	n, err := s.Store.CountPublishes(r.Context(), v.WorkspaceID, windowStart)
	if s.storeErr(w, err) {
		return nil, false
	}
	if n+1 > q.PublishesPerHour {
		s.metrics.incQuota("publishes_per_hour")
		w.Header().Set("Retry-After", retryAfterTopOfHour(s.now()))
		writeProblem(w, http.StatusTooManyRequests, PQuotaExceeded, "publishes_per_hour exceeded",
			map[string]any{"quotaKey": "publishes_per_hour"})
		return nil, false
	}
	open, err := s.Store.CountOpenSessions(r.Context(), v.WorkspaceID)
	if s.storeErr(w, err) {
		return nil, false
	}
	if open >= q.MaxOpenSessions {
		s.metrics.incQuota("max_open_sessions")
		w.Header().Set("Retry-After", "300")
		writeProblem(w, http.StatusTooManyRequests, PQuotaExceeded, "max_open_sessions exceeded",
			map[string]any{"quotaKey": "max_open_sessions"})
		return nil, false
	}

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
		return nil, false
	}
	return &publishValidation{
		typ:         t,
		name:        name,
		version:     version,
		descriptor:  d,
		channels:    channels,
		repo:        repo,
		report:      report,
		quotas:      q,
		windowStart: windowStart,
	}, true
}

func (s *Server) requirePublishWorkspace(w http.ResponseWriter, r *http.Request) (store.Viewer, bool) {
	v, ok := s.requireWorkspace(w, r, r.PathValue("ws"))
	if !ok {
		return v, false
	}
	if v.Role != store.RolePublisher && v.Role != store.RoleAdmin {
		writeProblem(w, http.StatusForbidden, PForbidden, "insufficient role", nil)
		return v, false
	}
	if !s.requireBackendUp(w) {
		return v, false
	}
	return v, true
}

func (s *Server) handleSessionCreate(w http.ResponseWriter, r *http.Request) {
	v, ok := s.requirePublishWorkspace(w, r)
	if !ok {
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
	base, ok := s.validatePublish(w, r, v, req.Type, req.Name, req.Version, req.Descriptor, req.Channels)
	if !ok {
		return
	}
	if err := s.ensureExternalHost(r.Context()); err != nil {
		s.backendUnavailable(w, err)
		return
	}

	now := s.now().UTC()
	sess := &store.PublishSession{
		ID:          store.NewUUID(),
		WorkspaceID: v.WorkspaceID,
		ArtifactKey: string(base.typ) + "/" + base.name,
		Version:     base.version,
		State:       store.SessionValidating,
		SpecDigest:  spec.SHA256Hex(req.Descriptor),
		RequestedBy: actorOf(v),
		CreatedAt:   now,
		ExpiresAt:   now.Add(s.sessionTTL()),
	}
	reportRaw, _ := json.Marshal(base.report)
	sess.ValidationReport = reportRaw
	if err := s.Store.CreateSession(r.Context(), sess); s.storeErr(w, err) {
		return
	}
	s.metrics.noteSessionState(store.SessionValidating, 1)
	if _, err := s.Store.BumpPublishUsage(r.Context(), v.WorkspaceID, base.windowStart); err != nil {
		s.Log.Error("publish usage bump failed", "err", err)
	}
	s.audit(v, "publish.validate", sess.ArtifactKey+"@"+base.version, "allowed",
		map[string]any{"sessionId": sess.ID}, requestIDOf(r))
	writeJSON(w, http.StatusCreated, map[string]any{
		"session": sessionOf(sess),
		"report":  base.report,
		"pushPlan": pushPlan{
			Repo: s.externalRepo(base.repo), VersionTag: spec.VersionTag(base.version), Channels: base.channels,
			MaxArtifactBytes: base.quotas.MaxArtifactBytes, MaxLayerBytes: base.quotas.MaxLayerBytes, MaxLayers: base.quotas.MaxLayers,
		},
	})
}

type stageLayerInput struct {
	MediaType     string `json:"mediaType"`
	ContentBase64 string `json:"contentBase64"`
}

type stageLayer struct {
	mediaType string
	content   []byte
	digest    string
	size      int64
}

type idempotencyRecord struct {
	RequestHash string          `json:"requestHash"`
	Response    json.RawMessage `json:"response"`
}

// Canonical manifest layer order: readme first, then instructions, license,
// evals, assets (§3.5).
var stageLayerRank = map[string]int{
	spec.MediaTypeReadme:            0,
	spec.MediaTypeAgentInstructions: 1,
	spec.MediaTypeLicense:           2,
	spec.MediaTypeAgentEvals:        3,
	spec.MediaTypeSkillAssets:       4,
}

func stageAuditSubject(typ, name, version string) string {
	if typ == "" && name == "" && version == "" {
		return "publish/stage"
	}
	return typ + "/" + name + "@" + version
}

func (s *Server) handleStage(w http.ResponseWriter, r *http.Request) {
	v, ok := s.requirePublishWorkspace(w, r)
	if !ok {
		return
	}
	subject := "publish/stage"
	auditStage := func(outcome, reason string, extra map[string]any) {
		detail := map[string]any{"inline": true, "reason": reason}
		for k, val := range extra {
			detail[k] = val
		}
		s.audit(v, "publish.stage", subject, outcome, detail, requestIDOf(r))
	}

	body, err := readStrictBody(r, 32<<20)
	if err != nil {
		auditStage("denied", "strict-schema", nil)
		writeProblem(w, http.StatusBadRequest, PStrictSchema, err.Error(), nil)
		return
	}
	key := idempotencyKey(v.WorkspaceID, r)
	requestHash := ""
	if key != "" {
		requestHash = spec.SHA256Hex(body)
		st, stored, found, err := s.Store.LoadIdempotency(r.Context(), key)
		if err != nil {
			auditStage("error", "idempotency-load", nil)
			s.storeErr(w, err)
			return
		}
		if found {
			var rec idempotencyRecord
			if uerr := json.Unmarshal(stored, &rec); uerr != nil || rec.RequestHash == "" || len(rec.Response) == 0 ||
				st < 100 || st > 599 || !json.Valid(rec.Response) {
				s.Log.Error("stage idempotency record corrupt", "status", st, "err", uerr)
				auditStage("error", "idempotency-corrupt", nil)
				writeProblem(w, http.StatusInternalServerError, PInternal, "internal error", nil)
				return
			}
			if rec.RequestHash != requestHash {
				auditStage("denied", "idempotency-conflict", nil)
				writeProblem(w, http.StatusConflict, PIdempotencyConflict,
					"Idempotency-Key was reused with a different request payload", nil)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(st)
			_, _ = w.Write(rec.Response)
			return
		}
	}

	var req struct {
		Type       string            `json:"type"`
		Name       string            `json:"name"`
		Version    string            `json:"version"`
		Descriptor json.RawMessage   `json:"descriptor"`
		Layers     []stageLayerInput `json:"layers"`
		Channels   []string          `json:"channels"`
	}
	if err := decodeStrictJSON(body, &req); err != nil {
		auditStage("denied", "strict-schema", nil)
		writeProblem(w, http.StatusBadRequest, PStrictSchema, err.Error(), nil)
		return
	}
	subject = stageAuditSubject(req.Type, req.Name, req.Version)

	base, ok := s.validatePublish(w, r, v, req.Type, req.Name, req.Version, req.Descriptor, req.Channels)
	if !ok {
		auditStage("denied", "validation", nil)
		return
	}

	if len(req.Layers) > base.quotas.MaxLayers {
		auditStage("denied", "quota", map[string]any{"quotaKey": "max_layers"})
		s.writeQuotaExceeded(w, "max_layers", "layers exceed max_layers quota")
		return
	}
	if len(req.Layers) > spec.MaxLayers {
		auditStage("denied", "validation", nil)
		writeProblem(w, http.StatusUnprocessableEntity, PValidationFailed,
			fmt.Sprintf("%d layers exceed the cap of %d", len(req.Layers), spec.MaxLayers), nil)
		return
	}

	seen := map[string]bool{}
	layers := make([]stageLayer, 0, len(req.Layers))
	var layersTotal int64
	for i, in := range req.Layers {
		if !spec.LayerAllowed(base.typ, in.MediaType) {
			auditStage("denied", "validation", nil)
			writeProblem(w, http.StatusUnprocessableEntity, PValidationFailed,
				fmt.Sprintf("layers[%d].mediaType %q is not allowed for %s artifacts", i, in.MediaType, base.typ), nil)
			return
		}
		if seen[in.MediaType] {
			auditStage("denied", "validation", nil)
			writeProblem(w, http.StatusUnprocessableEntity, PValidationFailed,
				fmt.Sprintf("duplicate layer media type %q", in.MediaType), nil)
			return
		}
		seen[in.MediaType] = true
		if strings.ContainsAny(in.ContentBase64, "\r\n") {
			auditStage("denied", "validation", nil)
			writeProblem(w, http.StatusUnprocessableEntity, PValidationFailed,
				fmt.Sprintf("layers[%d].contentBase64 is not valid base64", i), nil)
			return
		}
		content, err := base64.StdEncoding.Strict().DecodeString(in.ContentBase64)
		if err != nil {
			auditStage("denied", "validation", nil)
			writeProblem(w, http.StatusUnprocessableEntity, PValidationFailed,
				fmt.Sprintf("layers[%d].contentBase64 is not valid base64", i), nil)
			return
		}
		contentSize := int64(len(content))
		if contentSize > base.quotas.MaxLayerBytes {
			auditStage("denied", "quota", map[string]any{"quotaKey": "max_layer_bytes"})
			s.writeQuotaExceeded(w, "max_layer_bytes", "layer exceeds max_layer_bytes quota")
			return
		}
		specLimit := spec.LayerLimit(in.MediaType)
		if contentSize > specLimit {
			auditStage("denied", "validation", nil)
			writeProblem(w, http.StatusUnprocessableEntity, PValidationFailed,
				fmt.Sprintf("layers[%d] exceeds its %d byte cap", i, specLimit), nil)
			return
		}
		layersTotal += contentSize
		layers = append(layers, stageLayer{
			mediaType: in.MediaType,
			content:   content,
			digest:    spec.SHA256Hex(content),
			size:      contentSize,
		})
	}

	for _, mt := range spec.RequiredLayers(base.typ) {
		if !seen[mt] {
			auditStage("denied", "validation", nil)
			writeProblem(w, http.StatusUnprocessableEntity, PValidationFailed,
				fmt.Sprintf("missing required layer %s", mt), nil)
			return
		}
	}
	if int64(len(req.Descriptor))+layersTotal > base.quotas.MaxArtifactBytes {
		auditStage("denied", "quota", map[string]any{"quotaKey": "max_artifact_bytes"})
		s.writeQuotaExceeded(w, "max_artifact_bytes", "artifact exceeds max_artifact_bytes quota")
		return
	}
	if layersTotal > spec.MaxTotalBytes {
		auditStage("denied", "validation", nil)
		writeProblem(w, http.StatusUnprocessableEntity, PValidationFailed,
			fmt.Sprintf("total layer size %d exceeds %d", layersTotal, spec.MaxTotalBytes), nil)
		return
	}
	if base.descriptor.Agent != nil {
		var instructions []byte
		for _, l := range layers {
			if l.mediaType == spec.MediaTypeAgentInstructions {
				instructions = l.content
				break
			}
		}
		if spec.SHA256Hex(instructions) != base.descriptor.Agent.InstructionsDigest {
			auditStage("denied", "validation", nil)
			writeProblem(w, http.StatusUnprocessableEntity, PValidationFailed,
				"descriptor instructionsDigest does not match the instructions layer digest", nil)
			return
		}
	}

	sort.SliceStable(layers, func(i, j int) bool {
		return stageLayerRank[layers[i].mediaType] < stageLayerRank[layers[j].mediaType]
	})

	configDigest := spec.SHA256Hex(req.Descriptor)
	manifestLayers := make([]spec.OCIDescriptor, 0, len(layers))
	for _, l := range layers {
		manifestLayers = append(manifestLayers, spec.OCIDescriptor{
			MediaType: l.mediaType,
			Digest:    l.digest,
			Size:      l.size,
		})
	}
	annotations := map[string]string{
		spec.AnnotationCreated:   s.now().UTC().Format(time.RFC3339),
		spec.AnnotationVersion:   base.version,
		spec.AnnotationName:      base.name,
		spec.AnnotationType:      string(base.typ),
		spec.AnnotationWorkspace: v.WorkspaceID,
	}
	if base.report.Referrals != nil {
		if raw, err := json.Marshal(base.report.Referrals); err == nil && len(raw) <= spec.MaxAnnotationValueByte {
			annotations[spec.AnnotationReferralReport] = string(raw)
		}
	}
	mf := spec.OCIManifest{
		SchemaVersion: 2,
		MediaType:     spec.MediaTypeManifest,
		Config: spec.OCIDescriptor{
			MediaType: spec.ConfigMediaType(base.typ),
			Digest:    configDigest,
			Size:      int64(len(req.Descriptor)),
		},
		Layers:      manifestLayers,
		Annotations: annotations,
	}
	manifestBytes, err := json.Marshal(mf)
	if err != nil {
		s.Log.Error("inline manifest marshal failed", "err", err)
		auditStage("error", "manifest-marshal", nil)
		writeProblem(w, http.StatusInternalServerError, PInternal, "internal error", nil)
		return
	}
	manifestDigest := spec.SHA256Hex(manifestBytes)

	if err := s.ensureExternalHost(r.Context()); err != nil {
		auditStage("error", "backend-unavailable", nil)
		s.backendUnavailable(w, err)
		return
	}

	versionTag := spec.VersionTag(base.version)
	existing, err := s.Backend.ResolveTag(r.Context(), base.repo, versionTag)
	if err == nil && existing != manifestDigest {
		auditStage("denied", "version-conflict", map[string]any{"existingDigest": existing})
		writeProblem(w, http.StatusConflict, PVersionConflict, "version tag already points elsewhere",
			map[string]any{"existingDigest": existing})
		return
	}
	if err != nil && !errors.Is(err, oci.ErrNotFound) {
		auditStage("error", "backend-tag-lookup", nil)
		s.storeErr(w, err)
		return
	}

	now := s.now().UTC()
	sess := &store.PublishSession{
		ID:          store.NewUUID(),
		WorkspaceID: v.WorkspaceID,
		ArtifactKey: string(base.typ) + "/" + base.name,
		Version:     base.version,
		State:       store.SessionValidating,
		SpecDigest:  configDigest,
		RequestedBy: actorOf(v),
		CreatedAt:   now,
		ExpiresAt:   now.Add(s.sessionTTL()),
	}
	reportRaw, _ := json.Marshal(base.report)
	sess.ValidationReport = reportRaw
	if err := s.Store.CreateSession(r.Context(), sess); err != nil {
		auditStage("error", "store", nil)
		s.storeErr(w, err)
		return
	}
	s.metrics.noteSessionState(store.SessionValidating, 1)

	failStage := func(reason, step string, cause error) {
		auditStage("error", reason, nil)
		sess.State = store.SessionFailed
		if err := s.Store.UpdateSession(r.Context(), sess); err != nil {
			s.Log.Error("stage failure session update failed", "sessionId", sess.ID, "err", err)
		} else {
			s.metrics.noteSessionState(store.SessionValidating, -1)
			s.metrics.noteSessionState(store.SessionFailed, 1)
		}
		s.Log.Error("inline stage failed", "step", step, "sessionId", sess.ID, "err", cause)
		s.storeErr(w, cause)
	}

	if _, err := s.Backend.PushBlob(r.Context(), base.repo, req.Descriptor); err != nil {
		failStage("backend-push-config", "push-config", err)
		return
	}
	for _, l := range layers {
		if _, err := s.Backend.PushBlob(r.Context(), base.repo, l.content); err != nil {
			failStage("backend-push-layer", "push-layer", err)
			return
		}
	}
	pushed, err := s.Backend.PushManifestBytes(r.Context(), base.repo, "", manifestBytes)
	if err != nil {
		failStage("backend-push-manifest", "push-manifest", err)
		return
	}
	if pushed != manifestDigest {
		s.Log.Error("backend manifest digest mismatch", "expected", manifestDigest, "actual", pushed)
		failStage("backend-manifest-digest", "push-manifest", errors.New("backend manifest digest mismatch"))
		return
	}

	prevState := sess.State
	sess.State = store.SessionValidated
	sess.ManifestDigest = manifestDigest
	if err := s.Store.UpdateSession(r.Context(), sess); err != nil {
		auditStage("error", "store", nil)
		s.storeErr(w, err)
		return
	}
	s.metrics.noteSessionState(prevState, -1)
	s.metrics.noteSessionState(store.SessionValidated, 1)
	if _, err := s.Store.BumpPublishUsage(r.Context(), v.WorkspaceID, base.windowStart); err != nil {
		s.Log.Error("publish usage bump failed", "err", err)
	}
	s.audit(v, "publish.validate", sess.ArtifactKey+"@"+base.version, "allowed",
		map[string]any{"sessionId": sess.ID, "inline": true}, requestIDOf(r))
	s.audit(v, "publish.manifest", sess.ArtifactKey+"@"+base.version, "allowed",
		map[string]any{"manifestDigest": manifestDigest, "inline": true}, requestIDOf(r))

	respBody, err := json.Marshal(map[string]any{
		"session": sessionOf(sess),
		"report":  base.report,
	})
	if err != nil {
		s.Log.Error("inline stage response marshal failed", "err", err)
		writeProblem(w, http.StatusInternalServerError, PInternal, "internal error", nil)
		return
	}
	if key != "" {
		envelope, _ := json.Marshal(idempotencyRecord{RequestHash: requestHash, Response: respBody})
		if err := s.Store.SaveIdempotency(r.Context(), key, http.StatusCreated, envelope); err != nil {
			s.Log.Warn("stage idempotency save failed", "err", err)
		}
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_, _ = w.Write(respBody)
}

func retryAfterTopOfHour(now time.Time) string {
	next := now.UTC().Truncate(time.Hour).Add(time.Hour)
	return fmt.Sprintf("%d", int(next.Sub(now).Seconds())+1)
}

func (s *Server) writeQuotaExceeded(w http.ResponseWriter, key, detail string) {
	s.metrics.incQuota(key)
	w.Header().Set("Retry-After", "300")
	writeProblem(w, http.StatusTooManyRequests, PQuotaExceeded, detail, map[string]any{"quotaKey": key})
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
	prevState := sess.State
	sess.State = store.SessionFailed
	if err := s.Store.UpdateSession(r.Context(), sess); s.storeErr(w, err) {
		return
	}
	s.metrics.noteSessionState(prevState, -1)
	s.metrics.noteSessionState(store.SessionFailed, 1)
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
	desc, err := spec.ParseDescriptor(cfgBlob, t)
	if err != nil {
		writeProblem(w, http.StatusUnprocessableEntity, PValidationFailed, "config blob is not a valid descriptor", nil)
		return
	}
	if desc.Agent != nil {
		var instrDigest string
		for _, l := range mf.Layers {
			if l.MediaType == spec.MediaTypeAgentInstructions {
				instrDigest = l.Digest
				break
			}
		}
		if spec.ValidateDigest(instrDigest) == nil {
			exists, err := s.Backend.BlobExists(r.Context(), repo, instrDigest)
			if s.storeErr(w, err) {
				return
			}
			if exists {
				blob, err := s.Backend.PullBlob(r.Context(), repo, instrDigest)
				if s.storeErr(w, err) {
					return
				}
				if spec.SHA256Hex(blob) != desc.Agent.InstructionsDigest {
					writeProblem(w, http.StatusUnprocessableEntity, PValidationFailed,
						"descriptor instructionsDigest does not match the instructions layer digest", nil)
					return
				}
			}
		}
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
	if len(mf.Layers) > q.MaxLayers {
		s.writeQuotaExceeded(w, "max_layers", "layers exceed max_layers quota")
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
			s.writeQuotaExceeded(w, "max_layer_bytes", "layer exceeds max_layer_bytes quota")
			return
		}
		total += l.Size
	}
	if total > q.MaxArtifactBytes {
		s.writeQuotaExceeded(w, "max_artifact_bytes", "artifact exceeds max_artifact_bytes quota")
		return
	}

	prevState := sess.State
	sess.State = store.SessionValidated
	sess.ManifestDigest = computed
	if err := s.Store.UpdateSession(r.Context(), sess); s.storeErr(w, err) {
		return
	}
	s.metrics.noteSessionState(prevState, -1)
	s.metrics.noteSessionState(store.SessionValidated, 1)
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
	var reqBody []byte
	bodyRead := false
	readCommitBody := func() ([]byte, bool) {
		if bodyRead {
			return reqBody, true
		}
		b, err := readStrictBody(r, 4<<10)
		if err != nil {
			writeProblem(w, http.StatusBadRequest, PStrictSchema, err.Error(), nil)
			return nil, false
		}
		reqBody, bodyRead = b, true
		return reqBody, true
	}
	if key != "" {
		// Replay storage lives in the Store, so replays are
		// cross-replica and byte-identical.
		st, stored, found, err := s.Store.LoadIdempotency(r.Context(), key)
		if s.storeErr(w, err) {
			return
		}
		if found {
			raw, ok := readCommitBody()
			if !ok {
				return
			}
			var rec idempotencyRecord
			if uerr := json.Unmarshal(stored, &rec); uerr != nil || rec.RequestHash == "" || len(rec.Response) == 0 ||
				st < 200 || st > 599 || !json.Valid(rec.Response) {
				s.Log.Error("commit idempotency record corrupt", "status", st, "err", uerr)
				s.audit(v, "publish.commit", "publish/commit", "error",
					map[string]any{"reason": "idempotency-corrupt"}, requestIDOf(r))
				writeProblem(w, http.StatusInternalServerError, PInternal, "internal error", nil)
				return
			}
			if rec.RequestHash != spec.SHA256Hex(raw) {
				s.audit(v, "publish.commit", "publish/commit", "denied",
					map[string]any{"reason": "idempotency-conflict"}, requestIDOf(r))
				writeProblem(w, http.StatusConflict, PIdempotencyConflict,
					"Idempotency-Key was reused with a different request payload", nil)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(st)
			_, _ = w.Write(rec.Response)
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
	raw, ok := readCommitBody()
	if !ok {
		return
	}
	var req struct {
		PolicyPending bool `json:"policyPending"`
	}
	if len(raw) > 0 {
		if err := decodeStrictJSON(raw, &req); err != nil {
			writeProblem(w, http.StatusBadRequest, PStrictSchema, err.Error(), nil)
			return
		}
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
	s.metrics.noteSessionState(store.SessionValidated, -1)
	s.metrics.noteSessionState(store.SessionCommitted, 1)

	respBody, _ := json.Marshal(map[string]any{"version": versionOf(ver)})
	if key != "" {
		envelope, _ := json.Marshal(idempotencyRecord{RequestHash: spec.SHA256Hex(raw), Response: respBody})
		// The commit already happened; a replay-save failure must not
		// degrade the success response, only future replays.
		if err := s.Store.SaveIdempotency(r.Context(), key, http.StatusCreated, envelope); err != nil {
			s.Log.Warn("idempotency save failed", "err", err)
		}
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_, _ = w.Write(respBody)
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

// recordVerification runs the §6.1 post-commit hook (cosign, SBOM presence,
// provenance validation, scan summary or scanner trigger) and upserts the
// result. Signature material is located via the cosign attachment
// conventions (sha256-<hex>.sig tag and the sha256-<hex> referrers index);
// every located layer is an independent bundle candidate.
func (s *Server) recordVerification(ctx context.Context, repo string, ver *store.Version) {
	rec := s.collectVerification(ctx, repo, ver)
	if err := s.Store.UpsertVerification(ctx, rec); err != nil {
		s.Log.Error("verification upsert failed", "err", err)
		return
	}
	s.metrics.incVerification(rec.CosignStatus)
	data := map[string]any{
		"versionId":        ver.ID,
		"cosignStatus":     rec.CosignStatus,
		"provenanceStatus": rec.ProvenanceStatus,
	}
	if rec.SBOMDigest != "" {
		data["sbomDigest"] = rec.SBOMDigest
	}
	if rec.ProvenanceDigest != "" {
		data["provenanceDigest"] = rec.ProvenanceDigest
	}
	if len(rec.ScanSummary) > 0 {
		if at, err := store.ScanSummaryTime(rec.ScanSummary); err == nil {
			data["scanScannedAt"] = at.Format(time.RFC3339)
		}
	}
	s.emit("io.weftplane.artifact.verification.updated", data)
}

func (s *Server) collectVerification(ctx context.Context, repo string, ver *store.Version) *store.Verification {
	rec := &store.Verification{
		VersionID:        ver.ID,
		CosignStatus:     verify.StatusError,
		CosignDetails:    []byte(`{"findings":["verification hook failed"]}`),
		ProvenanceStatus: store.ProvenanceAbsent,
		VerifiedAt:       s.now().UTC(),
	}
	release, err := s.acquireHook(ctx)
	if err != nil {
		s.Log.Warn("verification hook concurrency wait failed", "versionId", ver.ID, "err", err)
		return rec
	}
	defer release()
	return s.collectVerificationLocked(ctx, repo, ver, rec)
}

func (s *Server) collectVerificationLocked(ctx context.Context, repo string, ver *store.Version, rec *store.Verification) *store.Verification {
	bundles, found, err := s.Backend.FindSignature(ctx, repo, ver.Digest)
	switch {
	case err != nil:
		s.Log.Warn("signature discovery failed", "versionId", ver.ID, "err", err)
	case !found:
		rec.CosignStatus, rec.CosignDetails = verify.StatusUnsigned, nil
	case s.Verifier.Empty():
		// Material present but no trust anchors configured: the hook
		// cannot evaluate — retriable error (§6.1), never "unsigned".
		rec.CosignStatus, rec.CosignDetails = verify.StatusError, []byte(`{"findings":["verification not configured"]}`)
	default:
		material := &verify.Material{Bundles: bundles}
		rec.CosignStatus, rec.CosignDetails = verify.Verify(material, ver.Digest, s.Verifier)
	}
	if finder, ok := s.Backend.(oci.AttachmentFinder); ok {
		atts, aerr := finder.FindAttachments(ctx, repo, ver.Digest)
		if aerr != nil {
			s.Log.Warn("attachment discovery failed", "versionId", ver.ID, "err", aerr)
		} else {
			s.applyAttachments(rec, ver.Digest, atts)
		}
	}
	if len(rec.ScanSummary) == 0 && s.Scanner != nil {
		summary, serr := s.scanNormalizedUnlocked(ctx, repo, ver.Digest, s.now())
		if serr != nil {
			s.Log.Warn("verification scan failed", "versionId", ver.ID, "err", serr)
		} else {
			rec.ScanSummary = summary
		}
	}
	return rec
}

func (s *Server) applyAttachments(rec *store.Verification, manifestDigest string, atts []oci.Attachment) {
	bestProvRank := -1
	for _, att := range atts {
		switch att.Kind {
		case oci.AttachmentSBOM:
			if rec.SBOMDigest != "" || (len(att.Content) == 0 && att.Digest == "") {
				continue
			}
			digest := att.Digest
			if digest == "" {
				digest = spec.SHA256Hex(att.Content)
			}
			rec.SBOMDigest = digest
			rec.SBOMMT = att.MediaType
		case oci.AttachmentProvenance:
			status, _ := verify.VerifyProvenance(att.Content, manifestDigest, s.Verifier)
			rank := provenanceRank(status)
			if rank <= bestProvRank {
				continue
			}
			bestProvRank = rank
			rec.ProvenanceStatus = status
			digest := att.Digest
			if digest == "" && len(att.Content) > 0 {
				digest = spec.SHA256Hex(att.Content)
			}
			rec.ProvenanceDigest = digest
		case oci.AttachmentScan:
			if len(rec.ScanSummary) > 0 || len(att.Content) == 0 {
				continue
			}
			summary, err := normalizeScanSummary(att.Content, s.now())
			if err != nil {
				s.Log.Warn("invalid scan attachment", "versionId", rec.VersionID, "err", err)
				continue
			}
			rec.ScanSummary = summary
		}
	}
}

func provenanceRank(status string) int {
	switch status {
	case store.ProvenanceVerified:
		return 3
	case store.ProvenanceUntrusted:
		return 2
	case store.ProvenanceInvalid:
		return 1
	case store.ProvenanceAbsent:
		return 0
	default:
		return -1
	}
}

func (s *Server) scanNormalized(ctx context.Context, repo, digest string, now time.Time) ([]byte, error) {
	release, err := s.acquireHook(ctx)
	if err != nil {
		return nil, err
	}
	defer release()
	return s.scanNormalizedUnlocked(ctx, repo, digest, now)
}

func (s *Server) scanNormalizedUnlocked(ctx context.Context, repo, digest string, now time.Time) ([]byte, error) {
	if s.Scanner == nil {
		return nil, errors.New("scanner not configured")
	}
	raw, err := s.Scanner.Scan(ctx, repo, digest)
	if err != nil {
		return nil, err
	}
	return normalizeScanSummary(raw, now)
}

// refreshScanForPromotion triggers a fresh scan for verified/featured
// promotion (§5.2 #9). With no scanner configured, attached scan summaries
// remain the freshness source and the store gate decides.
func (s *Server) refreshScanForPromotion(ctx context.Context, v store.Viewer, artifactID string) error {
	if s.Scanner == nil {
		return nil
	}
	a, err := s.Store.GetArtifactByID(ctx, v, artifactID)
	if err != nil || a.LatestVersionID == "" {
		return nil
	}
	ver, _, err := s.Store.GetVersionByID(ctx, v, a.LatestVersionID)
	if err != nil || ver.PolicyState == store.PolicyPending {
		return nil
	}
	existing, err := s.Store.GetVerification(ctx, v, ver.ID)
	if err != nil || existing == nil || existing.CosignStatus != store.CosignVerified {
		return nil
	}
	repo, err := s.repoFor(ctx, a)
	if err != nil {
		return err
	}
	summary, err := s.scanNormalized(ctx, repo, ver.Digest, s.now())
	if err != nil {
		return fmt.Errorf("fresh scan failed: %w", err)
	}
	rec := *existing
	rec.VersionID = ver.ID
	rec.ScanSummary = summary
	rec.VerifiedAt = s.now().UTC()
	if rec.CosignStatus == "" {
		rec.CosignStatus = store.CosignUnsigned
	}
	if rec.ProvenanceStatus == "" {
		rec.ProvenanceStatus = store.ProvenanceAbsent
	}
	if err := s.Store.UpsertVerification(ctx, &rec); err != nil {
		return err
	}
	s.emit("io.weftplane.artifact.verification.updated", map[string]any{
		"versionId": ver.ID, "scanRefreshed": true,
	})
	return nil
}
