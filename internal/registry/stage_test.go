package registry

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/weftplane/weftplane-registry/internal/oci"
	"github.com/weftplane/weftplane-registry/internal/spec"
	"github.com/weftplane/weftplane-registry/internal/store"
)

func stageAgentDescriptor(name, version string, instructions []byte) string {
	sum := sha256.Sum256(instructions)
	return fmt.Sprintf(`{"schemaVersion":1,"type":"agent","spec":{"name":%q,"version":%q,"instructionsDigest":"sha256:%s"}}`,
		name, version, hex.EncodeToString(sum[:]))
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

func stageRequest(name, version, desc string, layers []map[string]string) map[string]any {
	return map[string]any{
		"type":       "agent",
		"name":       name,
		"version":    version,
		"descriptor": json.RawMessage(desc),
		"layers":     layers,
		"channels":   []string{"stable"},
	}
}

func TestInlineStageHappyPath(t *testing.T) {
	e := newTestEnv(t)
	instr := []byte("inline instructions")
	readme := []byte("# Readme")
	license := []byte("Apache-2.0")
	desc := stageAgentDescriptor("inline-agent", "1.0.0", instr)
	resp, body := e.do(t, http.MethodPost, "/v1/workspaces/"+wsA+"/publish/stage",
		e.as(store.RolePublisher, wsA),
		stageRequest("inline-agent", "1.0.0", desc, []map[string]string{
			{"mediaType": spec.MediaTypeAgentInstructions, "contentBase64": b64(instr)},
			{"mediaType": spec.MediaTypeLicense, "contentBase64": b64(license)},
			{"mediaType": spec.MediaTypeReadme, "contentBase64": b64(readme)},
		}))
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("inline stage: %d: %v", resp.StatusCode, body)
	}
	sess := body["session"].(map[string]any)
	if sess["state"] != store.SessionValidated {
		t.Fatalf("session state = %v, want validated", sess["state"])
	}
	if sess["specDigest"] != spec.SHA256Hex([]byte(desc)) {
		t.Fatalf("specDigest = %v, want descriptor digest", sess["specDigest"])
	}
	md, ok := sess["manifestDigest"].(string)
	if !ok || md == "" {
		t.Fatalf("manifestDigest missing: %v", sess["manifestDigest"])
	}
	report := body["report"].(map[string]any)
	if report["referrals"].(map[string]any)["status"] != "passed" {
		t.Fatalf("report = %v", report)
	}
	if _, hasPlan := body["pushPlan"]; hasPlan {
		t.Fatal("inline stage response unexpectedly carries pushPlan")
	}

	repo := spec.RepoPath("acme", spec.TypeAgent, "inline-agent")
	mf, gotDigest, err := e.backend.PullManifest(t.Context(), repo, md)
	if err != nil || gotDigest != md {
		t.Fatalf("PullManifest = %q, %v; want %s", gotDigest, err, md)
	}
	if mf.Config.MediaType != spec.ConfigMediaType(spec.TypeAgent) ||
		mf.Config.Digest != spec.SHA256Hex([]byte(desc)) ||
		mf.Config.Size != int64(len(desc)) {
		t.Fatalf("manifest config = %+v", mf.Config)
	}
	cfgBlob, err := e.backend.PullBlob(t.Context(), repo, mf.Config.Digest)
	if err != nil || !bytes.Equal(cfgBlob, []byte(desc)) {
		t.Fatalf("config blob = %q, %v", cfgBlob, err)
	}
	if len(mf.Layers) != 3 ||
		mf.Layers[0].MediaType != spec.MediaTypeReadme ||
		mf.Layers[1].MediaType != spec.MediaTypeAgentInstructions ||
		mf.Layers[2].MediaType != spec.MediaTypeLicense {
		t.Fatalf("manifest layer order = %+v", mf.Layers)
	}
	for i, want := range [][]byte{readme, instr, license} {
		blob, err := e.backend.PullBlob(t.Context(), repo, mf.Layers[i].Digest)
		if err != nil || !bytes.Equal(blob, want) {
			t.Fatalf("layer %d blob = %q, %v; want %q", i, blob, err, want)
		}
	}
	if existing, err := e.backend.ResolveTag(t.Context(), repo, spec.VersionTag("1.0.0")); !errors.Is(err, oci.ErrNotFound) {
		t.Fatalf("stage pushed version tag early: %q, %v", existing, err)
	}

	sessID := sess["id"].(string)
	resp, body = e.do(t, http.MethodPost, "/v1/publish/sessions/"+sessID+"/commit",
		e.as(store.RolePublisher, wsA), map[string]any{})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("commit staged session: %d: %v", resp.StatusCode, body)
	}
	if got, err := e.backend.ResolveTag(t.Context(), repo, spec.VersionTag("1.0.0")); err != nil || got != md {
		t.Fatalf("version tag = %q, %v; want %s", got, err, md)
	}
	if got, err := e.backend.ResolveTag(t.Context(), repo, spec.ChannelTag("stable")); err != nil || got != md {
		t.Fatalf("channel tag = %q, %v; want %s", got, err, md)
	}
}

func TestInlineStageRejectsInstructionsDigestMismatch(t *testing.T) {
	e := newTestEnv(t)
	desc := stageAgentDescriptor("inline-mismatch", "1.0.0", []byte("declared"))
	resp, body := e.do(t, http.MethodPost, "/v1/workspaces/"+wsA+"/publish/stage",
		e.as(store.RolePublisher, wsA),
		stageRequest("inline-mismatch", "1.0.0", desc, []map[string]string{
			{"mediaType": spec.MediaTypeAgentInstructions, "contentBase64": b64([]byte("actual"))},
		}))
	if resp.StatusCode != http.StatusUnprocessableEntity || body["type"] != PValidationFailed {
		t.Fatalf("mismatch = %d: %v", resp.StatusCode, body)
	}
}

func TestInlineStageRejectsMissingRequiredLayer(t *testing.T) {
	e := newTestEnv(t)
	instr := []byte("instructions")
	desc := stageAgentDescriptor("inline-missing", "1.0.0", instr)
	resp, body := e.do(t, http.MethodPost, "/v1/workspaces/"+wsA+"/publish/stage",
		e.as(store.RolePublisher, wsA),
		stageRequest("inline-missing", "1.0.0", desc, []map[string]string{
			{"mediaType": spec.MediaTypeReadme, "contentBase64": b64([]byte("# Readme"))},
		}))
	if resp.StatusCode != http.StatusUnprocessableEntity || body["type"] != PValidationFailed {
		t.Fatalf("missing layer = %d: %v", resp.StatusCode, body)
	}
}

func TestInlineStageRejectsBadBase64(t *testing.T) {
	e := newTestEnv(t)
	instr := []byte("instructions")
	desc := stageAgentDescriptor("inline-b64", "1.0.0", instr)
	resp, body := e.do(t, http.MethodPost, "/v1/workspaces/"+wsA+"/publish/stage",
		e.as(store.RolePublisher, wsA),
		stageRequest("inline-b64", "1.0.0", desc, []map[string]string{
			{"mediaType": spec.MediaTypeAgentInstructions, "contentBase64": "%%%not-base64%%%"},
		}))
	if resp.StatusCode != http.StatusUnprocessableEntity || body["type"] != PValidationFailed {
		t.Fatalf("bad base64 = %d: %v", resp.StatusCode, body)
	}
}

func TestInlineStageQuotaAndAuthorization(t *testing.T) {
	e := newTestEnv(t)
	instr := []byte("instructions")
	desc := stageAgentDescriptor("inline-quota", "1.0.0", instr)
	payload := stageRequest("inline-quota", "1.0.0", desc, []map[string]string{
		{"mediaType": spec.MediaTypeAgentInstructions, "contentBase64": b64(instr)},
	})

	resp, body := e.do(t, http.MethodPost, "/v1/workspaces/"+wsA+"/publish/stage",
		e.as(store.RoleViewer, wsA), payload)
	if resp.StatusCode != http.StatusForbidden || body["type"] != PForbidden {
		t.Fatalf("viewer stage = %d: %v", resp.StatusCode, body)
	}
	resp, body = e.do(t, http.MethodPost, "/v1/workspaces/"+wsB+"/publish/stage",
		e.as(store.RolePublisher, wsA), payload)
	if resp.StatusCode != http.StatusForbidden || body["type"] != PForbidden {
		t.Fatalf("workspace mismatch stage = %d: %v", resp.StatusCode, body)
	}

	q := store.DefaultQuotas
	q.PublishesPerHour = 0
	e.st.SetDefaultQuotas(q)
	resp, body = e.do(t, http.MethodPost, "/v1/workspaces/"+wsA+"/publish/stage",
		e.as(store.RolePublisher, wsA), payload)
	if resp.StatusCode != http.StatusTooManyRequests || body["type"] != PQuotaExceeded {
		t.Fatalf("quota stage = %d: %v", resp.StatusCode, body)
	}
	if body["quotaKey"] != "publishes_per_hour" || resp.Header.Get("Retry-After") == "" {
		t.Fatalf("quota response = %v, Retry-After=%q", body, resp.Header.Get("Retry-After"))
	}
}

func TestInlineStageVersionConflict(t *testing.T) {
	e := newTestEnv(t)
	e.publish(t, wsA, "inline-conflict", "1.0.0")
	instr := []byte("different instructions")
	desc := stageAgentDescriptor("inline-conflict", "1.0.0", instr)
	resp, body := e.do(t, http.MethodPost, "/v1/workspaces/"+wsA+"/publish/stage",
		e.as(store.RolePublisher, wsA),
		stageRequest("inline-conflict", "1.0.0", desc, []map[string]string{
			{"mediaType": spec.MediaTypeAgentInstructions, "contentBase64": b64(instr)},
		}))
	if resp.StatusCode != http.StatusConflict || body["type"] != PVersionConflict {
		t.Fatalf("version conflict stage = %d: %v", resp.StatusCode, body)
	}
	if body["existingDigest"] == "" {
		t.Fatalf("version conflict body lacks existingDigest: %v", body)
	}
}

func TestInlineStageIdempotencyReplayAndConflict(t *testing.T) {
	e := newTestEnv(t)
	instr := []byte("idempotent instructions")
	desc := stageAgentDescriptor("inline-idem", "1.0.0", instr)
	payload := stageRequest("inline-idem", "1.0.0", desc, []map[string]string{
		{"mediaType": spec.MediaTypeAgentInstructions, "contentBase64": b64(instr)},
	})
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	headers := e.as(store.RolePublisher, wsA)
	headers["Idempotency-Key"] = "stage-idem-key-1"
	path := "/v1/workspaces/" + wsA + "/publish/stage"
	ctx := context.Background()
	window := time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC)

	resp, body1 := e.doRaw(t, http.MethodPost, path, headers, string(raw))
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("first stage = %d: %v", resp.StatusCode, body1)
	}
	sess1 := body1["session"].(map[string]any)
	if got := len(e.st.AuditEntries()); got != 2 {
		t.Fatalf("audit rows after first stage = %d, want 2", got)
	}
	if n, err := e.st.CountPublishes(ctx, wsA, window); err != nil || n != 1 {
		t.Fatalf("usage after first stage = %d, %v; want 1", n, err)
	}

	resp, body2 := e.doRaw(t, http.MethodPost, path, headers, string(raw))
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("replay stage = %d: %v", resp.StatusCode, body2)
	}
	sess2 := body2["session"].(map[string]any)
	if sess2["id"] != sess1["id"] || sess2["manifestDigest"] != sess1["manifestDigest"] {
		t.Fatalf("replay session = %v, want %v", sess2, sess1)
	}
	if !reflect.DeepEqual(body1, body2) {
		t.Fatalf("replay body = %v, want %v", body2, body1)
	}
	if got := len(e.st.AuditEntries()); got != 2 {
		t.Fatalf("replay appended audit rows: %d, want 2", got)
	}
	if n, err := e.st.CountPublishes(ctx, wsA, window); err != nil || n != 1 {
		t.Fatalf("replay bumped usage to %d, %v; want 1", n, err)
	}
	if open, err := e.st.CountOpenSessions(ctx, wsA); err != nil || open != 1 {
		t.Fatalf("replay created sessions: %d, %v; want 1", open, err)
	}

	otherDesc := stageAgentDescriptor("inline-idem", "1.0.1", instr)
	otherRaw, err := json.Marshal(stageRequest("inline-idem", "1.0.1", otherDesc, []map[string]string{
		{"mediaType": spec.MediaTypeAgentInstructions, "contentBase64": b64(instr)},
	}))
	if err != nil {
		t.Fatal(err)
	}
	resp, body3 := e.doRaw(t, http.MethodPost, path, headers, string(otherRaw))
	if resp.StatusCode != http.StatusConflict || body3["type"] != PIdempotencyConflict {
		t.Fatalf("mismatched retry = %d: %v", resp.StatusCode, body3)
	}
	if n, err := e.st.CountPublishes(ctx, wsA, window); err != nil || n != 1 {
		t.Fatalf("conflict bumped usage to %d, %v; want 1", n, err)
	}
	if open, err := e.st.CountOpenSessions(ctx, wsA); err != nil || open != 1 {
		t.Fatalf("conflict created sessions: %d, %v; want 1", open, err)
	}
	if got := countStageAudits(e.st.AuditEntries(), "denied"); got != 1 {
		t.Fatalf("denied stage audits after conflict = %d, want 1", got)
	}
}

func TestInlineStageCorruptIdempotencyRecordReturns500(t *testing.T) {
	instr := []byte("corrupt idempotency instructions")
	desc := stageAgentDescriptor("inline-corrupt", "1.0.0", instr)
	payload := stageRequest("inline-corrupt", "1.0.0", desc, []map[string]string{
		{"mediaType": spec.MediaTypeAgentInstructions, "contentBase64": b64(instr)},
	})
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	path := "/v1/workspaces/" + wsA + "/publish/stage"
	req, err := http.NewRequest(http.MethodPost, path, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Idempotency-Key", "stage-corrupt-key")
	key := idempotencyKey(wsA, req)
	hash := spec.SHA256Hex(raw)

	cases := []struct {
		name   string
		status int
		record string
	}{
		{"status-too-low", 0, fmt.Sprintf(`{"requestHash":%q,"response":{"ok":true}}`, hash)},
		{"status-too-high", 600, fmt.Sprintf(`{"requestHash":%q,"response":{"ok":true}}`, hash)},
		{"malformed-envelope", http.StatusCreated, `{"requestHash":`},
		{"missing-request-hash", http.StatusCreated, `{"response":{"ok":true}}`},
		{"missing-response", http.StatusCreated, fmt.Sprintf(`{"requestHash":%q}`, hash)},
		{"invalid-response-json", http.StatusCreated, fmt.Sprintf(`{"requestHash":%q,"response":tru}`, hash)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newTestEnv(t)
			if err := e.st.SaveIdempotency(context.Background(), key, tc.status, []byte(tc.record)); err != nil {
				t.Fatal(err)
			}
			headers := e.as(store.RolePublisher, wsA)
			headers["Idempotency-Key"] = "stage-corrupt-key"
			resp, body := e.doRaw(t, http.MethodPost, path, headers, string(raw))
			if resp.StatusCode != http.StatusInternalServerError || body["type"] != PInternal {
				t.Fatalf("corrupt record stage = %d: %v", resp.StatusCode, body)
			}
			found := false
			for _, entry := range e.st.AuditEntries() {
				if entry.Action == "publish.stage" && entry.Outcome == "error" &&
					strings.Contains(string(entry.Detail), "idempotency-corrupt") {
					found = true
				}
			}
			if !found {
				t.Fatal("missing idempotency-corrupt audit entry")
			}
			if open, err := e.st.CountOpenSessions(context.Background(), wsA); err != nil || open != 0 {
				t.Fatalf("open sessions = %d, %v; want 0", open, err)
			}
		})
	}
}

func countStageAudits(entries []store.AuditEntry, outcome string) int {
	n := 0
	for _, entry := range entries {
		if entry.Action == "publish.stage" && entry.Outcome == outcome {
			n++
		}
	}
	return n
}

type failingStageBackend struct {
	oci.Backend
	pushBlobErr     error
	allowBlobs      int
	blobCalls       int
	pushManifestErr error
}

func (f *failingStageBackend) PushBlob(ctx context.Context, repo string, content []byte) (string, error) {
	f.blobCalls++
	if f.pushBlobErr != nil && f.blobCalls > f.allowBlobs {
		return "", f.pushBlobErr
	}
	return f.Backend.PushBlob(ctx, repo, content)
}

func (f *failingStageBackend) PushManifestBytes(ctx context.Context, repo, tag string, raw []byte) (string, error) {
	if f.pushManifestErr != nil {
		return "", f.pushManifestErr
	}
	return f.Backend.PushManifestBytes(ctx, repo, tag, raw)
}

func TestInlineStagePushFailureMarksSessionFailed(t *testing.T) {
	cases := []struct {
		name       string
		wantReason string
		wrap       func(oci.Backend) oci.Backend
	}{
		{"config-push-fails", "backend-push-config", func(be oci.Backend) oci.Backend {
			return &failingStageBackend{Backend: be, pushBlobErr: errors.New("config push failed")}
		}},
		{"layer-push-fails", "backend-push-layer", func(be oci.Backend) oci.Backend {
			return &failingStageBackend{Backend: be, pushBlobErr: errors.New("layer push failed"), allowBlobs: 1}
		}},
		{"manifest-push-fails", "backend-push-manifest", func(be oci.Backend) oci.Backend {
			return &failingStageBackend{Backend: be, pushManifestErr: errors.New("manifest push failed")}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newTestEnv(t)
			instr := []byte("push failure instructions")
			desc := stageAgentDescriptor("inline-push-fail", "1.0.0", instr)
			e.srv.Backend = tc.wrap(e.backend)
			resp, body := e.do(t, http.MethodPost, "/v1/workspaces/"+wsA+"/publish/stage",
				e.as(store.RolePublisher, wsA),
				stageRequest("inline-push-fail", "1.0.0", desc, []map[string]string{
					{"mediaType": spec.MediaTypeAgentInstructions, "contentBase64": b64(instr)},
				}))
			if resp.StatusCode != http.StatusInternalServerError || body["type"] != PInternal {
				t.Fatalf("failed stage push = %d: %v", resp.StatusCode, body)
			}
			states, err := e.st.SessionStateCounts(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if states[store.SessionFailed] != 1 || states[store.SessionValidating] != 0 {
				t.Fatalf("session states = %v, want one failed", states)
			}
			if open, err := e.st.CountOpenSessions(context.Background(), wsA); err != nil || open != 0 {
				t.Fatalf("open sessions = %d, %v; want 0", open, err)
			}
			found := false
			for _, entry := range e.st.AuditEntries() {
				if entry.Action == "publish.stage" && entry.Outcome == "error" &&
					strings.Contains(string(entry.Detail), tc.wantReason) {
					found = true
				}
			}
			if !found {
				t.Fatalf("missing %s error audit entry", tc.wantReason)
			}
		})
	}
}

type failCreateSessionStore struct {
	store.Store
	err error
}

func (f failCreateSessionStore) CreateSession(context.Context, *store.PublishSession) error {
	return f.err
}

func TestInlineStageCreatesSessionBeforePushingBlobs(t *testing.T) {
	e := newTestEnv(t)
	instr := []byte("orphan-free instructions")
	desc := stageAgentDescriptor("inline-orphan", "1.0.0", instr)
	e.srv.Store = failCreateSessionStore{Store: e.st, err: errors.New("db create failed")}
	resp, body := e.do(t, http.MethodPost, "/v1/workspaces/"+wsA+"/publish/stage",
		e.as(store.RolePublisher, wsA),
		stageRequest("inline-orphan", "1.0.0", desc, []map[string]string{
			{"mediaType": spec.MediaTypeAgentInstructions, "contentBase64": b64(instr)},
		}))
	if resp.StatusCode != http.StatusInternalServerError || body["type"] != PInternal {
		t.Fatalf("stage with failing CreateSession = %d: %v", resp.StatusCode, body)
	}
	repo := spec.RepoPath("acme", spec.TypeAgent, "inline-orphan")
	for _, blob := range [][]byte{[]byte(desc), instr} {
		exists, err := e.backend.BlobExists(t.Context(), repo, spec.SHA256Hex(blob))
		if err != nil {
			t.Fatal(err)
		}
		if exists {
			t.Fatalf("blob %s pushed despite CreateSession failure", spec.SHA256Hex(blob))
		}
	}
	if open, err := e.st.CountOpenSessions(context.Background(), wsA); err != nil || open != 0 {
		t.Fatalf("open sessions = %d, %v; want 0", open, err)
	}
	if got := countStageAudits(e.st.AuditEntries(), "error"); got != 1 {
		t.Fatalf("stage error audits = %d, want 1", got)
	}
}

func TestInlineStageQuotaCapsReturn429(t *testing.T) {
	cases := []struct {
		key   string
		apply func(*store.Quotas)
	}{
		{"max_layers", func(q *store.Quotas) { q.MaxLayers = 1 }},
		{"max_layer_bytes", func(q *store.Quotas) { q.MaxLayerBytes = 4 }},
		{"max_artifact_bytes", func(q *store.Quotas) { q.MaxArtifactBytes = 5 }},
	}
	for _, tc := range cases {
		t.Run(tc.key, func(t *testing.T) {
			e := newTestEnv(t)
			instr := []byte("instructions")
			name := "inline-cap-" + strings.ReplaceAll(tc.key, "_", "-")
			desc := stageAgentDescriptor(name, "1.0.0", instr)
			payload := stageRequest(name, "1.0.0", desc, []map[string]string{
				{"mediaType": spec.MediaTypeAgentInstructions, "contentBase64": b64(instr)},
			})
			if tc.key == "max_layers" {
				payload["layers"] = []map[string]string{
					{"mediaType": spec.MediaTypeAgentInstructions, "contentBase64": b64(instr)},
					{"mediaType": spec.MediaTypeReadme, "contentBase64": b64([]byte("# Readme"))},
				}
			}
			q := store.DefaultQuotas
			tc.apply(&q)
			e.st.SetDefaultQuotas(q)
			resp, body := e.do(t, http.MethodPost, "/v1/workspaces/"+wsA+"/publish/stage",
				e.as(store.RolePublisher, wsA), payload)
			if resp.StatusCode != http.StatusTooManyRequests || body["type"] != PQuotaExceeded {
				t.Fatalf("quota cap = %d: %v", resp.StatusCode, body)
			}
			if body["quotaKey"] != tc.key || resp.Header.Get("Retry-After") == "" {
				t.Fatalf("quota response = %v, Retry-After=%q", body, resp.Header.Get("Retry-After"))
			}
			if got := countStageAudits(e.st.AuditEntries(), "denied"); got != 1 {
				t.Fatalf("denied audits = %d, want 1", got)
			}
		})
	}
}

func TestSessionManifestQuotaCapsReturn429(t *testing.T) {
	cases := []struct {
		key   string
		apply func(*store.Quotas)
	}{
		{"max_layers", func(q *store.Quotas) { q.MaxLayers = 0 }},
		{"max_layer_bytes", func(q *store.Quotas) { q.MaxLayerBytes = 1 }},
		{"max_artifact_bytes", func(q *store.Quotas) { q.MaxArtifactBytes = 1 }},
	}
	for _, tc := range cases {
		t.Run(tc.key, func(t *testing.T) {
			e := newTestEnv(t)
			name := "manifest-cap-" + strings.ReplaceAll(tc.key, "_", "-")
			desc, digest := e.fixture(t, wsA, name, "1.0.0", "d")
			sessID, ok := e.createSessionRaw(t, wsA, name, "1.0.0", desc, nil)
			if !ok {
				t.Fatal("session create failed")
			}
			q := store.DefaultQuotas
			tc.apply(&q)
			e.st.SetDefaultQuotas(q)
			resp, body := e.do(t, http.MethodPut, "/v1/publish/sessions/"+sessID+"/manifest",
				e.as(store.RolePublisher, wsA), map[string]any{"manifestDigest": digest})
			if resp.StatusCode != http.StatusTooManyRequests || body["type"] != PQuotaExceeded {
				t.Fatalf("manifest quota cap = %d: %v", resp.StatusCode, body)
			}
			if body["quotaKey"] != tc.key || resp.Header.Get("Retry-After") == "" {
				t.Fatalf("quota response = %v, Retry-After=%q", body, resp.Header.Get("Retry-After"))
			}
		})
	}
}

func TestInlineStageEnsureExternalHostForECR(t *testing.T) {
	tokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"authorizationData": []map[string]any{{
				"authorizationToken": base64.StdEncoding.EncodeToString([]byte("AWS:secret")),
				"proxyEndpoint":      "https://ecr.example.test/",
			}},
		})
	}))
	defer tokenSrv.Close()
	ecr := oci.NewECR("", "us-east-1", "AKIDEXAMPLE", "secretkey", "")
	ecr.TokenEndpoint = tokenSrv.URL + "/"
	ecr.Client = tokenSrv.Client()
	e := newTestEnv(t)
	e.srv.Backend = ecr

	instr := []byte("ecr hostful")
	desc := stageAgentDescriptor("ecr-hostful", "1.0.0", instr)
	resp, body := e.do(t, http.MethodPost, "/v1/workspaces/"+wsA+"/publish/sessions",
		e.as(store.RolePublisher, wsA), map[string]any{
			"type": "agent", "name": "ecr-hostful", "version": "1.0.0", "descriptor": json.RawMessage(desc),
		})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("session create with ECR = %d: %v", resp.StatusCode, body)
	}
	plan := body["pushPlan"].(map[string]any)
	wantRepo := "ecr.example.test/" + spec.RepoPath("acme", spec.TypeAgent, "ecr-hostful")
	if plan["repo"] != wantRepo {
		t.Fatalf("pushPlan.repo = %v, want %s", plan["repo"], wantRepo)
	}

	badSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer badSrv.Close()
	badECR := oci.NewECR("", "us-east-1", "AKIDEXAMPLE", "secretkey", "")
	badECR.TokenEndpoint = badSrv.URL + "/"
	badECR.Client = badSrv.Client()
	e.srv.Backend = badECR
	badDesc := stageAgentDescriptor("ecr-unavailable", "1.0.0", instr)
	resp, body = e.do(t, http.MethodPost, "/v1/workspaces/"+wsA+"/publish/sessions",
		e.as(store.RolePublisher, wsA), map[string]any{
			"type": "agent", "name": "ecr-unavailable", "version": "1.0.0", "descriptor": json.RawMessage(badDesc),
		})
	if resp.StatusCode != http.StatusServiceUnavailable || body["type"] != PBackendDown {
		t.Fatalf("session create with unavailable ECR = %d: %v", resp.StatusCode, body)
	}
	resp, body = e.do(t, http.MethodPost, "/v1/workspaces/"+wsA+"/publish/stage",
		e.as(store.RolePublisher, wsA),
		stageRequest("ecr-stage-unavailable", "1.0.0", stageAgentDescriptor("ecr-stage-unavailable", "1.0.0", instr), []map[string]string{
			{"mediaType": spec.MediaTypeAgentInstructions, "contentBase64": b64(instr)},
		}))
	if resp.StatusCode != http.StatusServiceUnavailable || body["type"] != PBackendDown {
		t.Fatalf("stage with unavailable ECR = %d: %v", resp.StatusCode, body)
	}
	if open, err := e.st.CountOpenSessions(context.Background(), wsA); err != nil || open != 1 {
		t.Fatalf("open sessions = %d, %v; want 1 (only the first successful session)", open, err)
	}
}

func TestSessionManifestRejectsInstructionsDigestMismatch(t *testing.T) {
	e := newTestEnv(t)
	name, version := "session-mismatch", "1.0.0"
	instr := []byte("actual instructions")
	instrDigest := spec.SHA256Hex(instr)
	declaredDigest := spec.SHA256Hex([]byte("declared instructions"))
	desc := fmt.Sprintf(`{"schemaVersion":1,"type":"agent","spec":{"name":%q,"version":%q,"instructionsDigest":%q}}`,
		name, version, declaredDigest)
	cfgDigest := spec.SHA256Hex([]byte(desc))
	repo := spec.RepoPath("acme", spec.TypeAgent, name)
	if _, err := e.backend.PushBlob(t.Context(), repo, []byte(desc)); err != nil {
		t.Fatal(err)
	}
	if _, err := e.backend.PushBlob(t.Context(), repo, instr); err != nil {
		t.Fatal(err)
	}
	mf := &spec.OCIManifest{
		SchemaVersion: 2,
		MediaType:     spec.MediaTypeManifest,
		Config:        spec.OCIDescriptor{MediaType: spec.ConfigMediaType(spec.TypeAgent), Digest: cfgDigest, Size: int64(len(desc))},
		Layers:        []spec.OCIDescriptor{{MediaType: spec.MediaTypeAgentInstructions, Digest: instrDigest, Size: int64(len(instr))}},
		Annotations: map[string]string{
			spec.AnnotationCreated:   "2026-11-17T12:00:00Z",
			spec.AnnotationVersion:   version,
			spec.AnnotationName:      name,
			spec.AnnotationType:      "agent",
			spec.AnnotationWorkspace: wsA,
		},
	}
	md, err := e.backend.PushManifest(t.Context(), repo, "", mf)
	if err != nil {
		t.Fatal(err)
	}
	sessID, ok := e.createSessionRaw(t, wsA, name, version, json.RawMessage(desc), nil)
	if !ok {
		t.Fatal("session create failed")
	}
	resp, body := e.do(t, http.MethodPut, "/v1/publish/sessions/"+sessID+"/manifest",
		e.as(store.RolePublisher, wsA), map[string]any{"manifestDigest": md})
	if resp.StatusCode != http.StatusUnprocessableEntity || body["type"] != PValidationFailed {
		t.Fatalf("session instructions mismatch = %d: %v", resp.StatusCode, body)
	}
}
