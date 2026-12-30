// Package contract is the C2 REST contract suite (design-registry.md §5.2):
// it drives the HTTP surface from the outside with the wire headers spelled
// out, so header renames, status drift, or oracle leaks fail here even when
// in-package tests are updated alongside the handler.
package contract

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/weftplane/weftplane-registry/internal/oci"
	"github.com/weftplane/weftplane-registry/internal/registry"
	"github.com/weftplane/weftplane-registry/internal/spec"
	"github.com/weftplane/weftplane-registry/internal/store"
)

const (
	wsA = "11111111-1111-1111-1111-111111111111"
	wsB = "22222222-2222-2222-2222-222222222222"

	hActorType   = "X-Weftplane-Actor-Type"
	hActorID     = "X-Weftplane-Actor-Id"
	hWorkspaceID = "X-Weftplane-Workspace-Id"
	hRole        = "X-Weftplane-Role"
	hService     = "X-Weftplane-Service"
	hRequestID   = "X-Request-Id"
	hDegraded    = "X-Weftplane-Degraded"

	problemBase = "https://weftplane.io/problems/registry/"
)

type env struct {
	srv     *registry.Server
	http    *httptest.Server
	backend *oci.Memory
}

func newEnv(t *testing.T) *env {
	t.Helper()
	st := store.NewMemoryStore()
	be := oci.NewMemory()
	s := registry.NewServer(st, be, nil)
	e := &env{srv: s, backend: be}
	e.http = httptest.NewServer(s.Handler())
	t.Cleanup(e.http.Close)
	for _, ws := range []struct{ id, ns string }{{wsA, "acme"}, {wsB, "beta"}} {
		if err := st.UpsertWorkspace(t.Context(), store.WorkspaceBackend{
			WorkspaceID: ws.id, DisplayName: "ws", BackendNS: ws.ns, BackendKind: "distribution",
		}); err != nil {
			t.Fatal(err)
		}
	}
	return e
}

func (e *env) as(role, ws string) map[string]string {
	return map[string]string{
		hActorType:   "user",
		hActorID:     "u-1",
		hWorkspaceID: ws,
		hRole:        role,
		hRequestID:   "req-contract",
	}
}

func (e *env) do(t *testing.T, method, path string, headers map[string]string, body any) (*http.Response, []byte) {
	t.Helper()
	var rd io.Reader = bytes.NewReader(nil)
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		rd = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, e.http.URL+path, rd)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp, raw
}

// jsonBody decodes a JSON object body or fails.
func jsonBody(t *testing.T, raw []byte) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("body %q is not JSON: %v", raw, err)
	}
	return m
}

func wantProblem(t *testing.T, raw []byte, status int, slug string) {
	t.Helper()
	body := jsonBody(t, raw)
	if body["type"] != slug {
		t.Fatalf("problem type = %v, want %s (body %s)", body["type"], slug, raw)
	}
	if body["status"].(float64) != float64(status) {
		t.Fatalf("problem status = %v, want %d", body["status"], status)
	}
}

// nsFor mirrors the fixture workspaces' backend namespaces.
func nsFor(ws string) string {
	if ws == wsA {
		return "acme"
	}
	return "beta"
}

// fixture pushes a valid agent artifact into the memory backend and returns
// the descriptor blob and manifest digest.
func (e *env) fixture(t *testing.T, ws, name, version, description string) (json.RawMessage, string) {
	t.Helper()
	instr := []byte("you are a test agent for " + name + " " + version)
	sum := sha256.Sum256(instr)
	instrDigest := "sha256:" + hex.EncodeToString(sum[:])
	cfg := fmt.Sprintf(`{"schemaVersion":1,"type":"agent","spec":{"name":%q,"version":%q,"description":%q,"instructionsDigest":%q,"labels":["sre"]}}`,
		name, version, description, instrDigest)
	cfgDigest := spec.SHA256Hex([]byte(cfg))
	mf := &spec.OCIManifest{
		SchemaVersion: 2,
		MediaType:     spec.MediaTypeManifest,
		Config:        spec.OCIDescriptor{MediaType: spec.ConfigMediaType(spec.TypeAgent), Digest: cfgDigest, Size: int64(len(cfg))},
		Layers:        []spec.OCIDescriptor{{MediaType: spec.MediaTypeAgentInstructions, Digest: instrDigest, Size: int64(len(instr))}},
		Annotations: map[string]string{
			spec.AnnotationCreated:   "2026-11-17T12:00:00Z",
			spec.AnnotationVersion:   version,
			spec.AnnotationName:      name,
			spec.AnnotationType:      "agent",
			spec.AnnotationWorkspace: ws,
		},
	}
	repo := spec.RepoPath(nsFor(ws), spec.TypeAgent, name)
	if _, err := e.backend.PushBlob(t.Context(), repo, []byte(cfg)); err != nil {
		t.Fatal(err)
	}
	if _, err := e.backend.PushBlob(t.Context(), repo, instr); err != nil {
		t.Fatal(err)
	}
	digest, err := e.backend.PushManifest(t.Context(), repo, "", mf)
	if err != nil {
		t.Fatal(err)
	}
	return json.RawMessage(cfg), digest
}

func (e *env) createSession(t *testing.T, ws, name, version string, desc json.RawMessage, channels []string) string {
	t.Helper()
	resp, raw := e.do(t, http.MethodPost, "/v1/workspaces/"+ws+"/publish/sessions",
		e.as(store.RolePublisher, ws), map[string]any{
			"type": "agent", "name": name, "version": version,
			"descriptor": desc, "channels": channels,
		})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("session create: %d: %s", resp.StatusCode, raw)
	}
	return jsonBody(t, raw)["session"].(map[string]any)["id"].(string)
}

func (e *env) reportAndCommit(t *testing.T, sessID, manifestDigest string, headers map[string]string) *http.Response {
	t.Helper()
	resp, raw := e.do(t, http.MethodPut, "/v1/publish/sessions/"+sessID+"/manifest",
		headers, map[string]any{"manifestDigest": manifestDigest})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("manifest report: %d: %s", resp.StatusCode, raw)
	}
	resp, _ = e.do(t, http.MethodPost, "/v1/publish/sessions/"+sessID+"/commit", headers, map[string]any{})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("commit: %d", resp.StatusCode)
	}
	return resp
}

func (e *env) publish(t *testing.T, ws, name, version string) map[string]any {
	t.Helper()
	desc, md := e.fixture(t, ws, name, version, "d")
	sessID := e.createSession(t, ws, name, version, desc, nil)
	h := e.as(store.RolePublisher, ws)
	if resp, _ := e.do(t, http.MethodPut, "/v1/publish/sessions/"+sessID+"/manifest", h, map[string]any{"manifestDigest": md}); resp.StatusCode != http.StatusOK {
		t.Fatalf("manifest: %d", resp.StatusCode)
	}
	resp, raw := e.do(t, http.MethodPost, "/v1/publish/sessions/"+sessID+"/commit", h, map[string]any{})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("commit: %d: %s", resp.StatusCode, raw)
	}
	return jsonBody(t, raw)["version"].(map[string]any)
}

func TestForwardedContextMatrix(t *testing.T) {
	e := newEnv(t)

	resp, raw := e.do(t, http.MethodGet, "/v1/search", nil, nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("no context: %d, want 401", resp.StatusCode)
	}
	wantProblem(t, raw, 401, problemBase+"unauthenticated")

	// Role only, missing actor/workspace: 401.
	resp, _ = e.do(t, http.MethodGet, "/v1/search", map[string]string{hRole: store.RoleViewer}, nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("partial context: %d, want 401", resp.StatusCode)
	}

	// Unknown role: 401 (never interpreted as anonymous).
	resp, _ = e.do(t, http.MethodGet, "/v1/search", map[string]string{
		hRole: "superuser", hWorkspaceID: wsA, hActorID: "u",
	}, nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("invalid role: %d, want 401", resp.StatusCode)
	}

	// Unknown service identity: 401.
	resp, _ = e.do(t, http.MethodGet, "/v1/search", map[string]string{
		hRole: store.RoleViewer, hWorkspaceID: wsA, hActorID: "u", hService: "mystery",
	}, nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unknown service: %d, want 401", resp.StatusCode)
	}

	// Full context: 200 and the request id echoes.
	resp, _ = e.do(t, http.MethodGet, "/v1/search", e.as(store.RoleViewer, wsA), nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("valid context: %d", resp.StatusCode)
	}
	if resp.Header.Get(hRequestID) != "req-contract" {
		t.Fatalf("X-Request-Id = %q, want echo", resp.Header.Get(hRequestID))
	}
}

func TestRoleGateBeforeExistence(t *testing.T) {
	e := newEnv(t)
	// A viewer hitting a publisher-only route for a nonexistent session gets
	// 403, never 404 (no role-oracle).
	resp, raw := e.do(t, http.MethodGet, "/v1/publish/sessions/00000000-0000-0000-0000-000000000000",
		e.as(store.RoleViewer, wsA), nil)
	wantProblem(t, raw, 403, problemBase+"forbidden")
	_ = resp

	// Same route for a publisher is 404 (allowed role, absent resource).
	resp, raw = e.do(t, http.MethodGet, "/v1/publish/sessions/00000000-0000-0000-0000-000000000000",
		e.as(store.RolePublisher, wsA), nil)
	wantProblem(t, raw, 404, problemBase+"not-found")
}

func TestNotFoundOracleByteIdentical(t *testing.T) {
	e := newEnv(t)
	ver := e.publish(t, wsA, "visible", "1.0.0")

	// Absent artifact in an entitled workspace vs cross-workspace invisible
	// artifact: byte-identical 404s (no existence oracle).
	resp1, raw1 := e.do(t, http.MethodGet, "/v1/artifacts/00000000-0000-0000-0000-000000000000", e.as(store.RoleViewer, wsA), nil)
	resp2, raw2 := e.do(t, http.MethodGet, "/v1/artifacts/"+ver["artifactId"].(string), e.as(store.RoleViewer, wsB), nil)
	if resp1.StatusCode != 404 || resp2.StatusCode != 404 {
		t.Fatalf("statuses %d/%d, want 404/404", resp1.StatusCode, resp2.StatusCode)
	}
	if !bytes.Equal(raw1, raw2) {
		t.Fatalf("404 bodies differ:\n%s\n%s", raw1, raw2)
	}
}

func TestPublishFlowContract(t *testing.T) {
	e := newEnv(t)
	desc, md := e.fixture(t, wsA, "flow-agent", "1.0.0", "contract")
	resp, raw := e.do(t, http.MethodPost, "/v1/workspaces/"+wsA+"/publish/sessions",
		e.as(store.RolePublisher, wsA), map[string]any{
			"type": "agent", "name": "flow-agent", "version": "1.0.0",
			"descriptor": desc, "channels": []string{"stable"},
		})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create: %d: %s", resp.StatusCode, raw)
	}
	body := jsonBody(t, raw)
	sess := body["session"].(map[string]any)
	if sess["state"] != "validating" {
		t.Fatalf("state = %v", sess["state"])
	}
	plan := body["pushPlan"].(map[string]any)
	if plan["repo"] != "localhost:5000/acme/weftplane/agent/flow-agent" || plan["versionTag"] != "v1.0.0" {
		t.Fatalf("pushPlan = %v", plan)
	}
	report := body["report"].(map[string]any)
	if report["referrals"].(map[string]any)["status"] != "passed" {
		t.Fatalf("report = %v", report)
	}

	sessID := sess["id"].(string)
	h := e.as(store.RolePublisher, wsA)
	resp, raw = e.do(t, http.MethodPut, "/v1/publish/sessions/"+sessID+"/manifest", h, map[string]any{"manifestDigest": md})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("manifest: %d: %s", resp.StatusCode, raw)
	}
	if jsonBody(t, raw)["session"].(map[string]any)["state"] != "validated" {
		t.Fatalf("state after manifest: %s", raw)
	}

	resp, raw = e.do(t, http.MethodPost, "/v1/publish/sessions/"+sessID+"/commit", h, map[string]any{})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("commit: %d: %s", resp.StatusCode, raw)
	}
	ver := jsonBody(t, raw)["version"].(map[string]any)
	artID := ver["artifactId"].(string)

	// The version tag and channel tag landed in the backend (§6.1 step 9).
	for _, tag := range []string{"v1.0.0", "channel-stable"} {
		if got, err := e.backend.ResolveTag(t.Context(), "acme/weftplane/agent/flow-agent", tag); err != nil || got != md {
			t.Fatalf("tag %s = %q %v, want pushed to %s", tag, got, err, md)
		}
	}

	// Resolve shape.
	resp, raw = e.do(t, http.MethodGet, "/v1/resolve?type=agent&name=flow-agent&version=1.0.0", e.as(store.RoleDeployer, wsA), nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("resolve: %d: %s", resp.StatusCode, raw)
	}
	res := jsonBody(t, raw)
	if res["digest"] != md || res["repo"] != "localhost:5000/acme/weftplane/agent/flow-agent" {
		t.Fatalf("resolve = %v", res)
	}
	// Both shapes pinned together (S2 H-1 + S1 F2): referrals is a required
	// wire field on resolve and the repo reference is host-ful.
	if refs, ok := res["referrals"].([]any); !ok || len(refs) != 0 {
		t.Fatalf("resolve referrals = %v, want empty array", res["referrals"])
	}

	// Artifact detail carries descriptor, verification, and curation.
	resp, raw = e.do(t, http.MethodGet, "/v1/artifacts/"+artID, e.as(store.RoleViewer, wsA), nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("detail: %d", resp.StatusCode)
	}
	detail := jsonBody(t, raw)
	if detail["descriptor"] == nil {
		t.Fatal("detail lacks descriptor")
	}
	if detail["verification"] == nil || detail["curation"] == nil {
		t.Fatalf("detail missing verification/curation: %v", detail)
	}
}

func TestVersionConflictCarriesDigest(t *testing.T) {
	e := newEnv(t)
	e.publish(t, wsA, "conflicted", "1.0.0")
	desc2, md2 := e.fixture(t, wsA, "conflicted", "1.0.0", "divergent")
	sessID := e.createSession(t, wsA, "conflicted", "1.0.0", desc2, nil)
	e.reportAndCommitExpect(t, sessID, md2, e.as(store.RolePublisher, wsA), 409)
}

func (e *env) reportAndCommitExpect(t *testing.T, sessID, md string, h map[string]string, wantStatus int) {
	t.Helper()
	resp, raw := e.do(t, http.MethodPut, "/v1/publish/sessions/"+sessID+"/manifest", h, map[string]any{"manifestDigest": md})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("manifest: %d: %s", resp.StatusCode, raw)
	}
	resp, raw = e.do(t, http.MethodPost, "/v1/publish/sessions/"+sessID+"/commit", h, map[string]any{})
	if resp.StatusCode != wantStatus {
		t.Fatalf("commit: %d: %s, want %d", resp.StatusCode, raw, wantStatus)
	}
	if wantStatus == http.StatusConflict {
		body := jsonBody(t, raw)
		if body["type"] != problemBase+"version-conflict" || body["existingDigest"] == "" {
			t.Fatalf("conflict body: %s", raw)
		}
	}
}

func TestIdempotencyKeyReplay(t *testing.T) {
	e := newEnv(t)
	desc, md := e.fixture(t, wsA, "idem", "1.0.0", "d")
	sessID := e.createSession(t, wsA, "idem", "1.0.0", desc, nil)
	h := e.as(store.RolePublisher, wsA)
	h["Idempotency-Key"] = "contract-key-1"

	if resp, raw := e.do(t, http.MethodPut, "/v1/publish/sessions/"+sessID+"/manifest", h, map[string]any{"manifestDigest": md}); resp.StatusCode != http.StatusOK {
		t.Fatalf("manifest: %d: %s", resp.StatusCode, raw)
	}
	resp1, raw1 := e.do(t, http.MethodPost, "/v1/publish/sessions/"+sessID+"/commit", h, map[string]any{})
	if resp1.StatusCode != http.StatusCreated {
		t.Fatalf("first commit: %d: %s", resp1.StatusCode, raw1)
	}
	resp2, raw2 := e.do(t, http.MethodPost, "/v1/publish/sessions/"+sessID+"/commit", h, map[string]any{})
	if resp2.StatusCode != http.StatusCreated {
		t.Fatalf("replay: %d", resp2.StatusCode)
	}
	if !bytes.Equal(raw1, raw2) {
		t.Fatalf("replay body differs:\n%s\n%s", raw1, raw2)
	}

	resp3, raw3 := e.do(t, http.MethodPost, "/v1/publish/sessions/"+sessID+"/commit", h, map[string]any{"policyPending": true})
	if resp3.StatusCode != http.StatusConflict {
		t.Fatalf("conflict commit: %d: %s", resp3.StatusCode, raw3)
	}
	wantProblem(t, raw3, 409, problemBase+"idempotency-conflict")
}

func TestQuota429WithRetryAfter(t *testing.T) {
	e := newEnv(t)
	var last *http.Response
	var lastRaw []byte
	for i := 0; i < 6; i++ {
		desc, _ := e.fixture(t, wsA, fmt.Sprintf("quota-%d", i), "1.0.0", "d")
		last, lastRaw = e.do(t, http.MethodPost, "/v1/workspaces/"+wsA+"/publish/sessions",
			e.as(store.RolePublisher, wsA), map[string]any{
				"type": "agent", "name": fmt.Sprintf("quota-%d", i), "version": "1.0.0", "descriptor": desc,
			})
	}
	if last.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("6th session: %d: %s", last.StatusCode, lastRaw)
	}
	wantProblem(t, lastRaw, 429, problemBase+"quota-exceeded")
	body := jsonBody(t, lastRaw)
	if body["quotaKey"] != "max_open_sessions" {
		t.Fatalf("quotaKey = %v", body["quotaKey"])
	}
	if last.Header.Get("Retry-After") == "" {
		t.Fatal("429 without Retry-After")
	}
}

func TestCursorAndLimitContract(t *testing.T) {
	e := newEnv(t)
	e.publish(t, wsA, "paged", "1.0.0")
	e.publish(t, wsA, "paged", "1.1.0")
	e.publish(t, wsA, "paged", "1.2.0")

	resp, raw := e.do(t, http.MethodGet, "/v1/artifacts/"+e.artifactID(t, wsA, "paged")+"/versions?limit=2",
		e.as(store.RoleViewer, wsA), nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("versions: %d: %s", resp.StatusCode, raw)
	}
	page1 := jsonBody(t, raw)
	if len(page1["versions"].([]any)) != 2 {
		t.Fatalf("page1 = %s", raw)
	}
	cursor, ok := page1["nextCursor"].(string)
	if !ok || cursor == "" {
		t.Fatalf("nextCursor missing: %s", raw)
	}

	resp, raw = e.do(t, http.MethodGet, "/v1/artifacts/"+e.artifactID(t, wsA, "paged")+"/versions?limit=2&cursor="+cursor,
		e.as(store.RoleViewer, wsA), nil)
	page2 := jsonBody(t, raw)
	seen := map[string]bool{}
	for _, item := range append(page1["versions"].([]any), page2["versions"].([]any)...) {
		id := item.(map[string]any)["id"].(string)
		if seen[id] {
			t.Fatal("cursor repeated a version")
		}
		seen[id] = true
	}
	if len(seen) != 3 {
		t.Fatalf("paged %d versions, want 3", len(seen))
	}

	// Tampered cursor: 422 validation-failed, not 500.
	resp, raw = e.do(t, http.MethodGet, "/v1/artifacts/"+e.artifactID(t, wsA, "paged")+"/versions?cursor=tampered",
		e.as(store.RoleViewer, wsA), nil)
	if resp.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("tampered cursor: %d: %s", resp.StatusCode, raw)
	}
	wantProblem(t, raw, 422, problemBase+"validation-failed")

	// limit clamps at 100 rather than erroring.
	resp, _ = e.do(t, http.MethodGet, "/v1/search?limit=500", e.as(store.RoleViewer, wsA), nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("limit clamp: %d", resp.StatusCode)
	}
}

func (e *env) artifactID(t *testing.T, ws, name string) string {
	t.Helper()
	resp, raw := e.do(t, http.MethodGet, "/v1/search?q="+name, e.as(store.RoleViewer, ws), nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("search: %d: %s", resp.StatusCode, raw)
	}
	results := jsonBody(t, raw)["results"].([]any)
	if len(results) == 0 {
		t.Fatalf("no results for %s", name)
	}
	return results[0].(map[string]any)["id"].(string)
}

func TestDegradedModeContract(t *testing.T) {
	e := newEnv(t)
	ver := e.publish(t, wsA, "degraded", "1.0.0")
	e.srv.SetDegraded(true)

	resp, raw := e.do(t, http.MethodPost, "/v1/workspaces/"+wsA+"/publish/sessions",
		e.as(store.RolePublisher, wsA), map[string]any{"type": "agent"})
	wantProblem(t, raw, 503, problemBase+"backend-unavailable")
	if resp.Header.Get(hDegraded) != "catalog-only" {
		t.Fatalf("missing %s header", hDegraded)
	}

	resp, _ = e.do(t, http.MethodGet, "/v1/resolve?type=agent&name=degraded&version=1.0.0", e.as(store.RoleDeployer, wsA), nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("degraded resolve: %d", resp.StatusCode)
	}

	// Detail in degraded mode omits descriptor (backend fetch skipped) but
	// still serves the catalog row.
	resp, raw = e.do(t, http.MethodGet, "/v1/artifacts/"+ver["artifactId"].(string), e.as(store.RoleViewer, wsA), nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("degraded detail: %d", resp.StatusCode)
	}
	if jsonBody(t, raw)["descriptor"] != nil {
		t.Fatal("degraded detail must omit descriptor")
	}
}

func TestStrictSchemaAndMethodProblems(t *testing.T) {
	e := newEnv(t)
	_, raw := e.do(t, http.MethodPost, "/v1/artifacts/00000000-0000-0000-0000-000000000000/curation",
		e.as(store.RolePublisher, wsA), map[string]any{"to": "reviewed", "extra": 1})
	wantProblem(t, raw, 400, problemBase+"strict-schema")

	resp, raw := e.do(t, http.MethodPost, "/v1/search", e.as(store.RoleViewer, wsA), nil)
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("405: %d", resp.StatusCode)
	}
	wantProblem(t, raw, 405, problemBase+"method-not-allowed")
}

func TestCurationContract(t *testing.T) {
	e := newEnv(t)
	ver := e.publish(t, wsA, "curated", "1.0.0")
	artID := ver["artifactId"].(string)

	// Graph-illegal jump: community -> featured is 422 regardless of role.
	_, raw := e.do(t, http.MethodPost, "/v1/artifacts/"+artID+"/curation",
		e.as(store.RoleAdmin, wsA), map[string]any{"to": "featured"})
	wantProblem(t, raw, 422, problemBase+"validation-failed")

	// Publisher ladder step is allowed.
	resp, raw := e.do(t, http.MethodPost, "/v1/artifacts/"+artID+"/curation",
		e.as(store.RolePublisher, wsA), map[string]any{"to": "reviewed", "reason": "contract"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("reviewed: %d: %s", resp.StatusCode, raw)
	}

	resp, raw = e.do(t, http.MethodGet, "/v1/artifacts/"+artID+"/curation", e.as(store.RoleViewer, wsA), nil)
	body := jsonBody(t, raw)
	if body["status"] != "reviewed" || len(body["history"].([]any)) != 1 {
		t.Fatalf("curation get: %s", raw)
	}
}

func TestShareContract(t *testing.T) {
	e := newEnv(t)
	ver := e.publish(t, wsA, "shared", "1.0.0")
	artID := ver["artifactId"].(string)

	// Deployer+grant contract: deploy scope suffices for resolve.
	resp, _ := e.do(t, http.MethodGet, "/v1/resolve?type=agent&name=shared&version=1.0.0", e.as(store.RoleDeployer, wsB), nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("pre-grant: %d, want 404", resp.StatusCode)
	}

	resp, raw := e.do(t, http.MethodPost, "/v1/artifacts/"+artID+"/share",
		e.as(store.RoleApprover, wsA), map[string]any{"grantedTo": wsB, "scope": "deploy"})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("grant: %d: %s", resp.StatusCode, raw)
	}
	grantID := jsonBody(t, raw)["id"].(string)

	// Approver in wsB cannot grant on wsA's artifact: the artifact is
	// invisible to them, so it is 404 (no existence oracle).
	resp, _ = e.do(t, http.MethodPost, "/v1/artifacts/"+artID+"/share",
		e.as(store.RoleApprover, wsB), map[string]any{"grantedTo": wsA, "scope": "read"})
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("cross-ws grant: %d, want 404", resp.StatusCode)
	}

	if resp, _ = e.do(t, http.MethodGet, "/v1/resolve?type=agent&name=shared&version=1.0.0", e.as(store.RoleDeployer, wsB), nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("post-grant: %d", resp.StatusCode)
	}

	resp, _ = e.do(t, http.MethodDelete, "/v1/artifacts/"+artID+"/share?grantId="+grantID, e.as(store.RoleApprover, wsA), nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("revoke: %d", resp.StatusCode)
	}
	resp, _ = e.do(t, http.MethodGet, "/v1/resolve?type=agent&name=shared&version=1.0.0", e.as(store.RoleDeployer, wsB), nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("post-revoke: %d, want 404", resp.StatusCode)
	}
}

func TestTombstoneContract(t *testing.T) {
	e := newEnv(t)
	ver := e.publish(t, wsA, "tombstoned", "1.0.0")

	resp, raw := e.do(t, http.MethodPost, "/v1/admin/tombstones", e.as(store.RoleAdmin, wsA),
		map[string]any{"artifactId": ver["artifactId"], "reason": "recall"})
	if resp.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("bad reason: %d: %s", resp.StatusCode, raw)
	}

	_, raw = e.do(t, http.MethodPost, "/v1/admin/tombstones", e.as(store.RoleAdmin, wsA),
		map[string]any{"artifactId": ver["artifactId"], "versionId": ver["id"], "reason": "security", "detail": "CVE"})
	// 201 body echoes ids; then resolve is 410 with the reason.
	resp, raw = e.do(t, http.MethodGet, "/v1/resolve?type=agent&name=tombstoned&version=1.0.0", e.as(store.RoleDeployer, wsA), nil)
	if resp.StatusCode != http.StatusGone {
		t.Fatalf("resolve: %d: %s, want 410", resp.StatusCode, raw)
	}
	body := jsonBody(t, raw)
	if body["reason"] != "security" || body["tombstonedBy"] == nil {
		t.Fatalf("410 body: %s", raw)
	}

	// Cross-workspace: plain 404 (no tombstone oracle).
	resp, _ = e.do(t, http.MethodGet, "/v1/resolve?type=agent&name=tombstoned&version=1.0.0", e.as(store.RoleDeployer, wsB), nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("cross-ws: %d, want 404", resp.StatusCode)
	}

	// Admin query endpoint (version-scoped tombstone needs both keys).
	resp, raw = e.do(t, http.MethodGet, "/v1/admin/tombstones?artifactId="+ver["artifactId"].(string)+"&versionId="+ver["id"].(string), e.as(store.RoleAdmin, wsA), nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("tombstone get: %d: %s", resp.StatusCode, raw)
	}
}

func TestPullCredentialsContract(t *testing.T) {
	e := newEnv(t)
	e.publish(t, wsA, "credentialed", "1.0.0")

	resp, raw := e.do(t, http.MethodPost, "/v1/pull-credentials", e.as(store.RoleDeployer, wsA),
		map[string]any{"type": "agent", "name": "credentialed", "version": "1.0.0"})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("credentials: %d: %s", resp.StatusCode, raw)
	}
	body := jsonBody(t, raw)
	if body["mode"] != "platform-managed" || body["repo"] != "localhost:5000/acme/weftplane/agent/credentialed" {
		t.Fatalf("credentials body: %s", raw)
	}
	if exp, ok := body["expiresAt"].(string); !ok || len(exp) != len("2026-11-17T12:00:00Z") {
		t.Fatalf("expiresAt = %v", body["expiresAt"])
	}

	// Refusal: unknown type is 422, not 500.
	_, raw = e.do(t, http.MethodPost, "/v1/pull-credentials", e.as(store.RoleDeployer, wsA),
		map[string]any{"type": "helm", "name": "x"})
	wantProblem(t, raw, 422, problemBase+"validation-failed")
}

func TestQuotasContract(t *testing.T) {
	e := newEnv(t)
	resp, raw := e.do(t, http.MethodGet, "/v1/workspaces/"+wsA+"/quotas", e.as(store.RoleAdmin, wsA), nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("quotas: %d: %s", resp.StatusCode, raw)
	}
	body := jsonBody(t, raw)
	if body["maxOpenSessions"].(float64) != 5 || body["usage"] == nil {
		t.Fatalf("quotas body: %s", raw)
	}

	// Admin of another workspace: 403 (workspace mismatch).
	resp, _ = e.do(t, http.MethodGet, "/v1/workspaces/"+wsA+"/quotas", e.as(store.RoleAdmin, wsB), nil)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-ws quotas: %d", resp.StatusCode)
	}
	// Same-workspace non-admin: 403.
	resp, _ = e.do(t, http.MethodGet, "/v1/workspaces/"+wsA+"/quotas", e.as(store.RolePublisher, wsA), nil)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("viewer quotas: %d", resp.StatusCode)
	}
}

func TestPolicyStateCoreOnly(t *testing.T) {
	e := newEnv(t)
	ver := e.publish(t, wsA, "policy", "1.0.0")

	resp, raw := e.do(t, http.MethodPost, "/v1/admin/policy-state", e.as(store.RoleAdmin, wsA),
		map[string]any{"versionId": ver["id"], "state": "pending"})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("user policy-state: %d: %s", resp.StatusCode, raw)
	}

	h := e.as(store.RoleAdmin, wsA)
	h[hService] = "core"
	resp, raw = e.do(t, http.MethodPost, "/v1/admin/policy-state", h,
		map[string]any{"versionId": ver["id"], "state": "pending"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("core policy-state: %d: %s", resp.StatusCode, raw)
	}

	// /resolve carries the policy state; Core/Gate refuse deploys
	// of pending versions on their side — the registry keeps serving them.
	resp, raw = e.do(t, http.MethodGet, "/v1/resolve?type=agent&name=policy&version=1.0.0", e.as(store.RoleDeployer, wsA), nil)
	if resp.StatusCode != http.StatusOK || jsonBody(t, raw)["policyState"] != "pending" {
		t.Fatalf("resolve pending: %d %s", resp.StatusCode, raw)
	}

	// Curation promotion is 422 policy-pending while the version is pending:
	// climb to reviewed first, then hit the pending gate on verified.
	resp, raw = e.do(t, http.MethodPost, "/v1/artifacts/"+ver["artifactId"].(string)+"/curation",
		e.as(store.RolePublisher, wsA), map[string]any{"to": "reviewed"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("reviewed while pending: %d: %s", resp.StatusCode, raw)
	}
	_, raw = e.do(t, http.MethodPost, "/v1/artifacts/"+ver["artifactId"].(string)+"/curation",
		e.as(store.RoleApprover, wsA), map[string]any{"to": "verified"})
	wantProblem(t, raw, 422, problemBase+"policy-pending")

	resp, _ = e.do(t, http.MethodPost, "/v1/admin/policy-state", h,
		map[string]any{"versionId": ver["id"], "state": "clear"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("clear: %d", resp.StatusCode)
	}
	resp, raw = e.do(t, http.MethodGet, "/v1/resolve?type=agent&name=policy&version=1.0.0", e.as(store.RoleDeployer, wsA), nil)
	if resp.StatusCode != http.StatusOK || jsonBody(t, raw)["policyState"] != "clear" {
		t.Fatalf("resolve cleared: %d %s", resp.StatusCode, raw)
	}
}

func TestSearchFacetsAndVisibility(t *testing.T) {
	e := newEnv(t)
	e.publish(t, wsA, "sre-agent", "1.0.0")
	e.publish(t, wsA, "sre-helper", "1.0.0")
	e.publish(t, wsB, "sre-agent", "1.0.0")

	resp, raw := e.do(t, http.MethodGet, "/v1/search?q=sre", e.as(store.RoleViewer, wsA), nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("search: %d", resp.StatusCode)
	}
	body := jsonBody(t, raw)
	results := body["results"].([]any)
	if len(results) != 2 {
		t.Fatalf("cross-workspace leak: %s", raw)
	}
	for _, r := range results {
		if r.(map[string]any)["workspaceId"] != wsA {
			t.Fatalf("foreign workspace result: %s", raw)
		}
	}
	if _, ok := body["facets"].(map[string]any); !ok {
		t.Fatal("facets missing")
	}
	if c, ok := body["nextCursor"].(string); ok && len(c) > 0 && len(jsonBody(t, raw)["results"].([]any)) > 0 {
		// A non-empty cursor on a full page is fine; just ensure it is opaque.
		if strings.ContainsAny(c, " ") {
			t.Fatalf("cursor not opaque: %q", c)
		}
	}
}

func TestSessionVisibility(t *testing.T) {
	e := newEnv(t)
	desc, _ := e.fixture(t, wsA, "owned", "1.0.0", "d")
	sessID := e.createSession(t, wsA, "owned", "1.0.0", desc, nil)

	// Another workspace's publisher: 404 (no cross-workspace session oracle).
	resp, raw := e.do(t, http.MethodGet, "/v1/publish/sessions/"+sessID, e.as(store.RolePublisher, wsB), nil)
	wantProblem(t, raw, 404, problemBase+"not-found")

	// Same workspace viewer: 403 (role gate first).
	resp, raw = e.do(t, http.MethodGet, "/v1/publish/sessions/"+sessID, e.as(store.RoleViewer, wsA), nil)
	wantProblem(t, raw, 403, problemBase+"forbidden")

	// Owner publisher: 200.
	resp, _ = e.do(t, http.MethodGet, "/v1/publish/sessions/"+sessID, e.as(store.RolePublisher, wsA), nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("owner get: %d", resp.StatusCode)
	}

	// Cancel then re-cancel: 409 session-state.
	resp, _ = e.do(t, http.MethodDelete, "/v1/publish/sessions/"+sessID, e.as(store.RolePublisher, wsA), nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("cancel: %d", resp.StatusCode)
	}
	_, raw = e.do(t, http.MethodDelete, "/v1/publish/sessions/"+sessID, e.as(store.RolePublisher, wsA), nil)
	wantProblem(t, raw, 409, problemBase+"session-state")
}

func TestVersionDetailContract(t *testing.T) {
	e := newEnv(t)
	desc, md := e.fixture(t, wsA, "version-detail", "1.0.0", "contract")
	sessID := e.createSession(t, wsA, "version-detail", "1.0.0", desc, []string{"stable"})
	h := e.as(store.RolePublisher, wsA)
	resp, raw := e.do(t, http.MethodPut, "/v1/publish/sessions/"+sessID+"/manifest", h, map[string]any{"manifestDigest": md})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("manifest: %d: %s", resp.StatusCode, raw)
	}
	resp, raw = e.do(t, http.MethodPost, "/v1/publish/sessions/"+sessID+"/commit", h, map[string]any{})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("commit: %d: %s", resp.StatusCode, raw)
	}
	ver := jsonBody(t, raw)["version"].(map[string]any)
	artID := ver["artifactId"].(string)
	path := "/v1/artifacts/" + artID + "/versions/1.0.0"

	resp, raw = e.do(t, http.MethodGet, path, e.as(store.RoleViewer, wsA), nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("version detail: %d: %s", resp.StatusCode, raw)
	}
	detail := jsonBody(t, raw)
	if detail["id"] != ver["id"] || detail["version"] != "1.0.0" || detail["digest"] != md {
		t.Fatalf("detail = %s", raw)
	}
	for _, k := range []string{"manifestMediaType", "configDigest", "sizeBytes", "layerCount", "publishedBy", "publishedAt", "policyState"} {
		if detail[k] == nil {
			t.Fatalf("detail missing %s: %s", k, raw)
		}
	}
	channels, ok := detail["channels"].([]any)
	if !ok || len(channels) != 1 || channels[0] != "stable" {
		t.Fatalf("channels = %v, want [stable]", detail["channels"])
	}

	resp, raw = e.do(t, http.MethodGet, "/v1/artifacts/"+artID+"/versions", e.as(store.RoleViewer, wsA), nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("versions list: %d: %s", resp.StatusCode, raw)
	}
	if list := jsonBody(t, raw)["versions"].([]any); len(list) != 1 || !reflect.DeepEqual(list[0], any(detail)) {
		t.Fatalf("detail %v != list entry %v", detail, list)
	}

	resp1, raw1 := e.do(t, http.MethodGet, "/v1/artifacts/"+artID+"/versions/9.9.9", e.as(store.RoleViewer, wsA), nil)
	resp2, raw2 := e.do(t, http.MethodGet, path, e.as(store.RoleViewer, wsB), nil)
	if resp1.StatusCode != http.StatusNotFound || resp2.StatusCode != http.StatusNotFound {
		t.Fatalf("404 statuses %d/%d, want 404/404", resp1.StatusCode, resp2.StatusCode)
	}
	if !bytes.Equal(raw1, raw2) {
		t.Fatalf("404 bodies differ:\n%s\n%s", raw1, raw2)
	}
	wantProblem(t, raw1, 404, problemBase+"not-found")

	resp, raw = e.do(t, http.MethodPost, "/v1/admin/tombstones", e.as(store.RoleAdmin, wsA),
		map[string]any{"artifactId": artID, "versionId": ver["id"], "reason": "security"})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("tombstone: %d: %s", resp.StatusCode, raw)
	}
	resp, raw = e.do(t, http.MethodGet, "/v1/artifacts/"+artID+"/versions", e.as(store.RoleViewer, wsA), nil)
	if resp.StatusCode != http.StatusOK || len(jsonBody(t, raw)["versions"].([]any)) != 0 {
		t.Fatalf("tombstoned list: %d: %s", resp.StatusCode, raw)
	}
	resp, raw = e.do(t, http.MethodGet, path, e.as(store.RoleViewer, wsA), nil)
	wantProblem(t, raw, 404, problemBase+"not-found")
}

func TestAdminWorkspaceUpsertContract(t *testing.T) {
	e := newEnv(t)
	const target = "33333333-3333-3333-3333-333333333333"
	path := "/v1/admin/workspaces/" + target

	adminOnly := e.as(store.RoleAdmin, wsA)
	resp, raw := e.do(t, http.MethodPut, path, adminOnly, map[string]any{"name": "team-alpha"})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("admin without service: %d: %s", resp.StatusCode, raw)
	}
	wantProblem(t, raw, 403, problemBase+"forbidden")

	core := e.as(store.RoleAdmin, wsA)
	core[hService] = "core"
	resp, raw = e.do(t, http.MethodPut, path, core, map[string]any{"name": "team-alpha"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("upsert: %d: %s", resp.StatusCode, raw)
	}
	body := jsonBody(t, raw)
	if body["workspaceId"] != target || body["displayName"] != "team-alpha" ||
		body["backendNs"] != "team-alpha" || body["backendKind"] != "distribution" {
		t.Fatalf("upsert body = %s", raw)
	}
}

func TestProblemContentTypeAlways(t *testing.T) {
	e := newEnv(t)
	cases := []struct {
		method, path string
		headers      map[string]string
		body         any
		status       int
	}{
		{http.MethodGet, "/v1/artifacts/00000000-0000-0000-0000-000000000000", e.as(store.RoleViewer, wsA), nil, 404},
		{http.MethodPost, "/v1/admin/tombstones", e.as(store.RoleViewer, wsA), map[string]any{}, 403},
		{http.MethodGet, "/v1/search?cursor=bad", e.as(store.RoleViewer, wsA), nil, 422},
	}
	for _, tc := range cases {
		resp, raw := e.do(t, tc.method, tc.path, tc.headers, tc.body)
		if resp.StatusCode != tc.status {
			t.Fatalf("%s %s = %d, want %d", tc.method, tc.path, resp.StatusCode, tc.status)
		}
		if ct := resp.Header.Get("Content-Type"); ct != "application/problem+json" {
			t.Fatalf("%s %s content-type = %q, body %s", tc.method, tc.path, ct, raw)
		}
		if !strings.HasPrefix(jsonBody(t, raw)["type"].(string), problemBase) {
			t.Fatalf("body not a registry problem: %s", raw)
		}
	}
}
