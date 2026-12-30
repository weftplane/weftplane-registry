package registry

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/weftplane/weftplane-registry/internal/oci"
	"github.com/weftplane/weftplane-registry/internal/spec"
	"github.com/weftplane/weftplane-registry/internal/store"
)

const (
	wsA = "11111111-1111-1111-1111-111111111111"
	wsB = "22222222-2222-2222-2222-222222222222"
)

type testEnv struct {
	srv     *Server
	http    *httptest.Server
	backend *oci.Memory
	st      *store.MemoryStore
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	st := store.NewMemoryStore()
	be := oci.NewMemory()
	s := NewServer(st, be, nil)
	s.now = func() time.Time { return time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC) }
	e := &testEnv{srv: s, backend: be, st: st}
	e.http = httptest.NewServer(s.Handler())
	t.Cleanup(e.http.Close)
	for _, ws := range []string{wsA, wsB} {
		if err := st.UpsertWorkspace(t.Context(), store.WorkspaceBackend{
			WorkspaceID: ws, DisplayName: "ws", BackendNS: "acme", BackendKind: "distribution",
		}); err != nil {
			t.Fatal(err)
		}
	}
	return e
}

func (e *testEnv) as(role, ws string) map[string]string {
	return map[string]string{
		hWorkspaceID: ws,
		hActorType:   "user",
		hActorID:     "u-1",
		hRole:        role,
		hRequestID:   "req-test-1",
	}
}

func (e *testEnv) do(t *testing.T, method, path string, headers map[string]string, body any) (*http.Response, map[string]any) {
	t.Helper()
	var rd io.Reader = bytes.NewReader(nil)
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		rd = bytes.NewReader(raw)
	}
	return e.doReader(t, method, path, headers, rd)
}

func (e *testEnv) doRaw(t *testing.T, method, path string, headers map[string]string, raw string) (*http.Response, map[string]any) {
	t.Helper()
	return e.doReader(t, method, path, headers, strings.NewReader(raw))
}

func (e *testEnv) doReader(t *testing.T, method, path string, headers map[string]string, rd io.Reader) (*http.Response, map[string]any) {
	t.Helper()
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
	var out map[string]any
	if len(raw) > 0 && json.Unmarshal(raw, &out) == nil {
		return resp, out
	}
	return resp, nil
}

// fixture builds a valid agent artifact (descriptor + blobs + digest-only
// manifest) in the memory backend and returns the descriptor and manifest
// digest.
func (e *testEnv) fixture(t *testing.T, ws, name, version, description string, labels ...string) (json.RawMessage, string) {
	t.Helper()
	if len(labels) == 0 {
		labels = []string{"sre"}
	}
	lb, err := json.Marshal(labels)
	if err != nil {
		t.Fatal(err)
	}
	instr := []byte("you are a test agent for " + name)
	sum := sha256.Sum256(instr)
	instrDigest := "sha256:" + hex.EncodeToString(sum[:])
	cfg := fmt.Sprintf(`{"schemaVersion":1,"type":"agent","spec":{"name":%q,"version":%q,"description":%q,"license":"Apache-2.0","labels":%s,"instructionsDigest":%q,"annotations":{"io.weftplane.owner":"platform"}}}`,
		name, version, description, lb, instrDigest)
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
	repo := spec.RepoPath("acme", spec.TypeAgent, name)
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

// publish runs the full happy path: session create → manifest report →
// commit, returning the committed version object.
func (e *testEnv) publish(t *testing.T, ws, name, version string, labels ...string) map[string]any {
	t.Helper()
	desc, manifestDigest := e.fixture(t, ws, name, version, "d", labels...)
	sessID, ok := e.createSessionRaw(t, ws, name, version, desc, []string{"stable"})
	if !ok {
		t.Fatal("session create failed")
	}
	resp, body := e.do(t, http.MethodPut, "/v1/publish/sessions/"+sessID+"/manifest",
		e.as(store.RolePublisher, ws), map[string]any{"manifestDigest": manifestDigest})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("manifest report: %d: %v", resp.StatusCode, body)
	}
	resp, body = e.do(t, http.MethodPost, "/v1/publish/sessions/"+sessID+"/commit",
		e.as(store.RolePublisher, ws), map[string]any{})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("commit: %d: %v", resp.StatusCode, body)
	}
	return body["version"].(map[string]any)
}

func (e *testEnv) createSessionRaw(t *testing.T, ws, name, version string, desc json.RawMessage, channels []string) (string, bool) {
	t.Helper()
	resp, body := e.do(t, http.MethodPost, "/v1/workspaces/"+ws+"/publish/sessions",
		e.as(store.RolePublisher, ws), map[string]any{
			"type": "agent", "name": name, "version": version,
			"descriptor": desc, "channels": channels,
		})
	if resp.StatusCode != http.StatusCreated {
		return "", false
	}
	return body["session"].(map[string]any)["id"].(string), true
}

func TestAuthRequired(t *testing.T) {
	e := newTestEnv(t)
	resp, body := e.do(t, http.MethodGet, "/v1/search", nil, nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", resp.StatusCode)
	}
	if body["type"] != PUnauthenticated {
		t.Fatalf("type = %v", body["type"])
	}
	if ct := resp.Header.Get("Content-Type"); ct != "application/problem+json" {
		t.Fatalf("content type = %q", ct)
	}
}

func TestRoleCheckedBeforeExistence(t *testing.T) {
	e := newTestEnv(t)
	resp, body := e.do(t, http.MethodGet, "/v1/publish/sessions/00000000-0000-0000-0000-000000000000",
		e.as(store.RoleViewer, wsA), nil)
	if resp.StatusCode != http.StatusForbidden || body["type"] != PForbidden {
		t.Fatalf("status = %d type = %v, want 403 forbidden", resp.StatusCode, body["type"])
	}
}

func TestWorkspaceMismatchForbidden(t *testing.T) {
	e := newTestEnv(t)
	resp, body := e.do(t, http.MethodGet, "/v1/workspaces/"+wsB+"/quotas", e.as(store.RoleAdmin, wsA), nil)
	if resp.StatusCode != http.StatusForbidden || body["type"] != PForbidden {
		t.Fatalf("status = %d type = %v", resp.StatusCode, body["type"])
	}
}

func TestPublishFlowAndConflict(t *testing.T) {
	e := newTestEnv(t)
	ver := e.publish(t, wsA, "sre-assistant", "1.0.0")
	if ver["digest"] == "" || ver["policyState"] != store.PolicyClear {
		t.Fatalf("committed version malformed: %v", ver)
	}

	// Resolve by version.
	resp, body := e.do(t, http.MethodGet, "/v1/resolve?type=agent&name=sre-assistant&version=1.0.0",
		e.as(store.RoleDeployer, wsA), nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("resolve: %d: %v", resp.StatusCode, body)
	}
	if body["manifestMediaType"] != spec.MediaTypeManifest || body["repo"] != "localhost:5000/acme/weftplane/agent/sre-assistant" {
		t.Fatalf("resolve body: %v", body)
	}

	// Verification recorded post-commit (no attachment → unsigned).
	resp, body = e.do(t, http.MethodGet, "/v1/artifacts/"+ver["artifactId"].(string)+"/versions/1.0.0/verification",
		e.as(store.RoleViewer, wsA), nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("verification: %d", resp.StatusCode)
	}
	if cos := body["cosign"].(map[string]any); cos["status"] != "unsigned" {
		t.Fatalf("cosign status = %v, want unsigned", cos["status"])
	}

	// Same (name, version) with a different descriptor: 409 with the
	// existing digest.
	desc2, md2 := e.fixture(t, wsA, "sre-assistant", "1.0.0", "divergent")
	sessID, ok := e.createSessionRaw(t, wsA, "sre-assistant", "1.0.0", desc2, nil)
	if !ok {
		t.Fatal("second session create failed")
	}
	if resp, _ := e.do(t, http.MethodPut, "/v1/publish/sessions/"+sessID+"/manifest",
		e.as(store.RolePublisher, wsA), map[string]any{"manifestDigest": md2}); resp.StatusCode != http.StatusOK {
		t.Fatal("second manifest report failed")
	}
	resp, body = e.do(t, http.MethodPost, "/v1/publish/sessions/"+sessID+"/commit",
		e.as(store.RolePublisher, wsA), map[string]any{})
	if resp.StatusCode != http.StatusConflict || body["type"] != PVersionConflict {
		t.Fatalf("conflicting commit: %d %v", resp.StatusCode, body)
	}
	if body["existingDigest"] == "" {
		t.Fatalf("409 body missing existingDigest: %v", body)
	}
}

func TestSessionExpiryRejected(t *testing.T) {
	e := newTestEnv(t)
	desc, _ := e.fixture(t, wsA, "expiring", "1.0.0", "d")
	sessID, ok := e.createSessionRaw(t, wsA, "expiring", "1.0.0", desc, nil)
	if !ok {
		t.Fatal("create failed")
	}
	e.srv.now = func() time.Time { return time.Date(2026, 11, 17, 13, 0, 0, 0, time.UTC) }
	resp, body := e.do(t, http.MethodPost, "/v1/publish/sessions/"+sessID+"/commit",
		e.as(store.RolePublisher, wsA), map[string]any{})
	if resp.StatusCode != http.StatusGone || body["type"] != PSessionExpired {
		t.Fatalf("expired commit: %d %v, want 410 session-expired", resp.StatusCode, body["type"])
	}
}

func TestQuotaOpenSessions(t *testing.T) {
	e := newTestEnv(t)
	var last *http.Response
	var lastBody map[string]any
	for i := 0; i < 6; i++ {
		desc, _ := e.fixture(t, wsA, fmt.Sprintf("agent-%d", i), "1.0.0", "d")
		last, lastBody = e.do(t, http.MethodPost, "/v1/workspaces/"+wsA+"/publish/sessions",
			e.as(store.RolePublisher, wsA), map[string]any{
				"type": "agent", "name": fmt.Sprintf("agent-%d", i), "version": "1.0.0", "descriptor": desc,
			})
	}
	if last.StatusCode != http.StatusTooManyRequests || lastBody["type"] != PQuotaExceeded {
		t.Fatalf("6th session: %d %v", last.StatusCode, lastBody["type"])
	}
	if lastBody["quotaKey"] != "max_open_sessions" {
		t.Fatalf("quotaKey = %v", lastBody["quotaKey"])
	}
	if last.Header.Get("Retry-After") == "" {
		t.Fatal("429 without Retry-After")
	}
}

func TestDegradedMode(t *testing.T) {
	e := newTestEnv(t)
	e.srv.SetDegraded(true)

	resp, body := e.do(t, http.MethodPost, "/v1/workspaces/"+wsA+"/publish/sessions",
		e.as(store.RolePublisher, wsA), map[string]any{"type": "agent"})
	if resp.StatusCode != http.StatusServiceUnavailable || body["type"] != PBackendDown {
		t.Fatalf("degraded write: %d %v", resp.StatusCode, body["type"])
	}

	resp, _ = e.do(t, http.MethodGet, "/v1/search", e.as(store.RoleViewer, wsA), nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("degraded read: %d", resp.StatusCode)
	}
	if resp.Header.Get(hDegraded) != degradedValue {
		t.Fatalf("missing %s header", hDegraded)
	}
}

func TestDegradedResolveSkipsLazyExternalHostDiscovery(t *testing.T) {
	var tokenCalls atomic.Int32
	tokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tokenCalls.Add(1)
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
	e.publish(t, wsA, "degraded-resolve", "1.0.0")
	e.srv.Backend = ecr
	e.srv.SetDegraded(true)
	path := "/v1/resolve?type=agent&name=degraded-resolve&version=1.0.0"
	wantRepo := spec.RepoPath("acme", spec.TypeAgent, "degraded-resolve")

	resp, body := e.do(t, http.MethodGet, path, e.as(store.RoleViewer, wsA), nil)
	if resp.StatusCode != http.StatusOK || resp.Header.Get(hDegraded) != degradedValue {
		t.Fatalf("degraded resolve = %d: %v", resp.StatusCode, body)
	}
	if body["repo"] != wantRepo {
		t.Fatalf("degraded resolve repo = %v, want host-less %s", body["repo"], wantRepo)
	}
	if tokenCalls.Load() != 0 {
		t.Fatalf("degraded resolve triggered %d ECR token calls, want 0", tokenCalls.Load())
	}

	e.srv.BackendExternalHost = "configured.example.test"
	resp, body = e.do(t, http.MethodGet, path, e.as(store.RoleViewer, wsA), nil)
	if resp.StatusCode != http.StatusOK || body["repo"] != "configured.example.test/"+wantRepo {
		t.Fatalf("degraded resolve with configured host = %d: %v", resp.StatusCode, body)
	}
	if tokenCalls.Load() != 0 {
		t.Fatalf("configured-host resolve triggered %d ECR token calls, want 0", tokenCalls.Load())
	}

	e.srv.BackendExternalHost = ""
	if err := ecr.EnsureExternalHost(t.Context()); err != nil {
		t.Fatalf("EnsureExternalHost: %v", err)
	}
	resp, body = e.do(t, http.MethodGet, path, e.as(store.RoleViewer, wsA), nil)
	if resp.StatusCode != http.StatusOK || body["repo"] != "ecr.example.test/"+wantRepo {
		t.Fatalf("degraded resolve with learned host = %d: %v", resp.StatusCode, body)
	}
	if tokenCalls.Load() != 1 {
		t.Fatalf("learned-host resolve token calls = %d, want 1", tokenCalls.Load())
	}

	badSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer badSrv.Close()
	badECR := oci.NewECR("", "us-east-1", "AKIDEXAMPLE", "secretkey", "")
	badECR.TokenEndpoint = badSrv.URL + "/"
	badECR.Client = badSrv.Client()
	e.srv.Backend = badECR
	e.srv.SetDegraded(false)
	resp, body = e.do(t, http.MethodGet, path, e.as(store.RoleViewer, wsA), nil)
	if resp.StatusCode != http.StatusServiceUnavailable || body["type"] != PBackendDown {
		t.Fatalf("normal resolve without backend host = %d: %v", resp.StatusCode, body)
	}
}

func TestStrictSchemaRejected(t *testing.T) {
	e := newTestEnv(t)
	resp, body := e.do(t, http.MethodPost, "/v1/workspaces/"+wsA+"/publish/sessions",
		e.as(store.RolePublisher, wsA), map[string]any{"type": "agent", "bogusField": 1})
	if resp.StatusCode != http.StatusBadRequest || body["type"] != PStrictSchema {
		t.Fatalf("strict schema: %d %v", resp.StatusCode, body["type"])
	}
}

func TestStrictSchemaRejectsTrailingJSON(t *testing.T) {
	for _, raw := range []string{
		`{"type":"agent"} {}`,
		`{"type":"agent"} {"extra":true}`,
		`{"type":"agent"} trailing`,
	} {
		e := newTestEnv(t)
		resp, body := e.doRaw(t, http.MethodPost, "/v1/workspaces/"+wsA+"/publish/sessions",
			e.as(store.RolePublisher, wsA), raw)
		if resp.StatusCode != http.StatusBadRequest || body["type"] != PStrictSchema {
			t.Fatalf("trailing JSON %q = %d %v, want 400 strict-schema", raw, resp.StatusCode, body)
		}
	}
	var v map[string]any
	if err := decodeStrictJSON([]byte("{\"a\":1}\n\t "), &v); err != nil {
		t.Fatalf("trailing whitespace rejected: %v", err)
	}
}

func TestTombstoneVisibility(t *testing.T) {
	e := newTestEnv(t)
	ver := e.publish(t, wsA, "doomed", "1.0.0")
	artID := ver["artifactId"].(string)

	resp, _ := e.do(t, http.MethodPost, "/v1/admin/tombstones", e.as(store.RolePublisher, wsA),
		map[string]any{"artifactId": artID, "reason": "security", "detail": "CVE"})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("publisher tombstone: %d", resp.StatusCode)
	}

	resp, _ = e.do(t, http.MethodPost, "/v1/admin/tombstones", e.as(store.RoleAdmin, wsA),
		map[string]any{"artifactId": artID, "versionId": ver["id"], "reason": "security", "detail": "CVE-2026-1"})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("admin tombstone: %d", resp.StatusCode)
	}

	// Entitled caller: 410 with reason. Other workspace: 404 (no oracle).
	resp, body := e.do(t, http.MethodGet, "/v1/resolve?type=agent&name=doomed&version=1.0.0",
		e.as(store.RoleDeployer, wsA), nil)
	if resp.StatusCode != http.StatusGone || body["reason"] != "security" {
		t.Fatalf("tombstoned resolve: %d %v", resp.StatusCode, body)
	}
	resp, _ = e.do(t, http.MethodGet, "/v1/resolve?type=agent&name=doomed&version=1.0.0",
		e.as(store.RoleDeployer, wsB), nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("cross-ws tombstoned resolve: %d, want 404", resp.StatusCode)
	}
}

func TestCurationLadderHTTP(t *testing.T) {
	e := newTestEnv(t)
	ver := e.publish(t, wsA, "curated", "1.0.0")
	artID := ver["artifactId"].(string)

	resp, _ := e.do(t, http.MethodPost, "/v1/artifacts/"+artID+"/curation",
		e.as(store.RoleApprover, wsA), map[string]any{"to": "reviewed", "reason": "ok"})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("approver reviewed: %d, want 403", resp.StatusCode)
	}

	resp, _ = e.do(t, http.MethodPost, "/v1/artifacts/"+artID+"/curation",
		e.as(store.RolePublisher, wsA), map[string]any{"to": "reviewed", "reason": "ok"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("publisher reviewed: %d", resp.StatusCode)
	}

	// Promotion precondition: cosign is unsigned → 422 validation-failed.
	resp, _ = e.do(t, http.MethodPost, "/v1/artifacts/"+artID+"/curation",
		e.as(store.RoleApprover, wsA), map[string]any{"to": "verified", "reason": "ok"})
	if resp.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("approver verified w/o cosign: %d", resp.StatusCode)
	}

	// History recorded.
	resp, body := e.do(t, http.MethodGet, "/v1/artifacts/"+artID+"/curation", e.as(store.RoleViewer, wsA), nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("curation get: %d", resp.StatusCode)
	}
	if body["status"] != "reviewed" {
		t.Fatalf("status = %v", body["status"])
	}
	if len(body["history"].([]any)) != 1 {
		t.Fatalf("history = %v", body["history"])
	}
}

func TestShareGrantFlow(t *testing.T) {
	e := newTestEnv(t)
	e.publish(t, wsA, "shared", "1.0.0")
	artID := e.artifactID(t, wsA, "shared")

	// Before grant: wsB cannot resolve (404, no oracle).
	resp, _ := e.do(t, http.MethodGet, "/v1/resolve?type=agent&name=shared&version=1.0.0",
		e.as(store.RoleDeployer, wsB), nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("pre-grant resolve: %d", resp.StatusCode)
	}

	resp, body := e.do(t, http.MethodPost, "/v1/artifacts/"+artID+"/share",
		e.as(store.RoleApprover, wsA), map[string]any{"grantedTo": wsB, "scope": "deploy"})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("grant: %d", resp.StatusCode)
	}
	grantID := body["id"].(string)

	if resp, _ := e.do(t, http.MethodGet, "/v1/resolve?type=agent&name=shared&version=1.0.0",
		e.as(store.RoleDeployer, wsB), nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("post-grant resolve: %d", resp.StatusCode)
	}

	resp, _ = e.do(t, http.MethodDelete, "/v1/artifacts/"+artID+"/share?grantId="+grantID,
		e.as(store.RoleApprover, wsA), nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("revoke: %d", resp.StatusCode)
	}
	if resp, _ := e.do(t, http.MethodGet, "/v1/resolve?type=agent&name=shared&version=1.0.0",
		e.as(store.RoleDeployer, wsB), nil); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("post-revoke resolve: %d, want 404 (revocation immediate)", resp.StatusCode)
	}
}

func (e *testEnv) artifactID(t *testing.T, ws, name string) string {
	t.Helper()
	resp, body := e.do(t, http.MethodGet, "/v1/search?q="+name, e.as(store.RoleViewer, ws), nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("search for artifact id: %d", resp.StatusCode)
	}
	results := body["results"].([]any)
	if len(results) == 0 {
		t.Fatalf("no results for %s", name)
	}
	return results[0].(map[string]any)["id"].(string)
}

func TestPolicyStateCoreOnly(t *testing.T) {
	e := newTestEnv(t)
	ver := e.publish(t, wsA, "policyd", "1.0.0")

	resp, _ := e.do(t, http.MethodPost, "/v1/admin/policy-state", e.as(store.RoleAdmin, wsA),
		map[string]any{"versionId": ver["id"], "state": "pending"})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("user policy-state: %d, want 403", resp.StatusCode)
	}

	h := e.as(store.RoleAdmin, wsA)
	h[hService] = "core"
	resp, _ = e.do(t, http.MethodPost, "/v1/admin/policy-state", h,
		map[string]any{"versionId": ver["id"], "state": "pending"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("core policy-state: %d", resp.StatusCode)
	}

	// Resolve carries the policy state.
	resp, body := e.do(t, http.MethodGet, "/v1/resolve?type=agent&name=policyd&version=1.0.0",
		e.as(store.RoleDeployer, wsA), nil)
	if resp.StatusCode != http.StatusOK || body["policyState"] != store.PolicyPending {
		t.Fatalf("resolve policyState: %d %v", resp.StatusCode, body["policyState"])
	}
}

func TestIdempotentCommitReplay(t *testing.T) {
	e := newTestEnv(t)
	desc, manifestDigest := e.fixture(t, wsA, "idem", "1.0.0", "d")
	sessID, ok := e.createSessionRaw(t, wsA, "idem", "1.0.0", desc, nil)
	if !ok {
		t.Fatal("create failed")
	}
	if resp, _ := e.do(t, http.MethodPut, "/v1/publish/sessions/"+sessID+"/manifest",
		e.as(store.RolePublisher, wsA), map[string]any{"manifestDigest": manifestDigest}); resp.StatusCode != http.StatusOK {
		t.Fatal("manifest report failed")
	}

	h := e.as(store.RolePublisher, wsA)
	h["Idempotency-Key"] = "key-1"
	resp, _ := e.do(t, http.MethodPost, "/v1/publish/sessions/"+sessID+"/commit", h, map[string]any{})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("first commit: %d", resp.StatusCode)
	}
	resp, body := e.do(t, http.MethodPost, "/v1/publish/sessions/"+sessID+"/commit", h, map[string]any{})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("replayed commit: %d, want 201", resp.StatusCode)
	}
	if body["version"].(map[string]any)["id"] == "" {
		t.Fatalf("replayed body malformed: %v", body)
	}
}

func TestCommitCorruptIdempotencyRecordReturns500(t *testing.T) {
	cases := []struct {
		name   string
		status int
		record string
	}{
		{"status-zero", 0, `{"version":{"id":"v-1"}}`},
		{"status-below-200", 199, `{"version":{"id":"v-1"}}`},
		{"status-too-high", 600, `{"version":{"id":"v-1"}}`},
		{"empty-body", http.StatusCreated, ""},
		{"invalid-json-body", http.StatusCreated, `{"version":`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newTestEnv(t)
			desc, manifestDigest := e.fixture(t, wsA, "commit-corrupt", "1.0.0", "d")
			sessID, ok := e.createSessionRaw(t, wsA, "commit-corrupt", "1.0.0", desc, nil)
			if !ok {
				t.Fatal("create failed")
			}
			if resp, _ := e.do(t, http.MethodPut, "/v1/publish/sessions/"+sessID+"/manifest",
				e.as(store.RolePublisher, wsA), map[string]any{"manifestDigest": manifestDigest}); resp.StatusCode != http.StatusOK {
				t.Fatal("manifest report failed")
			}
			path := "/v1/publish/sessions/" + sessID + "/commit"
			req, err := http.NewRequest(http.MethodPost, path, nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Idempotency-Key", "commit-corrupt-key")
			key := idempotencyKey(wsA, req)
			if err := e.st.SaveIdempotency(t.Context(), key, tc.status, []byte(tc.record)); err != nil {
				t.Fatal(err)
			}
			headers := e.as(store.RolePublisher, wsA)
			headers["Idempotency-Key"] = "commit-corrupt-key"
			resp, body := e.doRaw(t, http.MethodPost, path, headers, `{}`)
			if resp.StatusCode != http.StatusInternalServerError || body["type"] != PInternal {
				t.Fatalf("corrupt commit record = %d: %v", resp.StatusCode, body)
			}
			found := false
			for _, entry := range e.st.AuditEntries() {
				if entry.Action == "publish.commit" && entry.Outcome == "error" &&
					strings.Contains(string(entry.Detail), "idempotency-corrupt") {
					found = true
				}
			}
			if !found {
				t.Fatal("missing idempotency-corrupt audit entry")
			}
			resp, body = e.do(t, http.MethodGet, "/v1/publish/sessions/"+sessID,
				e.as(store.RolePublisher, wsA), nil)
			if resp.StatusCode != http.StatusOK || body["session"].(map[string]any)["state"] != store.SessionValidated {
				t.Fatalf("session after corrupt replay = %d: %v", resp.StatusCode, body)
			}
		})
	}
}

func TestReferralFailureIs422(t *testing.T) {
	e := newTestEnv(t)
	instrSum := sha256.Sum256([]byte("instructions"))
	desc := fmt.Sprintf(`{"schemaVersion":1,"type":"agent","spec":{"name":"referring","version":"1.0.0","instructionsDigest":"sha256:%s","references":{"mcp":[{"kind":"mcp","name":"missing-mcp","version":"1.0.0"}]}}}`,
		hex.EncodeToString(instrSum[:]))
	resp, body := e.do(t, http.MethodPost, "/v1/workspaces/"+wsA+"/publish/sessions",
		e.as(store.RolePublisher, wsA), map[string]any{
			"type": "agent", "name": "referring", "version": "1.0.0",
			"descriptor": json.RawMessage(desc),
		})
	if resp.StatusCode != http.StatusUnprocessableEntity || body["type"] != PValidationFailed {
		t.Fatalf("referral failure: %d %v", resp.StatusCode, body["type"])
	}
	if body["stage"] != "referrals" {
		t.Fatalf("stage = %v", body["stage"])
	}
}

// publishWithReferral publishes name@version carrying a single subAgent
// referral to dep@1.0.0 (which must already exist in the workspace or
// validate fails; pinnedReferral requires a version pin), returning the
// committed version object.
func (e *testEnv) publishWithReferral(t *testing.T, ws, name, version, dep string) map[string]any {
	t.Helper()
	instr := []byte("instructions for " + name + "@" + version)
	sum := sha256.Sum256(instr)
	instrDigest := "sha256:" + hex.EncodeToString(sum[:])
	cfg := fmt.Sprintf(`{"schemaVersion":1,"type":"agent","spec":{"name":%q,"version":%q,"instructionsDigest":%q,"references":{"subAgents":[{"kind":"subAgent","name":%q,"version":"1.0.0"}]}}}`,
		name, version, instrDigest, dep)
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
	repo := spec.RepoPath("acme", spec.TypeAgent, name)
	for _, b := range [][]byte{[]byte(cfg), instr} {
		if _, err := e.backend.PushBlob(t.Context(), repo, b); err != nil {
			t.Fatal(err)
		}
	}
	manifestDigest, err := e.backend.PushManifest(t.Context(), repo, "", mf)
	if err != nil {
		t.Fatal(err)
	}
	sessID, ok := e.createSessionRaw(t, ws, name, version, json.RawMessage(cfg), nil)
	if !ok {
		t.Fatal("session create failed")
	}
	resp, body := e.do(t, http.MethodPut, "/v1/publish/sessions/"+sessID+"/manifest",
		e.as(store.RolePublisher, ws), map[string]any{"manifestDigest": manifestDigest})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("manifest report: %d: %v", resp.StatusCode, body)
	}
	resp, body = e.do(t, http.MethodPost, "/v1/publish/sessions/"+sessID+"/commit",
		e.as(store.RolePublisher, ws), map[string]any{})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("commit: %d: %v", resp.StatusCode, body)
	}
	return body["version"].(map[string]any)
}

// Resolve must serve the resolved version's own referral set (S1 F2):
// the latest version's facts must never masquerade as an older digest's.
func TestResolveReferralsVersionScoped(t *testing.T) {
	e := newTestEnv(t)
	e.publish(t, wsA, "dep-a", "1.0.0")
	e.publish(t, wsA, "dep-b", "1.0.0")
	v1 := e.publishWithReferral(t, wsA, "scoped", "1.0.0", "dep-a")
	v2 := e.publishWithReferral(t, wsA, "scoped", "2.0.0", "dep-b")

	for _, tc := range []struct{ digest, want string }{
		{v1["digest"].(string), "dep-a"},
		{v2["digest"].(string), "dep-b"},
	} {
		resp, body := e.do(t, http.MethodGet, "/v1/resolve?type=agent&name=scoped&digest="+tc.digest,
			e.as(store.RoleDeployer, wsA), nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("resolve %s: %d", tc.digest, resp.StatusCode)
		}
		refs, ok := body["referrals"].([]any)
		if !ok || len(refs) != 1 {
			t.Fatalf("resolve %s referrals = %v, want exactly one entry", tc.digest, body["referrals"])
		}
		if got := refs[0].(map[string]any)["name"]; got != tc.want {
			t.Fatalf("resolve %s referrals[0].name = %v, want %s", tc.digest, got, tc.want)
		}
		// Both response shapes pinned together (S2 H-1 + S1 F2): host-ful
		// repo rides the same body as version-scoped referrals.
		if body["repo"] != "localhost:5000/acme/weftplane/agent/scoped" {
			t.Fatalf("resolve %s repo = %v", tc.digest, body["repo"])
		}
	}

	// A version that recorded no referrals serves an empty set — a
	// latest-version fallback here would re-create the S1 F2 break.
	bare := e.publish(t, wsA, "bare", "1.0.0")
	resp, body := e.do(t, http.MethodGet, "/v1/resolve?type=agent&name=bare&digest="+bare["digest"].(string),
		e.as(store.RoleDeployer, wsA), nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("bare resolve: %d", resp.StatusCode)
	}
	if refs, ok := body["referrals"].([]any); !ok || len(refs) != 0 {
		t.Fatalf("bare resolve referrals = %v, want empty array", body["referrals"])
	}
}

func TestSearchMultiLabelAND(t *testing.T) {
	e := newTestEnv(t)
	e.publish(t, wsA, "both", "1.0.0", "sre", "team-core")
	e.publish(t, wsA, "single", "1.0.0", "sre")

	for _, tc := range []struct{ query, want string }{
		{"/v1/search?label=sre&label=team-core", "both"},
		{"/v1/search?label=team-core", "both"},
		{"/v1/search?label=sre", "both, single"},
		{"/v1/search?label=sre&label=missing", ""},
	} {
		resp, body := e.do(t, http.MethodGet, tc.query, e.as(store.RoleViewer, wsA), nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s: %d", tc.query, resp.StatusCode)
		}
		items := body["results"].([]any)
		names := make([]string, 0, len(items))
		for _, it := range items {
			names = append(names, it.(map[string]any)["name"].(string))
		}
		sort.Strings(names)
		if got := strings.Join(names, ", "); got != tc.want {
			t.Fatalf("%s results = %q, want %q", tc.query, got, tc.want)
		}
	}
}

// A deployment without verification roots must publish cleanly even when
// signature material is attached (S3-1: this path panicked in Verify and
// killed the response after the version had committed).
func TestPublishNilVerifierRecordsNotConfigured(t *testing.T) {
	e := newTestEnv(t)
	desc, manifestDigest := e.fixture(t, wsA, "no-roots", "1.0.0", "d")
	e.backend.PushSignature(spec.RepoPath("acme", spec.TypeAgent, "no-roots"), manifestDigest,
		[]byte(`{"mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json"}`))

	sessID, ok := e.createSessionRaw(t, wsA, "no-roots", "1.0.0", desc, nil)
	if !ok {
		t.Fatal("session create failed")
	}
	if resp, _ := e.do(t, http.MethodPut, "/v1/publish/sessions/"+sessID+"/manifest",
		e.as(store.RolePublisher, wsA), map[string]any{"manifestDigest": manifestDigest}); resp.StatusCode != http.StatusOK {
		t.Fatal("manifest report failed")
	}
	resp, body := e.do(t, http.MethodPost, "/v1/publish/sessions/"+sessID+"/commit",
		e.as(store.RolePublisher, wsA), map[string]any{})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("commit: %d: %v", resp.StatusCode, body)
	}
	artID := body["version"].(map[string]any)["artifactId"].(string)
	resp, body = e.do(t, http.MethodGet, "/v1/artifacts/"+artID+"/versions/1.0.0/verification",
		e.as(store.RoleViewer, wsA), nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("verification: %d", resp.StatusCode)
	}
	cos := body["cosign"].(map[string]any)
	if cos["status"] != "error" {
		t.Fatalf("cosign status = %v, want error", cos["status"])
	}
	findings, ok := cos["details"].(map[string]any)["findings"].([]any)
	if !ok || len(findings) == 0 || findings[0] != "verification not configured" {
		t.Fatalf("cosign details = %v, want verification-not-configured finding", cos["details"])
	}
}

// Re-publishing an existing version surfaces CommitVersion's conflict
// result value as a 409 (S3-1: the check sat inside `if err != nil`, so
// the nil version panicked instead).
func TestCommitExistingVersionConflictNoPanic(t *testing.T) {
	e := newTestEnv(t)
	e.publish(t, wsA, "repub", "1.0.0")
	desc, md := e.fixture(t, wsA, "repub", "1.0.0", "d", "sre")
	sessID, ok := e.createSessionRaw(t, wsA, "repub", "1.0.0", desc, nil)
	if !ok {
		t.Fatal("second session create failed")
	}
	if resp, _ := e.do(t, http.MethodPut, "/v1/publish/sessions/"+sessID+"/manifest",
		e.as(store.RolePublisher, wsA), map[string]any{"manifestDigest": md}); resp.StatusCode != http.StatusOK {
		t.Fatal("second manifest report failed")
	}
	resp, body := e.do(t, http.MethodPost, "/v1/publish/sessions/"+sessID+"/commit",
		e.as(store.RolePublisher, wsA), map[string]any{})
	if resp.StatusCode != http.StatusConflict || body["type"] != PVersionConflict {
		t.Fatalf("conflicting commit: %d %v", resp.StatusCode, body)
	}
	if body["existingDigest"] == "" {
		t.Fatalf("409 body missing existingDigest: %v", body)
	}
}
