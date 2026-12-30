package registry

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/weftplane/weftplane-registry/internal/spec"
	"github.com/weftplane/weftplane-registry/internal/store"
)

const wsC = "33333333-3333-3333-3333-333333333333"

func (e *testEnv) doRawBytes(t *testing.T, method, path string, headers map[string]string, raw string) (*http.Response, []byte) {
	t.Helper()
	req, err := http.NewRequest(method, e.http.URL+path, strings.NewReader(raw))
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
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp, body
}

func TestAdminWorkspaceUpsert(t *testing.T) {
	e := newTestEnv(t)
	path := "/v1/admin/workspaces/" + wsC

	nonAdmin := e.as(store.RolePublisher, wsA)
	nonAdmin[hService] = "core"
	if resp, body := e.do(t, http.MethodPut, path, nonAdmin, map[string]any{"name": "team-alpha"}); resp.StatusCode != http.StatusForbidden || body["type"] != PForbidden {
		t.Fatalf("publisher+core upsert = %d %v, want 403 forbidden", resp.StatusCode, body)
	}
	noService := e.as(store.RoleAdmin, wsA)
	if resp, _ := e.do(t, http.MethodPut, path, noService, map[string]any{"name": "team-alpha"}); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("admin without service = %d, want 403", resp.StatusCode)
	}
	gate := e.as(store.RoleAdmin, wsA)
	gate[hService] = "gate"
	if resp, _ := e.do(t, http.MethodPut, path, gate, map[string]any{"name": "team-alpha"}); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("admin with gate service = %d, want 403", resp.StatusCode)
	}

	core := e.as(store.RoleAdmin, wsA)
	core[hService] = "core"

	if resp, body := e.do(t, http.MethodPut, "/v1/admin/workspaces/not-a-uuid", core, map[string]any{"name": "team-alpha"}); resp.StatusCode != http.StatusUnprocessableEntity || body["type"] != PValidationFailed {
		t.Fatalf("bad workspace id = %d %v, want 422", resp.StatusCode, body)
	}
	for _, name := range []string{"", "Team", "-alpha", "alpha-", "alpha_beta", strings.Repeat("a", 33)} {
		if resp, body := e.do(t, http.MethodPut, path, core, map[string]any{"name": name}); resp.StatusCode != http.StatusUnprocessableEntity || body["type"] != PValidationFailed {
			t.Fatalf("bad name %q = %d %v, want 422", name, resp.StatusCode, body)
		}
	}
	if resp, body := e.do(t, http.MethodPut, path, core, map[string]any{"name": "team-alpha", "displayName": strings.Repeat("x", 129)}); resp.StatusCode != http.StatusUnprocessableEntity || body["type"] != PValidationFailed {
		t.Fatalf("long displayName = %d %v, want 422", resp.StatusCode, body)
	}
	if resp, body := e.do(t, http.MethodPut, path, core, map[string]any{"name": "team-alpha", "extra": true}); resp.StatusCode != http.StatusBadRequest || body["type"] != PStrictSchema {
		t.Fatalf("unknown field = %d %v, want 400 strict-schema", resp.StatusCode, body)
	}

	resp, body := e.do(t, http.MethodPut, path, core, map[string]any{"name": "team-alpha"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("upsert = %d %v", resp.StatusCode, body)
	}
	if body["workspaceId"] != wsC || body["displayName"] != "team-alpha" || body["backendNs"] != "team-alpha" || body["backendKind"] != "distribution" {
		t.Fatalf("upsert body = %v", body)
	}
	wb, err := e.st.GetWorkspace(t.Context(), wsC)
	if err != nil || wb.DisplayName != "team-alpha" || wb.BackendNS != "team-alpha" || wb.BackendKind != "distribution" {
		t.Fatalf("stored workspace = %+v, %v", wb, err)
	}
	audited := false
	for _, entry := range e.st.AuditEntries() {
		if entry.Action == "workspace.upsert" && entry.Outcome == "allowed" && entry.Subject == wsC {
			audited = true
		}
	}
	if !audited {
		t.Fatal("missing workspace.upsert allowed audit entry")
	}

	e.srv.BackendKind = "harbor"
	resp, body = e.do(t, http.MethodPut, path, core, map[string]any{"name": "team-beta", "displayName": "Team Beta"})
	if resp.StatusCode != http.StatusOK || body["displayName"] != "Team Beta" || body["backendNs"] != "team-beta" || body["backendKind"] != "harbor" {
		t.Fatalf("re-upsert = %d %v", resp.StatusCode, body)
	}
	wb, err = e.st.GetWorkspace(t.Context(), wsC)
	if err != nil || wb.DisplayName != "Team Beta" || wb.BackendNS != "team-beta" || wb.BackendKind != "harbor" {
		t.Fatalf("stored updated workspace = %+v, %v", wb, err)
	}
}

func TestMissingWorkspaceMappingIs422(t *testing.T) {
	e := newTestEnv(t)
	q := store.DefaultQuotas
	q.PublishesPerHour = 0
	e.st.SetDefaultQuotas(q)

	desc, _ := e.fixture(t, wsC, "nomap", "1.0.0", "d")
	resp, body := e.do(t, http.MethodPost, "/v1/workspaces/"+wsC+"/publish/sessions",
		e.as(store.RolePublisher, wsC), map[string]any{
			"type": "agent", "name": "nomap", "version": "1.0.0", "descriptor": desc,
		})
	if resp.StatusCode != http.StatusUnprocessableEntity || body["type"] != PValidationFailed || body["detail"] != "no backend mapping for workspace" {
		t.Fatalf("session on unmapped ws = %d %v, want 422 validation-failed", resp.StatusCode, body)
	}

	instr := []byte("unmapped stage")
	stageDesc := stageAgentDescriptor("nomap", "1.0.0", instr)
	resp, body = e.do(t, http.MethodPost, "/v1/workspaces/"+wsC+"/publish/stage",
		e.as(store.RolePublisher, wsC),
		stageRequest("nomap", "1.0.0", stageDesc, []map[string]string{
			{"mediaType": spec.MediaTypeAgentInstructions, "contentBase64": b64(instr)},
		}))
	if resp.StatusCode != http.StatusUnprocessableEntity || body["type"] != PValidationFailed || body["detail"] != "no backend mapping for workspace" {
		t.Fatalf("stage on unmapped ws = %d %v, want 422 validation-failed", resp.StatusCode, body)
	}
}

func TestVersionDetail(t *testing.T) {
	e := newTestEnv(t)
	ver := e.publish(t, wsA, "detail-agent", "1.0.0")
	artID := ver["artifactId"].(string)
	path := "/v1/artifacts/" + artID + "/versions/1.0.0"

	resp, body := e.do(t, http.MethodGet, path, e.as(store.RoleViewer, wsA), nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("version detail = %d %v", resp.StatusCode, body)
	}
	for _, k := range []string{"id", "version", "digest", "manifestMediaType", "configDigest", "sizeBytes", "layerCount", "publishedBy", "publishedAt", "policyState"} {
		if _, ok := body[k]; !ok {
			t.Fatalf("version detail missing %q: %v", k, body)
		}
	}
	if body["id"] != ver["id"] || body["version"] != "1.0.0" || body["digest"] != ver["digest"] {
		t.Fatalf("version detail mismatch: %v", body)
	}
	channels, ok := body["channels"].([]any)
	if !ok || len(channels) != 1 || channels[0] != "stable" {
		t.Fatalf("channels = %v, want [stable]", body["channels"])
	}

	resp, listBody := e.do(t, http.MethodGet, "/v1/artifacts/"+artID+"/versions", e.as(store.RoleViewer, wsA), nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("versions list = %d", resp.StatusCode)
	}
	list := listBody["versions"].([]any)
	if len(list) != 1 || !reflect.DeepEqual(list[0], any(body)) {
		t.Fatalf("detail %v != list entry %v", body, list)
	}

	resp, rawUnknown := e.doRawBytes(t, http.MethodGet, "/v1/artifacts/"+artID+"/versions/9.9.9", e.as(store.RoleViewer, wsA), "")
	if resp.StatusCode != http.StatusNotFound || !bytes.Contains(rawUnknown, []byte(PNotFound)) {
		t.Fatalf("unknown version = %d: %s, want 404", resp.StatusCode, rawUnknown)
	}

	resp, rawHidden := e.doRawBytes(t, http.MethodGet, path, e.as(store.RoleViewer, wsB), "")
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("cross-workspace detail = %d: %s, want 404", resp.StatusCode, rawHidden)
	}
	if !bytes.Equal(rawHidden, rawUnknown) {
		t.Fatalf("404 bodies differ:\n%s\n%s", rawHidden, rawUnknown)
	}
}

func TestVersionDetailTombstonedMatchesList(t *testing.T) {
	e := newTestEnv(t)
	ver := e.publish(t, wsA, "detail-doomed", "1.0.0")
	artID := ver["artifactId"].(string)

	resp, _ := e.do(t, http.MethodPost, "/v1/admin/tombstones", e.as(store.RoleAdmin, wsA),
		map[string]any{"artifactId": artID, "versionId": ver["id"], "reason": "security"})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("tombstone create = %d", resp.StatusCode)
	}
	resp, listBody := e.do(t, http.MethodGet, "/v1/artifacts/"+artID+"/versions", e.as(store.RoleViewer, wsA), nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("versions list = %d", resp.StatusCode)
	}
	if versions := listBody["versions"].([]any); len(versions) != 0 {
		t.Fatalf("list includes tombstoned version: %v", versions)
	}
	resp, body := e.do(t, http.MethodGet, "/v1/artifacts/"+artID+"/versions/1.0.0", e.as(store.RoleViewer, wsA), nil)
	if resp.StatusCode != http.StatusNotFound || body["type"] != PNotFound {
		t.Fatalf("tombstoned detail = %d %v, want 404", resp.StatusCode, body)
	}

	wide := e.publish(t, wsA, "detail-doomed-wide", "1.0.0")
	wideArtID := wide["artifactId"].(string)
	resp, _ = e.do(t, http.MethodPost, "/v1/admin/tombstones", e.as(store.RoleAdmin, wsA),
		map[string]any{"artifactId": wideArtID, "reason": "retention"})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("artifact-wide tombstone create = %d", resp.StatusCode)
	}
	resp, body = e.do(t, http.MethodGet, "/v1/artifacts/"+wideArtID+"/versions/1.0.0", e.as(store.RoleViewer, wsA), nil)
	if resp.StatusCode != http.StatusNotFound || body["type"] != PNotFound {
		t.Fatalf("artifact-wide tombstoned detail = %d %v, want 404", resp.StatusCode, body)
	}
}

func TestCommitIdempotencyReplayAndConflict(t *testing.T) {
	e := newTestEnv(t)
	desc, manifestDigest := e.fixture(t, wsA, "commit-idem", "1.0.0", "d")
	sessID, ok := e.createSessionRaw(t, wsA, "commit-idem", "1.0.0", desc, nil)
	if !ok {
		t.Fatal("create failed")
	}
	if resp, _ := e.do(t, http.MethodPut, "/v1/publish/sessions/"+sessID+"/manifest",
		e.as(store.RolePublisher, wsA), map[string]any{"manifestDigest": manifestDigest}); resp.StatusCode != http.StatusOK {
		t.Fatal("manifest report failed")
	}
	path := "/v1/publish/sessions/" + sessID + "/commit"
	h := e.as(store.RolePublisher, wsA)
	h["Idempotency-Key"] = "commit-idem-key"
	rawReq := `{"policyPending":false}`

	resp1, raw1 := e.doRawBytes(t, http.MethodPost, path, h, rawReq)
	if resp1.StatusCode != http.StatusCreated {
		t.Fatalf("first commit = %d: %s", resp1.StatusCode, raw1)
	}
	resp2, raw2 := e.doRawBytes(t, http.MethodPost, path, h, rawReq)
	if resp2.StatusCode != http.StatusCreated || !bytes.Equal(raw1, raw2) {
		t.Fatalf("replay = %d, identical=%v; want identical 201", resp2.StatusCode, bytes.Equal(raw1, raw2))
	}

	before := len(e.st.AuditEntries())
	resp3, raw3 := e.doRawBytes(t, http.MethodPost, path, h, `{"policyPending":true}`)
	if resp3.StatusCode != http.StatusConflict {
		t.Fatalf("mismatched commit = %d: %s", resp3.StatusCode, raw3)
	}
	var prob map[string]any
	if err := json.Unmarshal(raw3, &prob); err != nil {
		t.Fatal(err)
	}
	if prob["type"] != PIdempotencyConflict || prob["detail"] != "Idempotency-Key was reused with a different request payload" {
		t.Fatalf("conflict problem = %v", prob)
	}
	entries := e.st.AuditEntries()
	if len(entries) != before+1 {
		t.Fatalf("conflict audits = %d, want %d", len(entries), before+1)
	}
	last := entries[len(entries)-1]
	if last.Action != "publish.commit" || last.Outcome != "denied" || !strings.Contains(string(last.Detail), "idempotency-conflict") {
		t.Fatalf("conflict audit = %+v", last)
	}
	resp, body := e.do(t, http.MethodGet, "/v1/publish/sessions/"+sessID, e.as(store.RolePublisher, wsA), nil)
	if resp.StatusCode != http.StatusOK || body["session"].(map[string]any)["state"] != store.SessionCommitted {
		t.Fatalf("session after conflict = %d: %v", resp.StatusCode, body)
	}
	var first map[string]any
	if err := json.Unmarshal(raw1, &first); err != nil {
		t.Fatal(err)
	}
	artID := first["version"].(map[string]any)["artifactId"].(string)
	resp, listBody := e.do(t, http.MethodGet, "/v1/artifacts/"+artID+"/versions", e.as(store.RoleViewer, wsA), nil)
	if resp.StatusCode != http.StatusOK || len(listBody["versions"].([]any)) != 1 {
		t.Fatalf("versions after conflict = %d: %v", resp.StatusCode, listBody)
	}
}

func TestCommitCorruptIdempotencyEnvelopeReturns500(t *testing.T) {
	hash := spec.SHA256Hex([]byte(`{"policyPending":false}`))
	cases := []struct {
		name   string
		status int
		record string
	}{
		{"legacy-raw-response", http.StatusCreated, `{"version":{"id":"v-1"}}`},
		{"envelope-status-zero", 0, fmt.Sprintf(`{"requestHash":%q,"response":{"version":{"id":"v-1"}}}`, hash)},
		{"envelope-status-199", 199, fmt.Sprintf(`{"requestHash":%q,"response":{"version":{"id":"v-1"}}}`, hash)},
		{"envelope-status-600", 600, fmt.Sprintf(`{"requestHash":%q,"response":{"version":{"id":"v-1"}}}`, hash)},
		{"envelope-malformed", http.StatusCreated, `{"requestHash":`},
		{"envelope-missing-hash", http.StatusCreated, `{"response":{"version":{"id":"v-1"}}}`},
		{"envelope-missing-response", http.StatusCreated, fmt.Sprintf(`{"requestHash":%q}`, hash)},
		{"envelope-invalid-response-json", http.StatusCreated, fmt.Sprintf(`{"requestHash":%q,"response":tru}`, hash)},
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
			req.Header.Set("Idempotency-Key", "commit-envelope-corrupt")
			key := idempotencyKey(wsA, req)
			if err := e.st.SaveIdempotency(t.Context(), key, tc.status, []byte(tc.record)); err != nil {
				t.Fatal(err)
			}
			headers := e.as(store.RolePublisher, wsA)
			headers["Idempotency-Key"] = "commit-envelope-corrupt"
			resp, raw := e.doRawBytes(t, http.MethodPost, path, headers, `{"policyPending":false}`)
			if resp.StatusCode != http.StatusInternalServerError || !bytes.Contains(raw, []byte(PInternal)) {
				t.Fatalf("corrupt record = %d: %s, want 500", resp.StatusCode, raw)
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
			resp, body := e.do(t, http.MethodGet, "/v1/publish/sessions/"+sessID, e.as(store.RolePublisher, wsA), nil)
			if resp.StatusCode != http.StatusOK || body["session"].(map[string]any)["state"] != store.SessionValidated {
				t.Fatalf("session after corrupt replay = %d: %v", resp.StatusCode, body)
			}
		})
	}
}
