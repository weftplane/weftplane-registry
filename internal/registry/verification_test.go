package registry

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/weftplane/weftplane-registry/internal/spec"
	"github.com/weftplane/weftplane-registry/internal/store"
	"github.com/weftplane/weftplane-registry/internal/verify"
)

func (e *testEnv) setNow(fn func() time.Time) {
	e.srv.now = fn
	e.st.SetNow(fn)
}

func (e *testEnv) publishWith(t *testing.T, ws, name, version string, prepare func(repo, digest string)) (map[string]any, string) {
	t.Helper()
	desc, digest := e.fixture(t, ws, name, version, "d", "sre")
	repo := spec.RepoPath("acme", spec.TypeAgent, name)
	if prepare != nil {
		prepare(repo, digest)
	}
	sessID, ok := e.createSessionRaw(t, ws, name, version, desc, []string{"stable"})
	if !ok {
		t.Fatal("session create failed")
	}
	resp, body := e.do(t, http.MethodPut, "/v1/publish/sessions/"+sessID+"/manifest",
		e.as(store.RolePublisher, ws), map[string]any{"manifestDigest": digest})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("manifest report: %d: %v", resp.StatusCode, body)
	}
	resp, body = e.do(t, http.MethodPost, "/v1/publish/sessions/"+sessID+"/commit",
		e.as(store.RolePublisher, ws), map[string]any{})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("commit: %d: %v", resp.StatusCode, body)
	}
	return body["version"].(map[string]any), digest
}

func newTestKey(t *testing.T) (crypto.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func cosignBundleFor(t *testing.T, priv ed25519.PrivateKey, digest string) []byte {
	t.Helper()
	const payloadType = "application/vnd.dev.cosign.simplesigning.v1+json"
	payload := []byte(`{"critical":{"image":{"docker-manifest-digest":"` + digest + `"}},"optional":{}}`)
	sig := ed25519.Sign(priv, verify.PAE(payloadType, payload))
	raw, err := json.Marshal(map[string]any{
		"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
		"verificationMaterial": map[string]any{
			"publicKey": map[string]any{"id": "test-key"},
		},
		"dsseEnvelope": map[string]any{
			"payloadType": payloadType,
			"payload":     base64.StdEncoding.EncodeToString(payload),
			"signatures": []map[string]any{{
				"sig":   base64.StdEncoding.EncodeToString(sig),
				"keyId": "test-key",
			}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func provenanceDSSEFor(t *testing.T, priv ed25519.PrivateKey, digest string) []byte {
	t.Helper()
	const payloadType = "application/vnd.in-toto+json"
	hexDigest := strings.TrimPrefix(digest, "sha256:")
	statement := []byte(`{"_type":"https://in-toto.io/Statement/v1","subject":[{"name":"acme/weftplane/agent/x","digest":{"sha256":"` + hexDigest + `"}}],"predicateType":"https://slsa.dev/provenance/v1","predicate":{"buildDefinition":{}}}`)
	sig := ed25519.Sign(priv, verify.PAE(payloadType, statement))
	raw, err := json.Marshal(map[string]any{
		"payloadType": payloadType,
		"payload":     base64.StdEncoding.EncodeToString(statement),
		"signatures": []map[string]any{{
			"sig":   base64.StdEncoding.EncodeToString(sig),
			"keyId": "test-key",
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestVerificationAttachmentIngestion(t *testing.T) {
	e := newTestEnv(t)
	pub, priv := newTestKey(t)
	e.srv.Verifier = &verify.Roots{Keyring: []crypto.PublicKey{pub}}
	sbom := []byte(`{"spdxVersion":"SPDX-2.3","name":"sre-assistant"}`)
	scanReport := []byte(`{"Results":[{"Target":"sre-assistant","Vulnerabilities":[{"Severity":"HIGH","PkgName":"openssl"}]}],"trivy_version":"0.50.0","scanned_at":"2026-11-17T11:30:00Z"}`)
	var sbomDigest, provDigest string
	ver, _ := e.publishWith(t, wsA, "attached", "1.0.0", func(repo, digest string) {
		e.backend.PushSignature(repo, digest, cosignBundleFor(t, priv, digest))
		sbomDigest = spec.SHA256Hex(sbom)
		e.backend.PushSBOM(repo, digest, "application/spdx+json", sbom)
		prov := provenanceDSSEFor(t, priv, digest)
		provDigest = spec.SHA256Hex(prov)
		e.backend.PushProvenance(repo, digest, "application/vnd.in-toto+json", prov)
		e.backend.PushScanReport(repo, digest, scanReport)
	})

	resp, body := e.do(t, http.MethodGet, "/v1/artifacts/"+ver["artifactId"].(string)+"/versions/1.0.0/verification",
		e.as(store.RoleViewer, wsA), nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("verification: %d: %v", resp.StatusCode, body)
	}
	if got := body["cosign"].(map[string]any)["status"]; got != store.CosignVerified {
		t.Fatalf("cosign status = %v, want verified", got)
	}
	sbomBody := body["sbom"].(map[string]any)
	if sbomBody["digest"] != sbomDigest || sbomBody["mediaType"] != "application/spdx+json" {
		t.Fatalf("sbom = %v, want digest %s", sbomBody, sbomDigest)
	}
	provBody := body["provenance"].(map[string]any)
	if provBody["status"] != store.ProvenanceVerified || provBody["digest"] != provDigest {
		t.Fatalf("provenance = %v, want verified digest %s", provBody, provDigest)
	}
	scan := body["scan"].(map[string]any)
	if scan["high"].(float64) != 1 || scan["critical"].(float64) != 0 {
		t.Fatalf("scan summary counts = %v", scan)
	}
	if scan["scanned_at"] != "2026-11-17T11:30:00Z" || scan["trivy_version"] != "0.50.0" {
		t.Fatalf("scan metadata = %v", scan)
	}
}

func TestVerificationProvenanceStates(t *testing.T) {
	e := newTestEnv(t)
	pub, _ := newTestKey(t)
	_, wrongKey := newTestKey(t)
	e.srv.Verifier = &verify.Roots{Keyring: []crypto.PublicKey{pub}}

	untrusted, _ := e.publishWith(t, wsA, "prov-untrusted", "1.0.0", func(repo, digest string) {
		e.backend.PushProvenance(repo, digest, "application/vnd.in-toto+json", provenanceDSSEFor(t, wrongKey, digest))
	})
	resp, body := e.do(t, http.MethodGet, "/v1/artifacts/"+untrusted["artifactId"].(string)+"/versions/1.0.0/verification",
		e.as(store.RoleViewer, wsA), nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("verification: %d", resp.StatusCode)
	}
	if got := body["provenance"].(map[string]any)["status"]; got != store.ProvenanceUntrusted {
		t.Fatalf("provenance = %v, want untrusted", got)
	}
	if got := body["cosign"].(map[string]any)["status"]; got != store.CosignUnsigned {
		t.Fatalf("cosign = %v, want unsigned", got)
	}

	invalid, _ := e.publishWith(t, wsA, "prov-invalid", "1.0.0", func(repo, digest string) {
		e.backend.PushProvenance(repo, digest, "application/vnd.in-toto+json", []byte(`{"not":"provenance"}`))
	})
	_, body = e.do(t, http.MethodGet, "/v1/artifacts/"+invalid["artifactId"].(string)+"/versions/1.0.0/verification",
		e.as(store.RoleViewer, wsA), nil)
	if got := body["provenance"].(map[string]any)["status"]; got != store.ProvenanceInvalid {
		t.Fatalf("provenance = %v, want invalid", got)
	}

	absent, _ := e.publishWith(t, wsA, "prov-absent", "1.0.0", nil)
	_, body = e.do(t, http.MethodGet, "/v1/artifacts/"+absent["artifactId"].(string)+"/versions/1.0.0/verification",
		e.as(store.RoleViewer, wsA), nil)
	if got := body["provenance"].(map[string]any)["status"]; got != store.ProvenanceAbsent {
		t.Fatalf("provenance = %v, want absent", got)
	}
}

func TestVerificationScannerTriggerAndFailure(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		e := newTestEnv(t)
		var calls int
		var gotRepo, gotDigest string
		e.srv.Scanner = ScannerFunc(func(_ context.Context, repo, digest string) ([]byte, error) {
			calls++
			gotRepo, gotDigest = repo, digest
			return []byte(`{"Results":[{"Vulnerabilities":[{"Severity":"CRITICAL"},{"Severity":"LOW"}]}]}`), nil
		})
		ver, digest := e.publishWith(t, wsA, "scanned", "1.0.0", nil)
		if calls != 1 {
			t.Fatalf("scanner calls = %d, want 1", calls)
		}
		if gotRepo != spec.RepoPath("acme", spec.TypeAgent, "scanned") || gotDigest != digest {
			t.Fatalf("scanner target = %s@%s", gotRepo, gotDigest)
		}
		_, body := e.do(t, http.MethodGet, "/v1/artifacts/"+ver["artifactId"].(string)+"/versions/1.0.0/verification",
			e.as(store.RoleViewer, wsA), nil)
		scan := body["scan"].(map[string]any)
		if scan["critical"].(float64) != 1 || scan["low"].(float64) != 1 || scan["scanned_at"] != "2026-11-17T12:00:00Z" {
			t.Fatalf("scan = %v", scan)
		}
	})

	t.Run("failure-keeps-commit", func(t *testing.T) {
		e := newTestEnv(t)
		e.srv.Scanner = ScannerFunc(func(context.Context, string, string) ([]byte, error) {
			return nil, errors.New("scanner unreachable")
		})
		ver, _ := e.publishWith(t, wsA, "scan-fail", "1.0.0", nil)
		_, body := e.do(t, http.MethodGet, "/v1/artifacts/"+ver["artifactId"].(string)+"/versions/1.0.0/verification",
			e.as(store.RoleViewer, wsA), nil)
		if body["scan"] != nil {
			t.Fatalf("scan = %v, want null after scanner failure", body["scan"])
		}
		if got := body["provenance"].(map[string]any)["status"]; got != store.ProvenanceAbsent {
			t.Fatalf("provenance = %v, want absent", got)
		}
	})
}

func TestCurationVerifiedRequiresFreshScanHTTP(t *testing.T) {
	e := newTestEnv(t)
	clock := time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC)
	e.setNow(func() time.Time { return clock })
	pub, priv := newTestKey(t)
	e.srv.Verifier = &verify.Roots{Keyring: []crypto.PublicKey{pub}}
	ver, _ := e.publishWith(t, wsA, "gate-http", "1.0.0", func(repo, digest string) {
		e.backend.PushSignature(repo, digest, cosignBundleFor(t, priv, digest))
	})
	artID, verID := ver["artifactId"].(string), ver["id"].(string)

	post := func(role, to string) (*http.Response, map[string]any) {
		return e.do(t, http.MethodPost, "/v1/artifacts/"+artID+"/curation",
			e.as(role, wsA), map[string]any{"to": to, "reason": "test"})
	}
	if resp, body := post(store.RolePublisher, store.CurationReviewed); resp.StatusCode != http.StatusOK {
		t.Fatalf("reviewed: %d: %v", resp.StatusCode, body)
	}
	resp, body := post(store.RoleApprover, store.CurationVerified)
	if resp.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(body["detail"].(string), "scan result missing") {
		t.Fatalf("verified without scan: %d: %v", resp.StatusCode, body)
	}

	upsert := func(scannedAt time.Time) {
		t.Helper()
		summary := []byte(fmt.Sprintf(`{"scanned_at":%q,"status":"ok"}`, scannedAt.UTC().Format(time.RFC3339)))
		if err := e.st.UpsertVerification(context.Background(), &store.Verification{
			VersionID: verID, CosignStatus: store.CosignVerified,
			ProvenanceStatus: store.ProvenanceAbsent, ScanSummary: summary, VerifiedAt: clock,
		}); err != nil {
			t.Fatal(err)
		}
	}

	upsert(clock.Add(-8 * 24 * time.Hour))
	resp, body = post(store.RoleApprover, store.CurationVerified)
	if resp.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(body["detail"].(string), "older than policy max age") {
		t.Fatalf("verified with stale scan: %d: %v", resp.StatusCode, body)
	}

	upsert(clock)
	if resp, body = post(store.RoleApprover, store.CurationVerified); resp.StatusCode != http.StatusOK || body["status"] != store.CurationVerified {
		t.Fatalf("verified with fresh scan: %d: %v", resp.StatusCode, body)
	}
	if resp, body = post(store.RoleAdmin, store.CurationFeatured); resp.StatusCode != http.StatusOK || body["status"] != store.CurationFeatured {
		t.Fatalf("featured with fresh scan: %d: %v", resp.StatusCode, body)
	}
}

func TestCurationScannerRefreshAndRedaction(t *testing.T) {
	e := newTestEnv(t)
	clock := time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC)
	e.setNow(func() time.Time { return clock })
	pub, priv := newTestKey(t)
	e.srv.Verifier = &verify.Roots{Keyring: []crypto.PublicKey{pub}}
	var calls int
	fail := true
	ver, _ := e.publishWith(t, wsA, "refresh-scan", "1.0.0", func(repo, digest string) {
		e.backend.PushSignature(repo, digest, cosignBundleFor(t, priv, digest))
	})
	e.srv.Scanner = ScannerFunc(func(context.Context, string, string) ([]byte, error) {
		calls++
		if fail {
			return nil, errors.New("scanner down")
		}
		return []byte(`{"status":"ok","token":"scan-secret-token"}`), nil
	})
	artID, verID := ver["artifactId"].(string), ver["id"].(string)
	post := func(role, to string) (*http.Response, map[string]any) {
		return e.do(t, http.MethodPost, "/v1/artifacts/"+artID+"/curation",
			e.as(role, wsA), map[string]any{"to": to, "reason": "test"})
	}
	if resp, body := post(store.RolePublisher, store.CurationReviewed); resp.StatusCode != http.StatusOK {
		t.Fatalf("reviewed: %d: %v", resp.StatusCode, body)
	}
	resp, body := post(store.RoleApprover, store.CurationVerified)
	if resp.StatusCode != http.StatusUnprocessableEntity || body["detail"] != "validation failed" {
		t.Fatalf("verified with failing scanner: %d: %v", resp.StatusCode, body)
	}
	if strings.Contains(fmt.Sprint(body), "scanner down") {
		t.Fatalf("failing scanner detail leaked: %v", body)
	}
	if calls != 1 {
		t.Fatalf("scanner calls = %d, want 1", calls)
	}

	fail = false
	if resp, body = post(store.RoleApprover, store.CurationVerified); resp.StatusCode != http.StatusOK || body["status"] != store.CurationVerified {
		t.Fatalf("verified with scanner: %d: %v", resp.StatusCode, body)
	}
	_, vbody := e.do(t, http.MethodGet, "/v1/artifacts/"+artID+"/versions/1.0.0/verification",
		e.as(store.RoleViewer, wsA), nil)
	scan := vbody["scan"].(map[string]any)
	if scan["token"] != "[REDACTED]" || scan["status"] != "ok" {
		t.Fatalf("scan = %v, want redacted token", scan)
	}
	if hist := e.st.ScanHistory(verID); len(hist) != 1 {
		t.Fatalf("scan history after refresh = %d rows, want 1", len(hist))
	}

	fail = true
	if resp, body = post(store.RoleAdmin, store.CurationFeatured); resp.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("featured with failing scanner: %d: %v", resp.StatusCode, body)
	}
	fail = false
	if resp, body = post(store.RoleAdmin, store.CurationFeatured); resp.StatusCode != http.StatusOK || body["status"] != store.CurationFeatured {
		t.Fatalf("featured with scanner: %d: %v", resp.StatusCode, body)
	}
	if hist := e.st.ScanHistory(verID); len(hist) != 1 {
		t.Fatalf("identical scan refresh appended history: %d rows", len(hist))
	}
}

func TestMetricsEndpoint(t *testing.T) {
	e := newTestEnv(t)
	e.srv.Scanner = ScannerFunc(func(context.Context, string, string) ([]byte, error) {
		return []byte(`{"status":"ok"}`), nil
	})
	e.publish(t, wsA, "metric-artifact", "1.0.0")
	for i := 0; i < 6; i++ {
		desc, _ := e.fixture(t, wsA, fmt.Sprintf("metric-open-%d", i), "1.0.0", "d")
		e.do(t, http.MethodPost, "/v1/workspaces/"+wsA+"/publish/sessions",
			e.as(store.RolePublisher, wsA), map[string]any{
				"type": "agent", "name": fmt.Sprintf("metric-open-%d", i), "version": "1.0.0", "descriptor": desc,
			})
	}
	resp, _ := e.do(t, http.MethodGet, "/v1/search?q=metric-artifact", e.as(store.RoleViewer, wsA), nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("search: %d", resp.StatusCode)
	}
	metrics := scrapeMetrics(t, e)
	for _, want := range []string{
		`registry_search_duration_seconds_count{outcome="ok"} 1`,
		`registry_publish_sessions{state="committed"} 1`,
		`registry_publish_sessions{state="validating"} 5`,
		`registry_degraded 0`,
		`registry_quota_rejections_total{quota="max_open_sessions"} 1`,
		`registry_verification_results_total{status="unsigned"} 1`,
	} {
		if !strings.Contains(metrics, want) {
			t.Errorf("metrics missing %q\n%s", want, metrics)
		}
	}
	e.srv.SetDegraded(true)
	if metrics = scrapeMetrics(t, e); !strings.Contains(metrics, "registry_degraded 1") {
		t.Fatalf("metrics missing degraded gauge:\n%s", metrics)
	}
}

func scrapeMetrics(t *testing.T, e *testEnv) string {
	t.Helper()
	resp, err := http.Get(e.http.URL + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/plain") {
		t.Fatalf("GET /metrics: %d %q", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestSessionTTLConfigurable(t *testing.T) {
	e := newTestEnv(t)
	e.srv.SessionTTL = 5 * time.Minute
	clock := time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC)
	e.setNow(func() time.Time { return clock })
	desc, _ := e.fixture(t, wsA, "short-ttl", "1.0.0", "d")
	resp, body := e.do(t, http.MethodPost, "/v1/workspaces/"+wsA+"/publish/sessions",
		e.as(store.RolePublisher, wsA), map[string]any{
			"type": "agent", "name": "short-ttl", "version": "1.0.0", "descriptor": desc,
		})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create: %d: %v", resp.StatusCode, body)
	}
	sess := body["session"].(map[string]any)
	if sess["expiresAt"] != "2026-11-17T12:05:00Z" {
		t.Fatalf("expiresAt = %v, want TTL clock", sess["expiresAt"])
	}
	clock = clock.Add(6 * time.Minute)
	resp, body = e.do(t, http.MethodPost, "/v1/publish/sessions/"+sess["id"].(string)+"/commit",
		e.as(store.RolePublisher, wsA), map[string]any{})
	if resp.StatusCode != http.StatusGone || body["type"] != PSessionExpired {
		t.Fatalf("commit after TTL: %d: %v", resp.StatusCode, body)
	}
}

func TestHookConcurrencyLimit(t *testing.T) {
	s := NewServer(store.NewMemoryStore(), nil, nil)
	s.HookConcurrency = 1
	release, err := s.acquireHook(context.Background())
	if err != nil {
		t.Fatalf("first acquire: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, err := s.acquireHook(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("second acquire = %v, want deadline exceeded", err)
	}
	release()
	release2, err := s.acquireHook(context.Background())
	if err != nil {
		t.Fatalf("acquire after release: %v", err)
	}
	release2()
}
