package registry

import (
	"context"
	"crypto"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/weftplane/weftplane-registry/internal/oci"
	"github.com/weftplane/weftplane-registry/internal/store"
	"github.com/weftplane/weftplane-registry/internal/verify"
)

func TestCurationPreflightRejectsBeforeScanning(t *testing.T) {
	e := newTestEnv(t)
	clock := time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC)
	e.setNow(func() time.Time { return clock })
	pub, priv := newTestKey(t)
	e.srv.Verifier = &verify.Roots{Keyring: []crypto.PublicKey{pub}}
	ver, _ := e.publishWith(t, wsA, "preflight", "1.0.0", func(repo, digest string) {
		e.backend.PushSignature(repo, digest, cosignBundleFor(t, priv, digest))
	})
	artID := ver["artifactId"].(string)
	var calls int
	e.srv.Scanner = ScannerFunc(func(context.Context, string, string) ([]byte, error) {
		calls++
		return []byte(`{"status":"ok"}`), nil
	})
	post := func(role, ws, to string) (*http.Response, map[string]any) {
		return e.do(t, http.MethodPost, "/v1/artifacts/"+artID+"/curation",
			e.as(role, ws), map[string]any{"to": to, "reason": "test"})
	}

	resp, body := post(store.RoleApprover, wsA, store.CurationVerified)
	if resp.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(body["detail"].(string), "community -> verified") {
		t.Fatalf("illegal verified transition = %d: %v", resp.StatusCode, body)
	}
	if calls != 0 {
		t.Fatalf("scanner calls after illegal transition = %d, want 0", calls)
	}
	resp, body = post(store.RoleAdmin, wsA, store.CurationFeatured)
	if resp.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(body["detail"].(string), "community -> featured") {
		t.Fatalf("illegal featured transition = %d: %v", resp.StatusCode, body)
	}
	if calls != 0 {
		t.Fatalf("scanner calls after illegal featured transition = %d, want 0", calls)
	}
	resp, _ = post(store.RolePublisher, wsB, store.CurationReviewed)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("foreign publisher reviewed = %d, want 403", resp.StatusCode)
	}
	if calls != 0 {
		t.Fatalf("scanner calls after forbidden request = %d, want 0", calls)
	}
	resp, _ = post(store.RoleApprover, wsB, store.CurationVerified)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("foreign approver verified = %d, want 404", resp.StatusCode)
	}
	if calls != 0 {
		t.Fatalf("scanner calls after invisible promotion = %d, want 0", calls)
	}
	resp, body = post(store.RoleApprover, wsA, store.CurationReviewed)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("approver reviewed = %d: %v, want 403", resp.StatusCode, body)
	}
	if calls != 0 {
		t.Fatalf("scanner calls after role denial = %d, want 0", calls)
	}
	if resp, body = post(store.RolePublisher, wsA, store.CurationReviewed); resp.StatusCode != http.StatusOK {
		t.Fatalf("publisher reviewed = %d: %v", resp.StatusCode, body)
	}
	resp, body = post(store.RoleApprover, wsA, store.CurationVerified)
	if resp.StatusCode != http.StatusOK || body["status"] != store.CurationVerified {
		t.Fatalf("allowed verified = %d: %v", resp.StatusCode, body)
	}
	if calls != 1 {
		t.Fatalf("scanner calls after allowed promotion = %d, want 1", calls)
	}
}

func TestCollectVerificationHonorsHookConcurrency(t *testing.T) {
	s := NewServer(store.NewMemoryStore(), oci.NewMemory(), nil)
	s.HookConcurrency = 1
	started := make(chan string, 4)
	release := make(chan struct{})
	var mu sync.Mutex
	active, maxActive := 0, 0
	s.Scanner = ScannerFunc(func(_ context.Context, _ string, digest string) ([]byte, error) {
		mu.Lock()
		active++
		if active > maxActive {
			maxActive = active
		}
		mu.Unlock()
		started <- digest
		<-release
		mu.Lock()
		active--
		mu.Unlock()
		return []byte(`{"status":"ok"}`), nil
	})
	v1 := &store.Version{ID: "v1", Digest: "sha256:" + strings.Repeat("1", 64)}
	v2 := &store.Version{ID: "v2", Digest: "sha256:" + strings.Repeat("2", 64)}
	done := make(chan *store.Verification, 2)
	go func() { done <- s.collectVerification(context.Background(), "repo", v1) }()
	if first := <-started; first != v1.Digest {
		t.Fatalf("first scanner digest = %q, want %q", first, v1.Digest)
	}
	go func() { done <- s.collectVerification(context.Background(), "repo", v2) }()
	select {
	case got := <-started:
		t.Fatalf("second hook started before first released: %s", got)
	case <-time.After(80 * time.Millisecond):
	}
	close(release)
	select {
	case second := <-started:
		if second != v2.Digest {
			t.Fatalf("second scanner digest = %q, want %q", second, v2.Digest)
		}
	case <-time.After(time.Second):
		t.Fatal("second hook did not start after release")
	}
	for i := 0; i < 2; i++ {
		select {
		case rec := <-done:
			if len(rec.ScanSummary) == 0 {
				t.Fatal("verification missing scan summary")
			}
		case <-time.After(time.Second):
			t.Fatal("collectVerification did not finish")
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if maxActive != 1 {
		t.Fatalf("max active hook calls = %d, want 1", maxActive)
	}
}
