package oci

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestDistributionDigestMismatch pins the transport-boundary check: a
// backend serving bytes that do not hash to the requested digest yields
// *DigestMismatchError for blobs and manifests alike (F-E).
func TestDistributionDigestMismatch(t *testing.T) {
	body := []byte(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json"}`)
	sum := sha256.Sum256(body)
	good := "sha256:" + hex.EncodeToString(sum[:])

	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
	defer srv.Close()

	// Blob whose bytes hash elsewhere, and a manifest whose header claims
	// good while the body hashes elsewhere.
	mux.HandleFunc("/v2/", func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/blobs/"+good):
			w.Write([]byte("tampered"))
		case strings.HasSuffix(r.URL.Path, "/manifests/"+good):
			w.Header().Set("Docker-Content-Digest", good)
			w.Write([]byte(`{"tampered":true}`))
		default:
			// Digest ref served with a lying header: body still hashes to good.
			w.Header().Set("Docker-Content-Digest", good)
			w.Write(body)
		}
	})
	d := NewDistribution(srv.URL, "", "")

	var dm *DigestMismatchError
	_, err := d.PullBlob(context.Background(), "acme/agent", good)
	if !errors.As(err, &dm) || dm.Kind != "blob" || dm.Expected != good {
		t.Fatalf("blob mismatch not surfaced: %v", err)
	}

	_, _, err = d.PullManifest(context.Background(), "acme/agent", good)
	if !errors.As(err, &dm) || dm.Kind != "manifest" {
		t.Fatalf("manifest mismatch not surfaced: %v", err)
	}

	_, _, err = d.PullManifest(context.Background(), "acme/agent", "sha256:"+strings.Repeat("ab", 32))
	if !errors.As(err, &dm) {
		t.Fatalf("digest-ref mismatch not surfaced: %v", err)
	}

	// Honest backend round-trips clean.
	honest := http.NewServeMux()
	honest.HandleFunc("/v2/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Docker-Content-Digest", good)
		w.Write(body)
	})
	srv2 := httptest.NewServer(honest)
	defer srv2.Close()
	d2 := NewDistribution(srv2.URL, "", "")
	got, digest, err := d2.PullManifest(context.Background(), "acme/agent", good)
	if err != nil || digest != good || got.SchemaVersion != 2 {
		t.Fatalf("honest manifest pull failed: %v %q", err, digest)
	}
	blob, err := d2.PullBlob(context.Background(), "acme/agent", good)
	if err != nil || string(blob) != string(body) {
		t.Fatalf("honest blob pull failed: %v", err)
	}
}
