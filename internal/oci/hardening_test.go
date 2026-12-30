package oci

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func memIndex(children ...string) []byte {
	manifests := make([]map[string]any, 0, len(children))
	for _, digest := range children {
		manifests = append(manifests, map[string]any{
			"mediaType": "application/vnd.oci.image.index.v1+json",
			"digest":    digest,
		})
	}
	raw, _ := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"mediaType":     "application/vnd.oci.image.index.v1+json",
		"manifests":     manifests,
	})
	return raw
}

func memLayerManifest(blobDigest string) []byte {
	raw, _ := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"mediaType":     "application/vnd.oci.image.manifest.v1+json",
		"layers": []map[string]any{{
			"mediaType": "application/vnd.cyclonedx+json",
			"digest":    blobDigest,
			"size":      1,
		}},
	})
	return raw
}

func fakeDigest(seed string) string {
	return fmt.Sprintf("sha256:%064x", seed)
}

func TestMemoryFindAttachmentsCycleDepthAndTotalBounds(t *testing.T) {
	ctx := context.Background()
	repo := "acme/weftplane/agent/bounds"
	targetHex := strings.Repeat("f", 64)
	blob := []byte(`{"spdxVersion":"SPDX-2.3","name":"cycle"}`)

	t.Run("cycle terminates", func(t *testing.T) {
		m := NewMemory()
		blobDigest, err := m.PushBlob(ctx, repo, blob)
		if err != nil {
			t.Fatalf("PushBlob: %v", err)
		}
		aKey, bKey, cKey := fakeDigest("aa"), fakeDigest("bb"), fakeDigest("cc")
		m.mu.Lock()
		m.manifests[repo] = map[string][]byte{
			aKey: memIndex(bKey, cKey),
			bKey: memIndex(aKey),
			cKey: memLayerManifest(blobDigest),
		}
		m.tags[repo] = map[string]string{"sha256-" + targetHex + ".att": aKey}
		m.mu.Unlock()
		got, err := m.FindAttachments(ctx, repo, "sha256:"+targetHex)
		if err != nil {
			t.Fatalf("FindAttachments: %v", err)
		}
		if len(got) != 1 {
			t.Fatalf("attachments = %d, want 1", len(got))
		}
	})

	t.Run("depth capped", func(t *testing.T) {
		m := NewMemory()
		deepBlob := []byte(`{"spdxVersion":"SPDX-2.3","name":"deep"}`)
		shallowBlob := []byte(`{"spdxVersion":"SPDX-2.3","name":"shallow"}`)
		deepDigest, _ := m.PushBlob(ctx, repo, deepBlob)
		shallowDigest, _ := m.PushBlob(ctx, repo, shallowBlob)
		deepKey := fakeDigest("d0")
		shallowKey := fakeDigest("d1")
		m.mu.Lock()
		m.manifests[repo] = map[string][]byte{
			deepKey:    memLayerManifest(deepDigest),
			shallowKey: memLayerManifest(shallowDigest),
		}
		tip := deepKey
		for i := 0; i < 8; i++ {
			key := fakeDigest(fmt.Sprintf("c%d", i+1))
			m.manifests[repo][key] = memIndex(tip)
			tip = key
		}
		rootKey := fakeDigest("root")
		m.manifests[repo][rootKey] = memIndex(tip, shallowKey)
		m.tags[repo] = map[string]string{"sha256-" + targetHex + ".att": rootKey}
		m.mu.Unlock()
		got, err := m.FindAttachments(ctx, repo, "sha256:"+targetHex)
		if err != nil {
			t.Fatalf("FindAttachments: %v", err)
		}
		if len(got) != 1 || string(got[0].Content) != string(shallowBlob) {
			t.Fatalf("attachments = %d, want only shallow attachment", len(got))
		}
	})

	t.Run("total capped", func(t *testing.T) {
		m := NewMemory()
		m.mu.Lock()
		m.manifests[repo] = map[string][]byte{}
		m.blobs[repo] = map[string][]byte{}
		children := make([]string, 0, maxAttachmentReferrers+20)
		for i := 0; i < maxAttachmentReferrers+20; i++ {
			content := []byte(fmt.Sprintf(`{"spdxVersion":"SPDX-2.3","name":"n%d"}`, i))
			digest := specDigest(content)
			m.blobs[repo][digest] = content
			childKey := fakeDigest(fmt.Sprintf("t%d", i))
			m.manifests[repo][childKey] = memLayerManifest(digest)
			children = append(children, childKey)
		}
		rootKey := fakeDigest("t-root")
		m.manifests[repo][rootKey] = memIndex(children...)
		m.tags[repo] = map[string]string{"sha256-" + targetHex + ".att": rootKey}
		m.mu.Unlock()
		got, err := m.FindAttachments(ctx, repo, "sha256:"+targetHex)
		if err != nil {
			t.Fatalf("FindAttachments: %v", err)
		}
		if len(got) == 0 || len(got) > maxAttachmentReferrers {
			t.Fatalf("attachments = %d, want 1..%d", len(got), maxAttachmentReferrers)
		}
	})
}

func TestDistributionFindAttachmentsDepthVisitedAndTotalBounds(t *testing.T) {
	ctx := context.Background()
	repo := "acme/weftplane/agent/dist-bounds"
	targetHex := strings.Repeat("e", 64)

	t.Run("depth and visited bounds", func(t *testing.T) {
		f := newFakeRegistry(t, false, "", "")
		d := NewDistribution(f.server.URL, "", "")
		d.Client = f.server.Client()
		deepBlob := []byte(`{"spdxVersion":"SPDX-2.3","name":"deep"}`)
		shallowBlob := []byte(`{"spdxVersion":"SPDX-2.3","name":"shallow"}`)
		deepDigest := specDigest(deepBlob)
		shallowDigest := specDigest(shallowBlob)
		addManifest := func(raw []byte) string {
			digest := specDigest(raw)
			f.mu.Lock()
			if f.manifests[repo] == nil {
				f.manifests[repo] = map[string][]byte{}
			}
			f.manifests[repo][digest] = raw
			f.mu.Unlock()
			return digest
		}
		f.mu.Lock()
		f.blobs[repo] = map[string][]byte{
			deepDigest:    deepBlob,
			shallowDigest: shallowBlob,
		}
		f.mu.Unlock()
		deepKey := addManifest(memLayerManifest(deepDigest))
		shallowKey := addManifest(memLayerManifest(shallowDigest))
		tip := deepKey
		for i := 0; i < 8; i++ {
			tip = addManifest(memIndex(tip))
		}
		rootKey := addManifest(memIndex(tip, shallowKey, shallowKey))
		f.mu.Lock()
		f.tags[repo] = map[string]string{"sha256-" + targetHex + ".att": rootKey}
		f.mu.Unlock()
		got, err := d.FindAttachments(ctx, repo, "sha256:"+targetHex)
		if err != nil {
			t.Fatalf("FindAttachments: %v", err)
		}
		if len(got) != 1 || string(got[0].Content) != string(shallowBlob) {
			t.Fatalf("attachments = %d, want only shallow attachment once", len(got))
		}
	})

	t.Run("total capped", func(t *testing.T) {
		f := newFakeRegistry(t, false, "", "")
		d := NewDistribution(f.server.URL, "", "")
		d.Client = f.server.Client()
		content := []byte(`{"spdxVersion":"SPDX-2.3","name":"fanout"}`)
		blobDigest := specDigest(content)
		f.mu.Lock()
		f.blobs[repo] = map[string][]byte{blobDigest: content}
		f.manifests[repo] = map[string][]byte{}
		children := make([]string, 0, maxAttachmentReferrers+20)
		for i := 0; i < maxAttachmentReferrers+20; i++ {
			raw, _ := json.Marshal(map[string]any{
				"schemaVersion": 2,
				"mediaType":     "application/vnd.oci.image.manifest.v1+json",
				"annotations":   map[string]string{"n": fmt.Sprintf("%d", i)},
				"layers": []map[string]any{{
					"mediaType": "application/vnd.cyclonedx+json",
					"digest":    blobDigest,
					"size":      len(content),
				}},
			})
			digest := specDigest(raw)
			f.manifests[repo][digest] = raw
			children = append(children, digest)
		}
		root := memIndex(children...)
		rootDigest := specDigest(root)
		f.manifests[repo][rootDigest] = root
		f.tags[repo] = map[string]string{"sha256-" + targetHex + ".att": rootDigest}
		f.mu.Unlock()
		got, err := d.FindAttachments(ctx, repo, "sha256:"+targetHex)
		if err != nil {
			t.Fatalf("FindAttachments: %v", err)
		}
		if len(got) == 0 || len(got) > maxAttachmentReferrers {
			t.Fatalf("attachments = %d, want 1..%d", len(got), maxAttachmentReferrers)
		}
	})
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestDistributionUploadCredentialsRequireHTTPS(t *testing.T) {
	t.Run("plain http base gets no upload credential", func(t *testing.T) {
		var mu sync.Mutex
		var putAuth string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case strings.HasSuffix(r.URL.Path, "/blobs/uploads/"):
				w.Header().Set("Location", "/v2/repo/blobs/uploads/u1")
				w.WriteHeader(http.StatusAccepted)
			case r.Method == http.MethodPut && strings.Contains(r.URL.Path, "/blobs/uploads/"):
				mu.Lock()
				putAuth = r.Header.Get("Authorization")
				mu.Unlock()
				w.WriteHeader(http.StatusCreated)
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		defer srv.Close()
		d := NewDistribution(srv.URL, "user", "pass")
		if _, err := d.PushBlob(context.Background(), "repo", []byte("blob")); err != nil {
			t.Fatalf("PushBlob: %v", err)
		}
		mu.Lock()
		defer mu.Unlock()
		if putAuth != "" {
			t.Fatalf("plain HTTP upload PUT received Authorization %q", putAuth)
		}
	})

	t.Run("same-host https downgrade gets no upload credential", func(t *testing.T) {
		f := newFakeRegistry(t, true, "gh-user", "gh-pat")
		host := strings.TrimPrefix(f.server.URL, "https://")
		f.mu.Lock()
		f.crossUpload = "http://" + host + "/upload/blob"
		f.mu.Unlock()
		var mu sync.Mutex
		var putAuth string
		baseTransport := f.server.Client().Transport
		client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			if req.URL.Scheme == "http" {
				mu.Lock()
				putAuth = req.Header.Get("Authorization")
				mu.Unlock()
				return &http.Response{
					StatusCode: http.StatusCreated,
					Header:     make(http.Header),
					Body:       io.NopCloser(strings.NewReader("")),
					Request:    req,
				}, nil
			}
			return baseTransport.RoundTrip(req)
		})}
		d := NewGHCR(f.server.URL, "gh-user", "gh-pat")
		d.Client = client
		if _, err := d.PushBlob(context.Background(), "acme/weftplane/agent/downgrade", []byte("blob")); err != nil {
			t.Fatalf("PushBlob: %v", err)
		}
		mu.Lock()
		defer mu.Unlock()
		if putAuth != "" {
			t.Fatalf("downgraded upload PUT received Authorization %q", putAuth)
		}
	})
}

func TestECRWithDistReleasesLockDuringRegistryCalls(t *testing.T) {
	e := NewECRWithToken("https://ecr.example.test/", "AWS", "secret")
	started := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	e.Client = &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.Method == http.MethodGet && req.URL.Path == "/v2/" {
			once.Do(func() { close(started) })
			<-release
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     make(http.Header),
				Body:       io.NopCloser(strings.NewReader("")),
				Request:    req,
			}, nil
		}
		return nil, fmt.Errorf("unexpected request %s %s", req.Method, req.URL.Path)
	})}
	pingDone := make(chan error, 1)
	go func() { pingDone <- e.Ping(context.Background()) }()
	<-started
	hostDone := make(chan string, 1)
	go func() { hostDone <- e.ExternalHost() }()
	select {
	case host := <-hostDone:
		if host != "ecr.example.test" {
			t.Fatalf("ExternalHost = %q", host)
		}
	case <-time.After(time.Second):
		close(release)
		t.Fatal("ExternalHost blocked while registry call was in flight")
	}
	close(release)
	if err := <-pingDone; err != nil {
		t.Fatalf("Ping: %v", err)
	}
}
