package oci

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/weftplane/weftplane-registry/internal/spec"
)

// runConformance is the C3 storage matrix every adapter must pass (§8
// backend conformance). It exercises the publish-path surface against one
// repo derived from the namespace.
func runConformance(t *testing.T, b Backend, namespace string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	repo, err := RepoPath(namespace, spec.TypeAgent, "conf-agent")
	if err != nil {
		t.Fatal(err)
	}

	if err := b.Ping(ctx); err != nil {
		t.Fatalf("Ping: %v", err)
	}
	if ok, err := b.RepoExists(ctx, repo); err != nil || ok {
		t.Fatalf("fresh repo should not exist: ok=%v err=%v", ok, err)
	}

	descriptor := []byte(`{"schemaVersion":1,"type":"agent","spec":{"name":"conf-agent","version":"1.0.0","instructionsDigest":"sha256:` + strings.Repeat("ab", 32) + `"}}`)
	configDigest, err := b.PushBlob(ctx, repo, descriptor)
	if err != nil {
		t.Fatalf("PushBlob config: %v", err)
	}
	if configDigest != spec.SHA256Hex(descriptor) {
		t.Fatalf("config digest = %s, want %s", configDigest, spec.SHA256Hex(descriptor))
	}
	instructions := []byte("# instructions")
	instrDigest, err := b.PushBlob(ctx, repo, instructions)
	if err != nil {
		t.Fatalf("PushBlob layer: %v", err)
	}

	if ok, _ := b.BlobExists(ctx, repo, configDigest); !ok {
		t.Fatal("BlobExists(config) = false")
	}
	if ok, _ := b.BlobExists(ctx, repo, "sha256:"+strings.Repeat("00", 32)); ok {
		t.Fatal("BlobExists(unknown) = true")
	}

	mf := &spec.OCIManifest{
		SchemaVersion: 2,
		Config:        spec.OCIDescriptor{MediaType: spec.ConfigMediaType(spec.TypeAgent), Digest: configDigest, Size: int64(len(descriptor))},
		Layers:        []spec.OCIDescriptor{{MediaType: spec.MediaTypeAgentInstructions, Digest: instrDigest, Size: int64(len(instructions))}},
		Annotations:   map[string]string{spec.AnnotationVersion: "1.0.0", spec.AnnotationName: "conf-agent", spec.AnnotationType: "agent", spec.AnnotationWorkspace: "ws-x", spec.AnnotationCreated: time.Now().UTC().Format(time.RFC3339)},
	}
	manifestDigest, err := b.PushManifest(ctx, repo, "v1.0.0", mf)
	if err != nil {
		t.Fatalf("PushManifest v1.0.0: %v", err)
	}
	if manifestDigest != spec.SHA256Hex(mustMarshal(t, mf)) {
		t.Fatalf("manifest digest mismatch: %s", manifestDigest)
	}
	if _, err := b.PushManifest(ctx, repo, "channel-stable", mf); err != nil {
		t.Fatalf("PushManifest channel: %v", err)
	}

	if ok, err := b.RepoExists(ctx, repo); err != nil || !ok {
		t.Fatalf("repo should exist after push: %v %v", ok, err)
	}

	d, err := b.ResolveTag(ctx, repo, "v1.0.0")
	if err != nil || d != manifestDigest {
		t.Fatalf("ResolveTag v1.0.0 = %s %v", d, err)
	}
	d, err = b.ResolveTag(ctx, repo, "channel-stable")
	if err != nil || d != manifestDigest {
		t.Fatalf("ResolveTag channel-stable = %s %v", d, err)
	}
	if _, err := b.ResolveTag(ctx, repo, "v9.9.9"); err == nil {
		t.Fatal("ResolveTag unknown accepted")
	}

	got, digest, err := b.PullManifest(ctx, repo, manifestDigest)
	if err != nil || digest != manifestDigest || got.Config.Digest != configDigest {
		t.Fatalf("PullManifest by digest: %v %s %+v", err, digest, got)
	}
	got, digest, err = b.PullManifest(ctx, repo, "v1.0.0")
	if err != nil || digest != manifestDigest {
		t.Fatalf("PullManifest by tag: %v %s", err, digest)
	}

	blob, err := b.PullBlob(ctx, repo, instrDigest)
	if err != nil || string(blob) != string(instructions) {
		t.Fatalf("PullBlob: %v %q", err, blob)
	}
	if _, err := b.PullBlob(ctx, repo, "sha256:"+strings.Repeat("11", 32)); err == nil {
		t.Fatal("PullBlob unknown accepted")
	}

	// Version tag immutability: re-push under the same tag with a mutated
	// manifest must fail.
	mutated := *mf
	mutated.Layers = append(mutated.Layers, spec.OCIDescriptor{MediaType: spec.MediaTypeLicense, Digest: instrDigest, Size: 1})
	if _, err := b.PushManifest(ctx, repo, "v1.0.0", &mutated); err == nil {
		t.Fatal("version tag re-push accepted")
	}

	// Signature attachment via the sha256-<hex>.sig convention (§7.1).
	sig := []byte(`{"critical":{"identity":{"docker-reference":"x"},"image":{"sha256-digest":"` + manifestDigest + `"}},"optional":null}`)
	sigDigest, err := b.PushBlob(ctx, repo, sig)
	if err != nil {
		t.Fatalf("PushBlob sig: %v", err)
	}
	sigManifest := &spec.OCIManifest{
		SchemaVersion: 2,
		Config:        spec.OCIDescriptor{MediaType: "application/vnd.oci.image.config.v1+json", Digest: sigDigest, Size: int64(len(sig))},
		Layers:        []spec.OCIDescriptor{{MediaType: "application/vnd.dev.cosign.simplesigning.v1+json", Digest: sigDigest, Size: int64(len(sig))}},
	}
	sigTag := "sha256-" + strings.TrimPrefix(manifestDigest, "sha256:") + ".sig"
	sigMfDigest, err := b.PushManifest(ctx, repo, sigTag, sigManifest)
	if err != nil {
		t.Fatalf("PushManifest sig: %v", err)
	}
	found, ok, err := b.FindSignature(ctx, repo, manifestDigest)
	if err != nil || !ok || len(found) != 1 || string(found[0]) != string(sig) {
		t.Fatalf("FindSignature legacy: ok=%v err=%v found=%v", ok, err, found)
	}
	missing, ok, err := b.FindSignature(ctx, repo, "sha256:"+strings.Repeat("77", 32))
	if err != nil || ok || missing != nil {
		t.Fatalf("FindSignature unsigned: ok=%v err=%v", ok, err)
	}

	// Retag is byte-faithful: the tag resolves to the ref's exact digest
	// (§6.1 step 9), and a version tag cannot be re-pointed (§3.6).
	if _, err := b.Retag(ctx, repo, "channel-test", manifestDigest); err != nil {
		t.Fatalf("Retag: %v", err)
	}
	if d, err := b.ResolveTag(ctx, repo, "channel-test"); err != nil || d != manifestDigest {
		t.Fatalf("ResolveTag after Retag = %s %v", d, err)
	}
	if _, err := b.Retag(ctx, repo, "v1.0.0", sigMfDigest); err == nil {
		t.Fatal("Retag re-pointing an immutable version tag accepted")
	}

	// Cosign 3.x referrers index at sha256-<hex> (no .sig suffix): the
	// bundle blob and empty config push first — backends reject manifest
	// PUTs whose referenced blobs are absent (the S3-recorded quirk) —
	// then the child manifest by digest, then the index under the
	// referrer tag. FindSignature must surface the index bundle too.
	bundle := []byte(`{"dsseEnvelope":{"payloadType":"application/vnd.dev.sigstore.bundle+json;version=0.3"}}`)
	bundleDigest, err := b.PushBlob(ctx, repo, bundle)
	if err != nil {
		t.Fatalf("PushBlob bundle: %v", err)
	}
	emptyConfig := []byte(`{}`)
	emptyDigest, err := b.PushBlob(ctx, repo, emptyConfig)
	if err != nil {
		t.Fatalf("PushBlob empty config: %v", err)
	}
	child := &spec.OCIManifest{
		SchemaVersion: 2,
		Config:        spec.OCIDescriptor{MediaType: "application/vnd.oci.empty.v1+json", Digest: emptyDigest, Size: int64(len(emptyConfig))},
		Layers:        []spec.OCIDescriptor{{MediaType: "application/vnd.dev.sigstore.bundle.v0.3+json", Digest: bundleDigest, Size: int64(len(bundle))}},
	}
	childRaw := mustMarshal(t, child)
	childDigest, err := b.PushManifestBytes(ctx, repo, "", childRaw)
	if err != nil {
		t.Fatalf("PushManifestBytes child: %v", err)
	}
	referrersTag := "sha256-" + strings.TrimPrefix(manifestDigest, "sha256:")
	indexRaw := []byte(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[{"mediaType":"application/vnd.oci.image.manifest.v1+json","size":` + strconv.Itoa(len(childRaw)) + `,"digest":"` + childDigest + `","artifactType":"application/vnd.dev.sigstore.bundle.v0.3+json"}]}`)
	if _, err := b.PushManifestBytes(ctx, repo, referrersTag, indexRaw); err != nil {
		t.Fatalf("PushManifestBytes referrers index: %v", err)
	}
	both, ok, err := b.FindSignature(ctx, repo, manifestDigest)
	if err != nil || !ok || len(both) != 2 {
		t.Fatalf("FindSignature both shapes: ok=%v len=%d err=%v", ok, len(both), err)
	}
	have := map[string]bool{}
	for _, cand := range both {
		have[string(cand)] = true
	}
	if !have[string(sig)] || !have[string(bundle)] {
		t.Fatalf("FindSignature missing a candidate: %d bundles", len(both))
	}

	// SBOM, provenance, and scan attachments under the convention tags.
	hexDigest := strings.TrimPrefix(manifestDigest, "sha256:")
	statement := []byte(`{"_type":"https://in-toto.io/Statement/v1","subject":[{"name":"conf-agent","digest":{"sha256":"` + hexDigest + `"}}],"predicateType":"https://slsa.dev/provenance/v1","predicate":{}}`)
	provEnv := []byte(`{"payloadType":"application/vnd.in-toto+json","payload":"` + base64.StdEncoding.EncodeToString(statement) + `","signatures":[{"sig":"AA=="}]}`)
	attPayloads := map[string]struct {
		suffix    string
		mediaType string
		content   []byte
		wantKind  string
	}{
		"sbom":       {".sbom", "application/spdx+json", []byte(`{"spdxVersion":"SPDX-2.3","name":"conf-agent"}`), AttachmentSBOM},
		"provenance": {".att", "application/vnd.in-toto+json", provEnv, AttachmentProvenance},
		"scan":       {".scan", "application/vnd.weftplane.trivy-report.v1+json", []byte(`{"Results":[{"Target":"conf-agent","Vulnerabilities":[{"Severity":"HIGH"}]}]}`), AttachmentScan},
	}
	for name, att := range attPayloads {
		blobDigest, err := b.PushBlob(ctx, repo, att.content)
		if err != nil {
			t.Fatalf("PushBlob %s: %v", name, err)
		}
		attMf := &spec.OCIManifest{
			SchemaVersion: 2,
			Config:        spec.OCIDescriptor{MediaType: "application/vnd.oci.empty.v1+json", Digest: emptyDigest, Size: int64(len(emptyConfig))},
			Layers:        []spec.OCIDescriptor{{MediaType: att.mediaType, Digest: blobDigest, Size: int64(len(att.content))}},
		}
		if _, err := b.PushManifest(ctx, repo, "sha256-"+hexDigest+att.suffix, attMf); err != nil {
			t.Fatalf("PushManifest %s attachment: %v", name, err)
		}
	}
	finder, ok := b.(AttachmentFinder)
	if !ok {
		t.Fatal("backend does not implement AttachmentFinder")
	}
	atts, err := finder.FindAttachments(ctx, repo, manifestDigest)
	if err != nil {
		t.Fatalf("FindAttachments: %v", err)
	}
	gotKinds := map[string]Attachment{}
	for _, a := range atts {
		if a.Kind == AttachmentSBOM || a.Kind == AttachmentProvenance || a.Kind == AttachmentScan {
			gotKinds[a.Kind] = a
		}
	}
	for name, att := range attPayloads {
		a, ok := gotKinds[att.wantKind]
		if !ok {
			t.Fatalf("FindAttachments missing %s attachment (got %d)", name, len(atts))
		}
		if string(a.Content) != string(att.content) {
			t.Fatalf("%s attachment content mismatch", name)
		}
		if a.Digest != spec.SHA256Hex(att.content) {
			t.Fatalf("%s attachment digest = %s", name, a.Digest)
		}
	}
}

func mustMarshal(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestMemoryConformance(t *testing.T) {
	runConformance(t, NewMemory(), "acme-corp")
}

// TestDistributionConformance runs the real adapter against a live
// distribution registry when REGISTRY_TEST_DISTRIBUTION is set (T0
// dev-only-not-a-secret: no credentials). Skipped otherwise so `go test`
// stays standalone.
func TestDistributionConformance(t *testing.T) {
	base := os.Getenv("REGISTRY_TEST_DISTRIBUTION")
	if base == "" {
		t.Skip("REGISTRY_TEST_DISTRIBUTION not set; skipping live conformance")
	}
	runConformance(t, NewDistribution(base, "", ""), "acme-corp")
}

// TestGHCRConformance runs the live GHCR matrix when REGISTRY_TEST_GHCR=1.
// Required: REGISTRY_TEST_GHCR_USERNAME, REGISTRY_TEST_GHCR_PASSWORD,
// REGISTRY_TEST_GHCR_NAMESPACE (lowercase); optional REGISTRY_TEST_GHCR_URL.
func TestGHCRConformance(t *testing.T) {
	if os.Getenv("REGISTRY_TEST_GHCR") != "1" {
		t.Skip("REGISTRY_TEST_GHCR not set; skipping live GHCR conformance")
	}
	base := os.Getenv("REGISTRY_TEST_GHCR_URL")
	ns := os.Getenv("REGISTRY_TEST_GHCR_NAMESPACE")
	user := os.Getenv("REGISTRY_TEST_GHCR_USERNAME")
	pass := os.Getenv("REGISTRY_TEST_GHCR_PASSWORD")
	if ns == "" {
		t.Fatal("REGISTRY_TEST_GHCR_NAMESPACE is required")
	}
	runConformance(t, NewGHCR(base, user, pass), ns)
}

// TestHarborConformance runs the live Harbor matrix when
// REGISTRY_TEST_HARBOR_URL is set. REGISTRY_TEST_HARBOR_NAMESPACE must name
// an existing Harbor project; optional USERNAME/PASSWORD.
func TestHarborConformance(t *testing.T) {
	base := os.Getenv("REGISTRY_TEST_HARBOR_URL")
	if base == "" {
		t.Skip("REGISTRY_TEST_HARBOR_URL not set; skipping live Harbor conformance")
	}
	ns := os.Getenv("REGISTRY_TEST_HARBOR_NAMESPACE")
	if ns == "" {
		t.Fatal("REGISTRY_TEST_HARBOR_NAMESPACE is required")
	}
	runConformance(t, NewHarbor(base, os.Getenv("REGISTRY_TEST_HARBOR_USERNAME"), os.Getenv("REGISTRY_TEST_HARBOR_PASSWORD")), ns)
}

// TestECRConformance runs the live ECR matrix when REGISTRY_TEST_ECR_URL is
// set. Requires REGISTRY_TEST_ECR_REGION, REGISTRY_TEST_ECR_NAMESPACE, and
// either SigV4 credentials (ACCESS_KEY_ID/SECRET_ACCESS_KEY) or a pre-minted
// USERNAME/PASSWORD token.
func TestECRConformance(t *testing.T) {
	base := os.Getenv("REGISTRY_TEST_ECR_URL")
	if base == "" {
		t.Skip("REGISTRY_TEST_ECR_URL not set; skipping live ECR conformance")
	}
	ns := os.Getenv("REGISTRY_TEST_ECR_NAMESPACE")
	if ns == "" {
		t.Fatal("REGISTRY_TEST_ECR_NAMESPACE is required")
	}
	var b *ECR
	access := os.Getenv("REGISTRY_TEST_ECR_ACCESS_KEY_ID")
	secret := os.Getenv("REGISTRY_TEST_ECR_SECRET_ACCESS_KEY")
	if access != "" || secret != "" {
		region := os.Getenv("REGISTRY_TEST_ECR_REGION")
		if region == "" {
			t.Fatal("REGISTRY_TEST_ECR_REGION is required with SigV4 credentials")
		}
		b = NewECR(base, region, access, secret, os.Getenv("REGISTRY_TEST_ECR_SESSION_TOKEN"))
	} else {
		b = NewECRWithToken(base, os.Getenv("REGISTRY_TEST_ECR_USERNAME"), os.Getenv("REGISTRY_TEST_ECR_PASSWORD"))
	}
	runConformance(t, b, ns)
}

// TestLocalStackECRConformance runs the ECR adapter against LocalStack when
// REGISTRY_TEST_LOCALSTACK_ECR_URL is set (defaults: region us-east-1,
// test/test credentials, token endpoint REGISTRY_TEST_LOCALSTACK_ECR_TOKEN_ENDPOINT
// or http://localhost:4566/).
func TestLocalStackECRConformance(t *testing.T) {
	base := os.Getenv("REGISTRY_TEST_LOCALSTACK_ECR_URL")
	if base == "" {
		t.Skip("REGISTRY_TEST_LOCALSTACK_ECR_URL not set; skipping LocalStack ECR conformance")
	}
	ns := os.Getenv("REGISTRY_TEST_LOCALSTACK_ECR_NAMESPACE")
	if ns == "" {
		ns = "acme-corp"
	}
	region := os.Getenv("REGISTRY_TEST_LOCALSTACK_ECR_REGION")
	if region == "" {
		region = "us-east-1"
	}
	access := os.Getenv("REGISTRY_TEST_LOCALSTACK_ECR_ACCESS_KEY_ID")
	if access == "" {
		access = "test"
	}
	secret := os.Getenv("REGISTRY_TEST_LOCALSTACK_ECR_SECRET_ACCESS_KEY")
	if secret == "" {
		secret = "test"
	}
	b := NewECR(base, region, access, secret, "")
	if ep := os.Getenv("REGISTRY_TEST_LOCALSTACK_ECR_TOKEN_ENDPOINT"); ep != "" {
		b.TokenEndpoint = ep
	} else {
		b.TokenEndpoint = "http://localhost:4566/"
	}
	runConformance(t, b, ns)
}

func TestRepoPathTraversalRejected(t *testing.T) {
	for _, ns := range []string{"..", "a/b", "a\\b"} {
		if _, err := RepoPath(ns, spec.TypeAgent, "name"); err == nil {
			t.Errorf("RepoPath(%q) accepted", ns)
		}
	}
	if _, err := RepoPath("acme", spec.TypeAgent, "OK"); err == nil {
		t.Error("uppercase name accepted")
	}
}
