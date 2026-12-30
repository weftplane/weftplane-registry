package oci

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/weftplane/weftplane-registry/internal/spec"
)

// Distribution is the OCI 1.1 HTTP adapter (§3.2). It speaks the
// distribution/v2 protocol including the WWW-Authenticate bearer challenge
// flow, so it serves both the `distribution` backend (T0) and GHCR
// (token realm); Harbor/ECR quirks get their own adapters (B1).
type Distribution struct {
	BaseURL  string // e.g. http://localhost:5000 or https://ghcr.io
	Username string
	Password string // dev-only-not-a-secret in dev values; secret ref in chart

	Client *http.Client

	mu     sync.Mutex
	tokens map[string]string // scope -> bearer token
}

// NewDistribution returns an adapter with sane defaults.
func NewDistribution(baseURL, username, password string) *Distribution {
	return &Distribution{
		BaseURL:  strings.TrimSuffix(baseURL, "/"),
		Username: username,
		Password: password,
		Client:   &http.Client{Timeout: 30 * time.Second},
		tokens:   map[string]string{},
	}
}

// ExternalHost returns the host[:port] of the registry endpoint — the name
// consumer-facing repo references resolve against (S2 H-1).
func (d *Distribution) ExternalHost() string {
	u, err := url.Parse(d.BaseURL)
	if err != nil {
		return ""
	}
	return u.Host
}

func (d *Distribution) do(ctx context.Context, method, path string, headers map[string]string, body []byte, scope string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, d.BaseURL+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	if d.Username != "" && d.Password != "" {
		req.SetBasicAuth(d.Username, d.Password)
	}
	if scope != "" {
		d.mu.Lock()
		tok, ok := d.tokens[scope]
		d.mu.Unlock()
		if ok {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
	}
	resp, err := d.Client.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusUnauthorized && scope != "" {
		if err := d.authenticate(resp, scope); err != nil {
			resp.Body.Close()
			return nil, err
		}
		d.mu.Lock()
		tok := d.tokens[scope]
		d.mu.Unlock()
		req.Header.Set("Authorization", "Bearer "+tok)
		resp.Body.Close()
		resp, err = d.Client.Do(req)
		if err != nil {
			return nil, err
		}
	}
	return resp, nil
}

// authenticate performs the bearer challenge flow from a 401's
// WWW-Authenticate header (OCI distribution spec; GHCR uses this for PATs).
func (d *Distribution) authenticate(resp *http.Response, scope string) error {
	challenge := resp.Header.Get("WWW-Authenticate")
	if !strings.HasPrefix(challenge, "Bearer ") {
		return fmt.Errorf("backend auth challenge unsupported: %q", challenge)
	}
	var realm, service, challengeScope string
	for _, part := range strings.Split(strings.TrimPrefix(challenge, "Bearer "), ",") {
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok {
			continue
		}
		v = strings.Trim(v, `"`)
		switch k {
		case "realm":
			realm = v
		case "service":
			service = v
		case "scope":
			challengeScope = v
		}
	}
	if realm == "" {
		return errors.New("bearer challenge without realm")
	}
	if challengeScope == "" {
		challengeScope = scope
	}
	u, err := url.Parse(realm)
	if err != nil {
		return err
	}
	q := u.Query()
	if service != "" {
		q.Set("service", service)
	}
	q.Set("scope", challengeScope)
	if d.Username != "" {
		q.Set("account", d.Username)
	}
	u.RawQuery = q.Encode()
	req, err := http.NewRequestWithContext(resp.Request.Context(), http.MethodGet, u.String(), nil)
	if err != nil {
		return err
	}
	if d.Username != "" && d.Password != "" {
		req.SetBasicAuth(d.Username, d.Password)
	}
	tokenResp, err := d.Client.Do(req)
	if err != nil {
		return err
	}
	defer tokenResp.Body.Close()
	if tokenResp.StatusCode != http.StatusOK {
		return fmt.Errorf("token endpoint returned %d", tokenResp.StatusCode)
	}
	var payload struct {
		Token       string `json:"token"`
		AccessToken string `json:"access_token"`
	}
	if err := json.NewDecoder(tokenResp.Body).Decode(&payload); err != nil {
		return err
	}
	tok := payload.Token
	if tok == "" {
		tok = payload.AccessToken
	}
	if tok == "" {
		return errors.New("token endpoint returned no token")
	}
	d.mu.Lock()
	d.tokens[scope] = tok
	d.mu.Unlock()
	return nil
}

// urlPath escapes each repo/tag segment so a bug upstream cannot traverse
// (§7.3 defense in depth).
func urlPath(parts ...string) string {
	escaped := make([]string, len(parts))
	for i, p := range parts {
		escaped[i] = url.PathEscape(p)
	}
	return strings.Join(escaped, "/")
}

// manifestAccept is the manifest negotiation set: image manifests (the
// artifact shape, §3.4) plus indexes/lists (the cosign attachment shapes —
// the referrers index at sha256-<hex> and its children).
var manifestAccept = strings.Join([]string{
	spec.MediaTypeManifest,
	"application/vnd.docker.distribution.manifest.v2+json",
	"application/vnd.oci.image.index.v1+json",
	"application/vnd.docker.distribution.manifest.list.v2+json",
}, ", ")

// manifestContentType sniffs the media type of raw manifest bytes: an
// explicit mediaType field wins, else a manifests array means an OCI index,
// else the artifact image manifest.
func manifestContentType(raw []byte) string {
	var probe struct {
		MediaType string          `json:"mediaType"`
		Manifests json.RawMessage `json:"manifests"`
	}
	if json.Unmarshal(raw, &probe) == nil {
		switch {
		case probe.MediaType != "":
			return probe.MediaType
		case len(probe.Manifests) > 0:
			return "application/vnd.oci.image.index.v1+json"
		}
	}
	return spec.MediaTypeManifest
}

// pullRaw fetches a manifest by digest or tag with full negotiation,
// verifies the body against the expected digest (verify-before-trust,
// §7.4), and returns the raw bytes with the served Content-Type.
func (d *Distribution) pullRaw(ctx context.Context, repo, ref string) (raw []byte, contentType, digest string, err error) {
	resp, err := d.do(ctx, http.MethodGet, "/v2/"+urlPath(repo)+"/manifests/"+urlPath(ref), map[string]string{
		"Accept": manifestAccept,
	}, nil, repoScope(repo, "pull"))
	if err != nil {
		return nil, "", "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil, "", "", ErrNotFound
	}
	if resp.StatusCode != http.StatusOK {
		return nil, "", "", fmt.Errorf("manifest pull returned %d", resp.StatusCode)
	}
	raw, err = io.ReadAll(resp.Body)
	if err != nil {
		return nil, "", "", err
	}
	// The body is authoritative: the header can lie and a digest ref must
	// never round-trip to different bytes (verify-before-trust, §7.4).
	sum := sha256.Sum256(raw)
	actual := "sha256:" + hex.EncodeToString(sum[:])
	if header := resp.Header.Get("Docker-Content-Digest"); header != "" && header != actual {
		return nil, "", "", &DigestMismatchError{Kind: "manifest", Repo: repo, Expected: header, Actual: actual}
	}
	if spec.ValidateDigest(ref) == nil && ref != actual {
		return nil, "", "", &DigestMismatchError{Kind: "manifest", Repo: repo, Expected: ref, Actual: actual}
	}
	ct, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil || ct == "" {
		ct = manifestContentType(raw)
	}
	return raw, ct, actual, nil
}

func (d *Distribution) Ping(ctx context.Context) error {
	resp, err := d.do(ctx, http.MethodGet, "/v2/", nil, nil, "")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 500 {
		return fmt.Errorf("backend ping returned %d", resp.StatusCode)
	}
	return nil
}

func (d *Distribution) RepoExists(ctx context.Context, repo string) (bool, error) {
	resp, err := d.do(ctx, http.MethodGet, "/v2/"+urlPath(repo)+"/tags/list?n=1", nil, nil, repoScope(repo, "pull"))
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
		return true, nil
	case http.StatusNotFound:
		return false, nil
	default:
		return false, fmt.Errorf("tags/list returned %d", resp.StatusCode)
	}
}

func (d *Distribution) PushBlob(ctx context.Context, repo string, content []byte) (string, error) {
	sum := sha256.Sum256(content)
	digest := "sha256:" + hex.EncodeToString(sum[:])
	exists, err := d.BlobExists(ctx, repo, digest)
	if err != nil {
		return "", err
	}
	if exists {
		return digest, nil
	}
	resp, err := d.do(ctx, http.MethodPost, "/v2/"+urlPath(repo)+"/blobs/uploads/", nil, nil, repoScope(repo, "push,pull"))
	if err != nil {
		return "", err
	}
	if resp.StatusCode != http.StatusAccepted {
		resp.Body.Close()
		return "", fmt.Errorf("blob upload init returned %d", resp.StatusCode)
	}
	location := resp.Header.Get("Location")
	resp.Body.Close()
	if location == "" {
		return "", errors.New("blob upload init without Location")
	}
	loc, err := url.Parse(location)
	if err != nil {
		return "", err
	}
	base, err := url.Parse(d.BaseURL)
	if err != nil {
		return "", err
	}
	uploadURL := base.ResolveReference(loc)
	if err != nil {
		return "", err
	}
	q := uploadURL.Query()
	q.Set("digest", digest)
	uploadURL.RawQuery = q.Encode()
	put, err := http.NewRequestWithContext(ctx, http.MethodPut, uploadURL.String(), bytes.NewReader(content))
	if err != nil {
		return "", err
	}
	put.Header.Set("Content-Type", "application/octet-stream")
	put.Header.Set("Content-Length", fmt.Sprintf("%d", len(content)))
	// Only same-host HTTPS uploads keep registry auth; a cross-host or
	// plain-HTTP downgrade Location must never receive the registry credential.
	if strings.EqualFold(base.Scheme, "https") && strings.EqualFold(uploadURL.Scheme, "https") &&
		strings.EqualFold(uploadURL.Host, base.Host) {
		d.mu.Lock()
		tok, haveTok := d.tokens[repoScope(repo, "push,pull")]
		d.mu.Unlock()
		switch {
		case haveTok:
			put.Header.Set("Authorization", "Bearer "+tok)
		case d.Username != "" && d.Password != "":
			put.SetBasicAuth(d.Username, d.Password)
		}
	}
	putResp, err := d.Client.Do(put)
	if err != nil {
		return "", err
	}
	defer putResp.Body.Close()
	if putResp.StatusCode != http.StatusCreated {
		return "", fmt.Errorf("blob upload returned %d", putResp.StatusCode)
	}
	return digest, nil
}

func (d *Distribution) PushManifest(ctx context.Context, repo, tag string, mf *spec.OCIManifest) (string, error) {
	raw, err := json.Marshal(mf)
	if err != nil {
		return "", err
	}
	return d.PushManifestBytes(ctx, repo, tag, raw)
}

func (d *Distribution) PushManifestBytes(ctx context.Context, repo, tag string, raw []byte) (string, error) {
	sum := sha256.Sum256(raw)
	digest := "sha256:" + hex.EncodeToString(sum[:])
	ref := digest
	if tag != "" {
		if !isSignatureTag(tag) {
			if err := spec.ValidateTag(tag); err != nil {
				return "", err
			}
		}
		// Version tags are immutable (§3.6): reject re-push of an existing
		// version tag pointing elsewhere, even where the backend lacks an
		// immutability rule.
		if strings.HasPrefix(tag, "v") {
			if existing, err := d.ResolveTag(ctx, repo, tag); err == nil && existing != digest {
				return "", fmt.Errorf("version tag %s already points at %s and is immutable", tag, existing)
			}
		}
		ref = tag
	}
	resp, err := d.do(ctx, http.MethodPut, "/v2/"+urlPath(repo)+"/manifests/"+urlPath(ref), map[string]string{
		"Content-Type": manifestContentType(raw),
	}, raw, repoScope(repo, "push,pull"))
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return "", fmt.Errorf("manifest push returned %d: %s", resp.StatusCode, body)
	}
	return digest, nil
}

// Retag points tag at the manifest stored at ref, re-serving the exact
// bytes fetched for ref so the tag digest equals the catalog digest (the
// commit path must never re-serialize a parsed manifest — field order and
// whitespace changes would detach the tag from the reported digest).
func (d *Distribution) Retag(ctx context.Context, repo, tag, ref string) (string, error) {
	if !isSignatureTag(tag) {
		if err := spec.ValidateTag(tag); err != nil {
			return "", err
		}
	}
	if strings.HasPrefix(tag, "v") {
		if existing, err := d.ResolveTag(ctx, repo, tag); err == nil && existing != ref {
			return "", fmt.Errorf("version tag %s already points at %s and is immutable", tag, existing)
		}
	}
	raw, contentType, _, err := d.pullRaw(ctx, repo, ref)
	if err != nil {
		return "", err
	}
	resp, err := d.do(ctx, http.MethodPut, "/v2/"+urlPath(repo)+"/manifests/"+urlPath(tag), map[string]string{
		"Content-Type": contentType,
	}, raw, repoScope(repo, "push,pull"))
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return "", fmt.Errorf("manifest push returned %d: %s", resp.StatusCode, body)
	}
	return ref, nil
}

func (d *Distribution) PullManifest(ctx context.Context, repo, ref string) (*spec.OCIManifest, string, error) {
	raw, _, actual, err := d.pullRaw(ctx, repo, ref)
	if err != nil {
		return nil, "", err
	}
	var mf spec.OCIManifest
	if err := json.Unmarshal(raw, &mf); err != nil {
		return nil, "", err
	}
	return &mf, actual, nil
}

func (d *Distribution) PullBlob(ctx context.Context, repo, digest string) ([]byte, error) {
	if err := spec.ValidateDigest(digest); err != nil {
		return nil, err
	}
	resp, err := d.do(ctx, http.MethodGet, "/v2/"+urlPath(repo)+"/blobs/"+urlPath(digest), nil, nil, repoScope(repo, "pull"))
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil, ErrNotFound
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("blob pull returned %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	// Verify at the transport boundary: a tampered backend fails here.
	if actual := spec.SHA256Hex(raw); actual != digest {
		return nil, &DigestMismatchError{Kind: "blob", Repo: repo, Expected: digest, Actual: actual}
	}
	return raw, nil
}

func (d *Distribution) BlobExists(ctx context.Context, repo, digest string) (bool, error) {
	resp, err := d.do(ctx, http.MethodHead, "/v2/"+urlPath(repo)+"/blobs/"+urlPath(digest), nil, nil, repoScope(repo, "pull"))
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
		return true, nil
	case http.StatusNotFound:
		return false, nil
	default:
		return false, fmt.Errorf("blob HEAD returned %d", resp.StatusCode)
	}
}

func (d *Distribution) ResolveTag(ctx context.Context, repo, tag string) (string, error) {
	if err := spec.ValidateTag(tag); err != nil {
		return "", err
	}
	_, digest, err := d.PullManifest(ctx, repo, tag)
	return digest, err
}

// DeleteTag is unsupported on `distribution` (its API deletes manifests,
// not tags) — a documented quirk in the compatibility matrix; Harbor
// implements tag deletion via its API, ECR fails closed with ErrUnsupported.
func (d *Distribution) DeleteTag(_ context.Context, _, _ string) error {
	return ErrUnsupported
}

// FindSignature resolves the cosign attachment conventions (F-H): the
// legacy tag sha256-<hex>.sig (image manifest; layers are bundle JSON) and
// the cosign 3.x shape — an OCI index at sha256-<hex> whose child manifests
// carry the payload layers. Every located layer blob is returned as an
// independent bundle candidate; found=false is the honest "no signature
// attachment" fact.
func (d *Distribution) FindSignature(ctx context.Context, repo, manifestDigest string) ([][]byte, bool, error) {
	if !strings.HasPrefix(manifestDigest, "sha256:") {
		return nil, false, errors.New("manifest digest must be sha256")
	}
	hexDigest := strings.TrimPrefix(manifestDigest, "sha256:")
	var bundles [][]byte
	for _, tag := range []string{"sha256-" + hexDigest + ".sig", "sha256-" + hexDigest} {
		got, err := d.attachmentLayers(ctx, repo, tag)
		if err != nil {
			return nil, false, err
		}
		bundles = append(bundles, got...)
	}
	return bundles, len(bundles) > 0, nil
}

// attachmentLayers pulls one attachment tag and returns its layer blobs. A
// plain image manifest contributes its layers; an OCI index pulls each
// child manifest by digest and contributes the child's layers
// (content-addressed trust at every hop). A missing tag contributes
// nothing.
func (d *Distribution) attachmentLayers(ctx context.Context, repo, tag string) ([][]byte, error) {
	raw, _, _, err := d.pullRaw(ctx, repo, tag)
	if errors.Is(err, ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var probe struct {
		Manifests []struct {
			MediaType    string `json:"mediaType"`
			Digest       string `json:"digest"`
			Size         int64  `json:"size"`
			ArtifactType string `json:"artifactType"`
		} `json:"manifests"`
		Layers []spec.OCIDescriptor `json:"layers"`
	}
	if err := json.Unmarshal(raw, &probe); err != nil {
		return nil, err
	}
	layerRefs := probe.Layers
	if len(probe.Manifests) > 0 {
		layerRefs = nil
		seen := map[string]bool{}
		for _, child := range probe.Manifests {
			if len(seen) >= maxAttachmentReferrers {
				break
			}
			if child.Digest == "" || seen[child.Digest] {
				continue
			}
			seen[child.Digest] = true
			// The bare sha256-<hex> index also carries SBOM/provenance/scan
			// referrers; only signature artifacts are candidates here.
			if attachmentKind(child.ArtifactType) != "" {
				continue
			}
			cmf, _, err := d.PullManifest(ctx, repo, child.Digest)
			if errors.Is(err, ErrNotFound) {
				continue
			}
			if err != nil {
				return nil, err
			}
			layerRefs = append(layerRefs, cmf.Layers...)
			if len(layerRefs) > maxAttachmentReferrers {
				layerRefs = layerRefs[:maxAttachmentReferrers]
			}
		}
	}
	var out [][]byte
	for _, l := range layerRefs {
		if len(out) >= maxAttachmentReferrers {
			break
		}
		b, err := d.PullBlob(ctx, repo, l.Digest)
		if errors.Is(err, ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, nil
}

// repoScope builds the bearer token scope string.
func repoScope(repo, actions string) string {
	return "repository:" + repo + ":" + actions
}

// FindAttachments discovers SBOM, provenance, and scan attachments by
// convention: sha256-<hex>.sbom, sha256-<hex>.att, sha256-<hex>.scan, and
// the referrers index at sha256-<hex> (child manifests carrying artifactType
// or inline layers classified by payload media type/content).
func (d *Distribution) FindAttachments(ctx context.Context, repo, manifestDigest string) ([]Attachment, error) {
	if !strings.HasPrefix(manifestDigest, "sha256:") {
		return nil, errors.New("manifest digest must be sha256")
	}
	hexDigest := strings.TrimPrefix(manifestDigest, "sha256:")
	var out []Attachment
	walk := &attachmentWalk{visited: map[string]bool{}}
	for _, spec := range []struct{ suffix, hint string }{
		{".sbom", AttachmentSBOM},
		{".att", AttachmentProvenance},
		{".scan", AttachmentScan},
		{"", ""},
	} {
		if walk.total >= maxAttachmentReferrers {
			break
		}
		got, err := d.collectAttachments(ctx, repo, "sha256-"+hexDigest+spec.suffix, spec.hint, 0, walk)
		if err != nil {
			return nil, err
		}
		out = append(out, got...)
	}
	return out, nil
}

func (d *Distribution) collectAttachments(ctx context.Context, repo, ref, hint string, depth int, walk *attachmentWalk) ([]Attachment, error) {
	if depth >= maxAttachmentReferrerDepth || walk.total >= maxAttachmentReferrers || walk.visited[ref] {
		return nil, nil
	}
	walk.visited[ref] = true
	walk.total++
	raw, _, digest, err := d.pullRaw(ctx, repo, ref)
	if errors.Is(err, ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if digest != "" && digest != ref {
		if walk.visited[digest] {
			return nil, nil
		}
		walk.visited[digest] = true
	}
	var probe struct {
		ArtifactType string             `json:"artifactType"`
		Config       spec.OCIDescriptor `json:"config"`
		Manifests    []struct {
			MediaType    string `json:"mediaType"`
			Digest       string `json:"digest"`
			ArtifactType string `json:"artifactType"`
		} `json:"manifests"`
		Layers []spec.OCIDescriptor `json:"layers"`
	}
	if err := json.Unmarshal(raw, &probe); err != nil {
		return nil, err
	}
	if len(probe.Manifests) > 0 {
		var out []Attachment
		for _, child := range probe.Manifests {
			if walk.total >= maxAttachmentReferrers {
				break
			}
			if child.Digest == "" || walk.visited[child.Digest] {
				continue
			}
			childHint := hint
			if k := attachmentKind(child.ArtifactType + " " + child.MediaType); k != "" {
				childHint = k
			}
			got, err := d.collectAttachments(ctx, repo, child.Digest, childHint, depth+1, walk)
			if errors.Is(err, ErrNotFound) {
				continue
			}
			if err != nil {
				return nil, err
			}
			out = append(out, got...)
		}
		return out, nil
	}
	var out []Attachment
	for _, l := range probe.Layers {
		if walk.total >= maxAttachmentReferrers {
			break
		}
		b, err := d.PullBlob(ctx, repo, l.Digest)
		if errors.Is(err, ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		walk.total++
		kind := classifyAttachmentContent(b)
		if kind == "" {
			kind = hint
		}
		if kind == "" {
			kind = attachmentKind(probe.ArtifactType + " " + probe.Config.MediaType + " " + l.MediaType)
		}
		if kind == "" {
			continue
		}
		digest := l.Digest
		if digest == "" {
			digest = spec.SHA256Hex(b)
		}
		out = append(out, Attachment{Kind: kind, Digest: digest, MediaType: l.MediaType, Content: b})
	}
	return out, nil
}

func attachmentKind(hint string) string {
	h := strings.ToLower(hint)
	switch {
	case strings.Contains(h, "sigstore") || strings.Contains(h, "simplesigning"):
		return ""
	case strings.Contains(h, "spdx") || strings.Contains(h, "cyclonedx") || strings.Contains(h, "sbom"):
		return AttachmentSBOM
	case strings.Contains(h, "in-toto") || strings.Contains(h, "slsa") || strings.Contains(h, "provenance") || strings.Contains(h, "attestation"):
		return AttachmentProvenance
	case strings.Contains(h, "trivy") || strings.Contains(h, "scan"):
		return AttachmentScan
	}
	return ""
}

func classifyAttachmentContent(b []byte) string {
	trimmed := bytes.TrimSpace(b)
	if len(trimmed) == 0 {
		return ""
	}
	var probe struct {
		PayloadType  string `json:"payloadType"`
		DSSEEnvelope *struct {
			PayloadType string `json:"payloadType"`
		} `json:"dsseEnvelope"`
		SPDXVersion   string          `json:"spdxVersion"`
		BomFormat     string          `json:"bomFormat"`
		PredicateType string          `json:"predicateType"`
		ArtifactName  string          `json:"ArtifactName"`
		Results       json.RawMessage `json:"Results"`
		ScannedAt     string          `json:"scanned_at"`
	}
	if json.Unmarshal(trimmed, &probe) != nil {
		return ""
	}
	pt := probe.PayloadType
	if probe.DSSEEnvelope != nil && probe.DSSEEnvelope.PayloadType != "" {
		pt = probe.DSSEEnvelope.PayloadType
	}
	if pt != "" {
		lp := strings.ToLower(pt)
		if strings.Contains(lp, "simplesigning") || strings.Contains(lp, "simple signing") {
			return ""
		}
		if strings.Contains(lp, "in-toto") {
			return AttachmentProvenance
		}
	}
	if strings.Contains(probe.PredicateType, "slsa") {
		return AttachmentProvenance
	}
	if probe.SPDXVersion != "" || probe.BomFormat != "" {
		return AttachmentSBOM
	}
	if probe.ArtifactName != "" || len(probe.Results) > 0 || probe.ScannedAt != "" {
		return AttachmentScan
	}
	return ""
}

var sigTagRe = regexp.MustCompile(`^sha256-[0-9a-f]{64}(\.(sig|sbom|att|scan))?$`)

// isSignatureTag reports whether a tag is a backend attachment tag — the
// legacy sha256-<hex>.sig, the cosign 3.x referrers tag sha256-<hex>, and
// the SBOM/provenance/scan convention tags. These are pushed by publishers
// or hook workers directly against the backend, not via the Registry's
// adapter, so they bypass C3 tag rules (a version tag is always v-prefixed
// and can never collide with this shape).
func isSignatureTag(tag string) bool { return sigTagRe.MatchString(tag) }
