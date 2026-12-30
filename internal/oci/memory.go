package oci

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"

	"github.com/weftplane/weftplane-registry/internal/spec"
)

// Memory is an in-process backend for tests and as the reference behavior
// every adapter must match in the conformance suite.
type Memory struct {
	mu          sync.Mutex
	available   bool
	blobs       map[string]map[string][]byte       // repo -> digest -> content
	manifests   map[string]map[string][]byte       // repo -> digest -> raw manifest
	tags        map[string]map[string]string       // repo -> tag -> digest
	signatures  map[string]map[string][]byte       // repo -> manifest digest -> bundle
	attachments map[string]map[string][]Attachment // repo -> manifest digest -> attachments
}

// NewMemory returns an available, empty backend.
func NewMemory() *Memory {
	return &Memory{
		available:   true,
		blobs:       map[string]map[string][]byte{},
		manifests:   map[string]map[string][]byte{},
		tags:        map[string]map[string]string{},
		signatures:  map[string]map[string][]byte{},
		attachments: map[string]map[string][]Attachment{},
	}
}

// ExternalHost is a fixed test host: the memory backend has no real
// endpoint of its own (S2 H-1).
func (m *Memory) ExternalHost() string { return "localhost:5000" }

// SetAvailable flips the health probe (degraded-mode tests).
func (m *Memory) SetAvailable(up bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.available = up
}

// PushSignature registers a cosign attachment (test helper; real backends
// find it via the sha256-<hex>.sig tag convention).
func (m *Memory) PushSignature(repo, manifestDigest string, bundle []byte) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.signatures[repo] == nil {
		m.signatures[repo] = map[string][]byte{}
	}
	m.signatures[repo][manifestDigest] = bundle
}

// PushAttachment registers a verification attachment (test helper).
func (m *Memory) PushAttachment(repo, manifestDigest string, a Attachment) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if a.Digest == "" {
		a.Digest = spec.SHA256Hex(a.Content)
	}
	a.Content = append([]byte(nil), a.Content...)
	if m.attachments[repo] == nil {
		m.attachments[repo] = map[string][]Attachment{}
	}
	m.attachments[repo][manifestDigest] = append(m.attachments[repo][manifestDigest], a)
}

// PushSBOM registers an SBOM attachment.
func (m *Memory) PushSBOM(repo, manifestDigest, mediaType string, content []byte) {
	m.PushAttachment(repo, manifestDigest, Attachment{Kind: AttachmentSBOM, MediaType: mediaType, Content: content})
}

// PushProvenance registers a provenance attachment.
func (m *Memory) PushProvenance(repo, manifestDigest, mediaType string, content []byte) {
	m.PushAttachment(repo, manifestDigest, Attachment{Kind: AttachmentProvenance, MediaType: mediaType, Content: content})
}

// PushScanReport registers a Trivy scan attachment.
func (m *Memory) PushScanReport(repo, manifestDigest string, summary []byte) {
	m.PushAttachment(repo, manifestDigest, Attachment{Kind: AttachmentScan, MediaType: "application/vnd.weftplane.trivy-report.v1+json", Content: summary})
}

// FindAttachments returns attachments registered for a manifest plus those
// stored under the attachment tag/referrers conventions (mirrors the
// Distribution adapter).
func (m *Memory) FindAttachments(_ context.Context, repo, manifestDigest string) ([]Attachment, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []Attachment
	for _, a := range m.attachments[repo][manifestDigest] {
		a.Content = append([]byte(nil), a.Content...)
		out = append(out, a)
	}
	if !strings.HasPrefix(manifestDigest, "sha256:") {
		return out, nil
	}
	hexDigest := strings.TrimPrefix(manifestDigest, "sha256:")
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
		out = append(out, m.collectAttachmentsLocked(repo, "sha256-"+hexDigest+spec.suffix, spec.hint, 0, walk)...)
	}
	return out, nil
}

func (m *Memory) collectAttachmentsLocked(repo, tag, hint string, depth int, walk *attachmentWalk) []Attachment {
	if depth >= maxAttachmentReferrerDepth || walk.total >= maxAttachmentReferrers || walk.visited[tag] {
		return nil
	}
	d, ok := m.tags[repo][tag]
	if !ok {
		return nil
	}
	walk.visited[tag] = true
	return m.collectManifestAttachmentsLocked(repo, d, m.manifests[repo][d], hint, depth, walk)
}

func (m *Memory) collectManifestAttachmentsLocked(repo, ref string, raw []byte, hint string, depth int, walk *attachmentWalk) []Attachment {
	if depth >= maxAttachmentReferrerDepth || walk.total >= maxAttachmentReferrers || walk.visited[ref] {
		return nil
	}
	if len(raw) == 0 {
		return nil
	}
	walk.visited[ref] = true
	walk.total++
	var probe struct {
		ArtifactType string `json:"artifactType"`
		Config       struct {
			MediaType string `json:"mediaType"`
		} `json:"config"`
		Manifests []struct {
			MediaType    string `json:"mediaType"`
			Digest       string `json:"digest"`
			ArtifactType string `json:"artifactType"`
		} `json:"manifests"`
		Layers []spec.OCIDescriptor `json:"layers"`
	}
	if json.Unmarshal(raw, &probe) != nil {
		return nil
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
			out = append(out, m.collectManifestAttachmentsLocked(repo, child.Digest, m.manifests[repo][child.Digest], childHint, depth+1, walk)...)
		}
		return out
	}
	var out []Attachment
	for _, l := range probe.Layers {
		if walk.total >= maxAttachmentReferrers {
			break
		}
		b, ok := m.blobs[repo][l.Digest]
		if !ok {
			continue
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
		out = append(out, Attachment{Kind: kind, Digest: digest, MediaType: l.MediaType, Content: append([]byte(nil), b...)})
	}
	return out
}

// CorruptBlob overwrites stored bytes to simulate a tampered backend.
func (m *Memory) CorruptBlob(repo, digest string, content []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.blobs[repo][digest]; !ok {
		return ErrNotFound
	}
	m.blobs[repo][digest] = content
	return nil
}

func (m *Memory) Ping(_ context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.available {
		return errors.New("backend down")
	}
	return nil
}

func (m *Memory) RepoExists(_ context.Context, repo string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, blobs := m.blobs[repo]
	_, mans := m.manifests[repo]
	return blobs || mans, nil
}

func (m *Memory) PushBlob(_ context.Context, repo string, content []byte) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	d := spec.SHA256Hex(content)
	if m.blobs[repo] == nil {
		m.blobs[repo] = map[string][]byte{}
	}
	m.blobs[repo][d] = append([]byte(nil), content...)
	return d, nil
}

func (m *Memory) PushManifest(_ context.Context, repo, tag string, mf *spec.OCIManifest) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	raw, err := json.Marshal(mf)
	if err != nil {
		return "", err
	}
	return m.pushManifestBytesLocked(repo, tag, raw)
}

func (m *Memory) PushManifestBytes(_ context.Context, repo, tag string, raw []byte) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.pushManifestBytesLocked(repo, tag, raw)
}

func (m *Memory) pushManifestBytesLocked(repo, tag string, raw []byte) (string, error) {
	raw = append([]byte(nil), raw...)
	d := spec.SHA256Hex(raw)
	if m.manifests[repo] == nil {
		m.manifests[repo] = map[string][]byte{}
	}
	m.manifests[repo][d] = raw
	if tag != "" {
		if !isSignatureTag(tag) {
			if err := spec.ValidateTag(tag); err != nil {
				return "", err
			}
		}
		if strings.HasPrefix(tag, "v") {
			if existing, exists := m.tagOwner(repo, tag); exists && existing != d {
				return "", fmt.Errorf("version tag %s already points at %s and is immutable", tag, existing)
			}
		}
		if m.tags[repo] == nil {
			m.tags[repo] = map[string]string{}
		}
		m.tags[repo][tag] = d
	}
	return d, nil
}

// Retag points tag at the manifest already stored at ref, byte-faithfully:
// no re-serialization, so the tag digest equals the catalog digest.
func (m *Memory) Retag(_ context.Context, repo, tag, ref string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.manifests[repo][ref]; !ok {
		return "", ErrNotFound
	}
	if !isSignatureTag(tag) {
		if err := spec.ValidateTag(tag); err != nil {
			return "", err
		}
	}
	if strings.HasPrefix(tag, "v") {
		if existing, exists := m.tagOwner(repo, tag); exists && existing != ref {
			return "", fmt.Errorf("version tag %s already points at %s and is immutable", tag, existing)
		}
	}
	if m.tags[repo] == nil {
		m.tags[repo] = map[string]string{}
	}
	m.tags[repo][tag] = ref
	return ref, nil
}

func (m *Memory) tagOwner(repo, tag string) (string, bool) {
	for t, d := range m.tags[repo] {
		if t == tag {
			return d, true
		}
	}
	return "", false
}

func (m *Memory) PullManifest(_ context.Context, repo, ref string) (*spec.OCIManifest, string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var raw []byte
	switch {
	case strings.HasPrefix(ref, "sha256:"):
		raw = m.manifests[repo][ref]
	default:
		d, ok := m.tags[repo][ref]
		if ok {
			raw = m.manifests[repo][d]
		}
	}
	if raw == nil {
		return nil, "", ErrNotFound
	}
	var mf spec.OCIManifest
	if err := json.Unmarshal(raw, &mf); err != nil {
		return nil, "", err
	}
	return &mf, spec.SHA256Hex(raw), nil
}

func (m *Memory) PullBlob(_ context.Context, repo, digest string) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	b, ok := m.blobs[repo][digest]
	if !ok {
		return nil, ErrNotFound
	}
	return append([]byte(nil), b...), nil
}

func (m *Memory) BlobExists(_ context.Context, repo, digest string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, ok := m.blobs[repo][digest]
	return ok, nil
}

func (m *Memory) ResolveTag(_ context.Context, repo, tag string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	d, ok := m.tags[repo][tag]
	if !ok {
		return "", ErrNotFound
	}
	return d, nil
}

func (m *Memory) DeleteTag(_ context.Context, repo, tag string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.tags[repo][tag]; !ok {
		return ErrNotFound
	}
	delete(m.tags[repo], tag)
	return nil
}

// FindSignature mirrors the Distribution adapter: the PushSignature
// shortcut, the legacy sha256-<hex>.sig tag (every layer a candidate), and
// the cosign 3.x referrers index at sha256-<hex> (each child manifest's
// layers).
func (m *Memory) FindSignature(_ context.Context, repo, manifestDigest string) ([][]byte, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var bundles [][]byte
	if b, ok := m.signatures[repo][manifestDigest]; ok {
		bundles = append(bundles, append([]byte(nil), b...))
	}
	addLayers := func(rawManifest []byte) {
		var probe struct {
			Layers []spec.OCIDescriptor `json:"layers"`
		}
		if json.Unmarshal(rawManifest, &probe) != nil {
			return
		}
		for _, l := range probe.Layers {
			if len(bundles) >= maxAttachmentReferrers {
				break
			}
			if b, ok := m.blobs[repo][l.Digest]; ok {
				bundles = append(bundles, append([]byte(nil), b...))
			}
		}
	}
	hexDigest := strings.TrimPrefix(manifestDigest, "sha256:")
	for _, tag := range []string{"sha256-" + hexDigest + ".sig", "sha256-" + hexDigest} {
		d, ok := m.tags[repo][tag]
		if !ok {
			continue
		}
		raw := m.manifests[repo][d]
		var probe struct {
			Manifests []struct {
				Digest       string `json:"digest"`
				ArtifactType string `json:"artifactType"`
			} `json:"manifests"`
		}
		if json.Unmarshal(raw, &probe) == nil && len(probe.Manifests) > 0 {
			seen := map[string]bool{}
			for _, child := range probe.Manifests {
				if len(seen) >= maxAttachmentReferrers {
					break
				}
				if child.Digest == "" || seen[child.Digest] {
					continue
				}
				seen[child.Digest] = true
				if attachmentKind(child.ArtifactType) != "" {
					continue
				}
				if craw, ok := m.manifests[repo][child.Digest]; ok {
					addLayers(craw)
				}
			}
			continue
		}
		addLayers(raw)
	}
	return bundles, len(bundles) > 0, nil
}

// Tags returns a sorted snapshot of a repo's tags (test helper).
func (m *Memory) Tags(repo string) []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Sorted(maps.Keys(m.tags[repo]))
}
