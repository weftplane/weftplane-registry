// Package oci is the backend abstraction (design-registry.md §3.2): one
// implementation per registry backend, selected by config. Design rule B1 —
// backend quirks live only here.
package oci

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/weftplane/weftplane-registry/internal/spec"
)

// ErrNotFound and ErrUnsupported are the adapter-level error sentinels;
// callers map them to problem+json.
var (
	ErrNotFound    = errors.New("not found in backend")
	ErrUnsupported = errors.New("unsupported by backend")
)

// DigestMismatchError reports a backend serving content that does not hash
// to the requested digest (§7.4 verify-before-trust: a tampered or
// misrouting backend must never pass silently).
type DigestMismatchError struct {
	Kind     string // "blob" or "manifest"
	Repo     string
	Expected string
	Actual   string
}

func (e *DigestMismatchError) Error() string {
	return fmt.Sprintf("%s digest mismatch in %s: expected %s, backend content hashes to %s",
		e.Kind, e.Repo, e.Expected, e.Actual)
}

// Backend is the storage contract. Blob traffic never flows through the
// Registry in production; publishers/readers use the backend directly and
// the Registry uses the adapter for reconciliation and tag pushes.
type Backend interface {
	// Ping probes backend health (degraded-mode check, §6.6).
	Ping(ctx context.Context) error

	RepoExists(ctx context.Context, repo string) (bool, error)

	// PushBlob uploads content-addressed bytes; returns the canonical
	// digest (sha256:...).
	PushBlob(ctx context.Context, repo string, content []byte) (string, error)

	// PushManifest stores the manifest under its own digest and, when tag
	// is non-empty, under the tag. Only the Registry's adapter pushes tags
	// (§6.1 step 9).
	PushManifest(ctx context.Context, repo, tag string, m *spec.OCIManifest) (string, error)

	// PushManifestBytes stores raw manifest bytes under their digest and,
	// when tag is non-empty, under the tag. The media type is sniffed from
	// the bytes (an OCI index carries a manifests array). Callers pushing
	// attachments must push the referenced blobs first — backends reject
	// manifest PUTs whose blobs are absent (the S3-recorded quirk).
	PushManifestBytes(ctx context.Context, repo, tag string, raw []byte) (string, error)

	// Retag points tag at the manifest already stored at ref (a digest),
	// byte-faithfully: the exact bytes (and media type) served for ref are
	// re-PUT under the tag, so the tag digest always equals the catalog
	// digest (§6.1 step 9). Version tags stay immutable.
	Retag(ctx context.Context, repo, tag, ref string) (string, error)

	// PullManifest fetches a manifest by digest or tag and returns it with
	// its canonical digest.
	PullManifest(ctx context.Context, repo, ref string) (*spec.OCIManifest, string, error)

	PullBlob(ctx context.Context, repo, digest string) ([]byte, error)
	BlobExists(ctx context.Context, repo, digest string) (bool, error)

	// ResolveTag resolves a tag to its manifest digest.
	ResolveTag(ctx context.Context, repo, tag string) (string, error)

	// DeleteTag removes a channel tag; never a version tag (§3.2).
	DeleteTag(ctx context.Context, repo, tag string) error

	// FindSignature locates cosign signature attachments for the manifest
	// digest (§7.1 step 1): the legacy sha256-<hex>.sig tag (image
	// manifest; every layer is a bundle candidate) and the cosign 3.x
	// referrers index at sha256-<hex> (each child manifest's layers).
	// Returns (nil, false, nil) when unsigned.
	FindSignature(ctx context.Context, repo, manifestDigest string) ([][]byte, bool, error)
}

// ExternalHoster is implemented by backends that can report the externally
// reachable host their repos resolve against (S2 H-1). Adapter push/pull
// paths stay host-less; only response shaping prefixes the host.
type ExternalHoster interface {
	ExternalHost() string
}

// RepoPath builds the C3 repo path and rejects traversal before any
// backend call (§7.3).
func RepoPath(namespace string, t spec.Type, name string) (string, error) {
	for _, s := range []string{namespace, string(t), name} {
		if strings.Contains(s, "..") || strings.ContainsAny(s, "/\\") {
			return "", errors.New("repo path component contains traversal characters")
		}
	}
	if err := spec.ValidateName(name); err != nil {
		return "", err
	}
	return spec.RepoPath(namespace, t, name), nil
}
