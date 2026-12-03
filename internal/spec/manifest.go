package spec

import (
	"fmt"
	"time"
)

// OCIDescriptor is an OCI content descriptor (OCI 1.1).
type OCIDescriptor struct {
	MediaType string `json:"mediaType"`
	Digest    string `json:"digest"`
	Size      int64  `json:"size"`
}

// OCIManifest is the image manifest every Weftplane artifact uses (§3.4);
// no index/multi-arch in v0.x.
type OCIManifest struct {
	SchemaVersion int               `json:"schemaVersion"`
	MediaType     string            `json:"mediaType,omitempty"`
	Config        OCIDescriptor     `json:"config"`
	Layers        []OCIDescriptor   `json:"layers"`
	Annotations   map[string]string `json:"annotations,omitempty"`
}

// Manifest annotation keys (§3.4).
const (
	AnnotationCreated        = "org.opencontainers.image.created"
	AnnotationVersion        = "org.opencontainers.image.version"
	AnnotationWorkspace      = "io.weftplane.workspace"
	AnnotationName           = "io.weftplane.name"
	AnnotationType           = "io.weftplane.type"
	AnnotationReferralReport = "io.weftplane.referral-report"
)

// ReconcileManifest verifies a manifest fetched from the backend against
// the declared publish spec (§6.1 step 6): media types, digests, sizes,
// layer allowlist and caps, and annotations. Any divergence fails the
// session with the returned errors.
func ReconcileManifest(m *OCIManifest, t Type, descriptorDigest string) []FieldError {
	v := &validator{}
	if m.SchemaVersion != 2 {
		v.addf("schemaVersion", "invalid", "manifest schemaVersion must be 2, got %d", m.SchemaVersion)
	}
	if m.Config.MediaType != ConfigMediaType(t) {
		v.addf("config.mediaType", "strict-media-type", "config must be exactly %s, got %q", ConfigMediaType(t), m.Config.MediaType)
	}
	if m.Config.Digest != descriptorDigest {
		v.addf("config.digest", "mismatch", "config digest %s does not match the validated descriptor %s", m.Config.Digest, descriptorDigest)
	}
	if m.Config.Size <= 0 || m.Config.Size > MaxDescriptorBytes {
		v.addf("config.size", "too-large", "config size %d outside descriptor limits", m.Config.Size)
	}
	if len(m.Layers) > MaxLayers {
		v.addf("layers", "too-many", "%d layers exceed the cap of %d", len(m.Layers), MaxLayers)
	}
	seenRequired := map[string]bool{}
	var total int64
	// README must be the first layer when present (§3.5).
	if len(m.Layers) > 0 && m.Layers[0].MediaType != MediaTypeReadme {
		for _, l := range m.Layers {
			if l.MediaType == MediaTypeReadme {
				v.addf("layers", "invalid", "the readme layer, when present, must be first")
				break
			}
		}
	}
	for i, l := range m.Layers {
		field := fmt.Sprintf("layers[%d]", i)
		if !LayerAllowed(t, l.MediaType) {
			v.addf(field+".mediaType", "strict-media-type", "media type %q is not allowed for %s artifacts", l.MediaType, t)
			continue
		}
		if l.Size > LayerLimit(l.MediaType) {
			v.addf(field+".size", "too-large", "layer exceeds its %d byte cap", LayerLimit(l.MediaType))
		}
		if err := ValidateDigest(l.Digest); err != nil {
			v.addf(field+".digest", "invalid", "%s", err)
		}
		seenRequired[l.MediaType] = true
		total += l.Size
	}
	for _, mt := range RequiredLayers(t) {
		if !seenRequired[mt] {
			v.addf("layers", "required", "missing required layer %s", mt)
		}
	}
	if total > MaxTotalBytes {
		v.addf("layers", "too-large", "total layer size %d exceeds %d", total, MaxTotalBytes)
	}
	ann := func(key, rule string) (string, bool) {
		val, ok := m.Annotations[key]
		if !ok {
			v.addf("annotations."+key, "required", "%s", rule)
			return "", false
		}
		return val, true
	}
	if created, ok := ann(AnnotationCreated, "manifests carry an RFC 3339 created timestamp"); ok {
		if _, err := time.Parse(time.RFC3339, created); err != nil {
			v.addf("annotations."+AnnotationCreated, "invalid", "created is not RFC 3339")
		}
	}
	if version, ok := ann(AnnotationVersion, "manifests carry the artifact version"); ok {
		if err := ValidateVersion(version); err != nil {
			v.addf("annotations."+AnnotationVersion, "invalid", "%s", err)
		}
	}
	if name, ok := ann(AnnotationName, "manifests carry the artifact name"); ok {
		if err := ValidateName(name); err != nil {
			v.addf("annotations."+AnnotationName, "invalid", "%s", err)
		}
	}
	if typ, ok := ann(AnnotationType, "manifests carry the artifact type"); ok {
		if Type(typ) != t {
			v.addf("annotations."+AnnotationType, "invalid", "type annotation %q does not match %q", typ, t)
		}
	}
	ann(AnnotationWorkspace, "manifests carry the publishing workspace id")
	return v.errs
}
