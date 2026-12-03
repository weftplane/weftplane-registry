package spec

import (
	"strings"
	"testing"
	"time"
)

func validManifest(t Type) *OCIManifest {
	return &OCIManifest{
		SchemaVersion: 2,
		Config: OCIDescriptor{
			MediaType: ConfigMediaType(t),
			Digest:    instDigest,
			Size:      1024,
		},
		Layers: []OCIDescriptor{
			{MediaType: MediaTypeReadme, Digest: "sha256:" + strings.Repeat("aa", 32), Size: 100},
			{MediaType: MediaTypeAgentInstructions, Digest: "sha256:" + strings.Repeat("bb", 32), Size: 200},
		},
		Annotations: map[string]string{
			AnnotationCreated:   time.Now().UTC().Format(time.RFC3339),
			AnnotationVersion:   "1.2.0",
			AnnotationName:      "sre-assistant",
			AnnotationType:      string(t),
			AnnotationWorkspace: "0f0e-uuid",
		},
	}
}

func TestReconcileManifestValid(t *testing.T) {
	if errs := ReconcileManifest(validManifest(TypeAgent), TypeAgent, instDigest); errs != nil {
		t.Errorf("valid manifest rejected: %v", errs)
	}
}

func TestReconcileManifestConfigMismatch(t *testing.T) {
	m := validManifest(TypeAgent)
	m.Config.MediaType = ConfigMediaType(TypeSkill)
	errs := ReconcileManifest(m, TypeAgent, instDigest)
	if len(errs) == 0 || errs[0].Field != "config.mediaType" {
		t.Errorf("config media type mismatch not caught: %v", errs)
	}
	m = validManifest(TypeAgent)
	m.Config.Digest = "sha256:" + strings.Repeat("cc", 32)
	errs = ReconcileManifest(m, TypeAgent, instDigest)
	if !hasField(errs, "config.digest") {
		t.Errorf("config digest mismatch not caught: %v", errs)
	}
}

func TestReconcileManifestLayerRules(t *testing.T) {
	m := validManifest(TypeAgent)
	m.Layers[0].MediaType = MediaTypeAgentEvals
	m.Layers = append(m.Layers, OCIDescriptor{MediaType: MediaTypeReadme, Digest: "sha256:" + strings.Repeat("ff", 32), Size: 100})
	errs := ReconcileManifest(m, TypeAgent, instDigest)
	if !hasField(errs, "layers") {
		t.Errorf("non-first readme not caught: %v", errs)
	}

	m = validManifest(TypeAgent)
	m.Layers = append(m.Layers, OCIDescriptor{MediaType: "application/zip", Digest: "sha256:" + strings.Repeat("dd", 32), Size: 10})
	errs = ReconcileManifest(m, TypeAgent, instDigest)
	if !hasRule(errs, "strict-media-type") {
		t.Errorf("unknown layer media type not rejected: %v", errs)
	}

	m = validManifest(TypeAgent)
	m.Layers[0].Size = MaxReadmeBytes + 1
	errs = ReconcileManifest(m, TypeAgent, instDigest)
	if !hasField(errs, "layers[0].size") {
		t.Errorf("oversized layer not caught: %v", errs)
	}

	m = validManifest(TypeAgent)
	m.Layers = nil
	errs = ReconcileManifest(m, TypeAgent, instDigest)
	if !hasRule(errs, "required") {
		t.Errorf("missing required instructions layer not caught: %v", errs)
	}

	m = validManifest(TypeAgent)
	for i := 0; i <= MaxLayers; i++ {
		m.Layers = append(m.Layers, OCIDescriptor{MediaType: MediaTypeAgentEvals, Digest: "sha256:" + strings.Repeat("ee", 32), Size: 1})
	}
	errs = ReconcileManifest(m, TypeAgent, instDigest)
	if !hasField(errs, "layers") {
		t.Errorf("layer count cap not enforced: %v", errs)
	}
}

func TestReconcileManifestAnnotations(t *testing.T) {
	m := validManifest(TypeAgent)
	delete(m.Annotations, AnnotationWorkspace)
	errs := ReconcileManifest(m, TypeAgent, instDigest)
	if !hasField(errs, "annotations."+AnnotationWorkspace) {
		t.Errorf("missing workspace annotation not caught: %v", errs)
	}
	m = validManifest(TypeAgent)
	m.Annotations[AnnotationVersion] = "not-semver"
	errs = ReconcileManifest(m, TypeAgent, instDigest)
	if !hasField(errs, "annotations."+AnnotationVersion) {
		t.Errorf("bad version annotation not caught: %v", errs)
	}
}

func hasField(errs []FieldError, field string) bool {
	for _, e := range errs {
		if e.Field == field {
			return true
		}
	}
	return false
}

func hasRule(errs []FieldError, rule string) bool {
	for _, e := range errs {
		if e.Rule == rule {
			return true
		}
	}
	return false
}
