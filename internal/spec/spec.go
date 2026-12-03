// Package spec implements contract C3, the Weftplane OCI artifact
// specification: media types, naming, tags, descriptor validation, referral
// validation, and manifest reconciliation (design-registry.md §3, §5.1,
// §7.2, §7.3).
package spec

import "fmt"

// Type is one of the four distributable artifact kinds (§3.3).
type Type string

const (
	TypeAgent  Type = "agent"
	TypeMCP    Type = "mcp"
	TypeSkill  Type = "skill"
	TypePrompt Type = "prompt"
)

// AllTypes lists every C3 v1 type; new types require a spec PR (D-12).
var AllTypes = []Type{TypeAgent, TypeMCP, TypeSkill, TypePrompt}

func (t Type) Valid() bool {
	switch t {
	case TypeAgent, TypeMCP, TypeSkill, TypePrompt:
		return true
	}
	return false
}

// OCI and Weftplane media types (§3.4, §3.5).
const (
	MediaTypeManifest          = "application/vnd.oci.image.manifest.v1+json"
	MediaTypeReadme            = "application/vnd.weftplane.readme.v1+markdown"
	MediaTypeLicense           = "application/vnd.weftplane.license.v1+text"
	MediaTypeAgentInstructions = "application/vnd.weftplane.agent.instructions.v1+markdown"
	MediaTypeAgentEvals        = "application/vnd.weftplane.agent.evals.v1+json"
	MediaTypeSkillAssets       = "application/vnd.weftplane.skill.assets.v1+tar"
)

// ConfigMediaType returns the Weftplane config media type for a type.
func ConfigMediaType(t Type) string {
	return "application/vnd.weftplane." + string(t) + ".v1+json"
}

// Sentinel digest recorded for kind=tool referrals, which are external
// capabilities and resolve to nothing. Never accepted from publishers.
const DigestExternal = "sha256:external"

// Hard limits (§3.4, §3.5, §7.2). Sizes are bytes.
const (
	MaxDescriptorBytes     = 1 << 20
	MaxInstructionsBytes   = 256 << 10
	MaxReadmeBytes         = 512 << 10
	MaxLicenseBytes        = 256 << 10
	MaxEvalsBytes          = 4 << 20
	MaxAssetsBytes         = 8 << 20
	MaxJSONSchemaBytes     = 256 << 10
	MaxLabels              = 20
	MaxLabelLength         = 63
	MaxReferrals           = 100
	MaxLayers              = 8
	MaxAnnotationValueByte = 1 << 10
	MaxLayerBytes          = 32 << 20
	MaxTotalBytes          = 256 << 20
	MaxReportBytes         = 1 << 20
)

// LayerAllowed reports whether the media type may appear as a layer of the
// given type. The allowlist is strict: unknown layer types are a validation
// error, not a warning (§3.5).
func LayerAllowed(t Type, mediaType string) bool {
	switch mediaType {
	case MediaTypeReadme, MediaTypeLicense:
		return true
	}
	switch t {
	case TypeAgent:
		return mediaType == MediaTypeAgentInstructions || mediaType == MediaTypeAgentEvals
	case TypeSkill:
		return mediaType == MediaTypeSkillAssets
	}
	return false
}

// LayerLimit returns the per-layer size cap for a media type.
func LayerLimit(mediaType string) int64 {
	switch mediaType {
	case MediaTypeReadme:
		return MaxReadmeBytes
	case MediaTypeLicense:
		return MaxLicenseBytes
	case MediaTypeAgentInstructions:
		return MaxInstructionsBytes
	case MediaTypeAgentEvals:
		return MaxEvalsBytes
	case MediaTypeSkillAssets:
		return MaxAssetsBytes
	}
	return MaxLayerBytes
}

// RequiredLayers returns layer media types the type cannot publish without.
func RequiredLayers(t Type) []string {
	if t == TypeAgent {
		return []string{MediaTypeAgentInstructions}
	}
	return nil
}

// ValidateType parses and validates a raw type string.
func ValidateType(s string) (Type, error) {
	t := Type(s)
	if !t.Valid() {
		return "", fmt.Errorf("invalid type %q: must be one of agent, mcp, skill, prompt", s)
	}
	return t, nil
}
