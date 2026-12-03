package spec

import (
	"fmt"
	"regexp"
	"strings"
)

// nameRe is the C3 artifact name charset: DNS-label, 3-63 chars, no dots,
// no leading/trailing '-' (§3.3). Uppercase is rejected, never folded.
var nameRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// ValidateName enforces the artifact name rule including the 3-char minimum
// the regex alone does not express.
func ValidateName(name string) error {
	if len(name) < 3 || len(name) > 63 {
		return fmt.Errorf("invalid name %q: must be 3-63 characters", name)
	}
	if !nameRe.MatchString(name) {
		return fmt.Errorf("invalid name %q: must match [a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?", name)
	}
	return nil
}

// RepoPath returns the C3 repo path `<backend-namespace>/weftplane/<type>/<name>`
// (§3.3). The registry never parses the workspace out of it; the
// adapter URL-encodes the path before any backend call (§7.3).
func RepoPath(namespace string, t Type, name string) string {
	return namespace + "/weftplane/" + string(t) + "/" + name
}

// annotationKeyRe matches reverse-DNS annotation keys (§3.4).
var annotationKeyRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$`)

func ValidateAnnotationKey(key string) error {
	if !annotationKeyRe.MatchString(key) {
		return fmt.Errorf("invalid annotation key %q: must be reverse-DNS", key)
	}
	return nil
}

// ValidateLabels enforces the kebab-case label charset and the count cap
// (§3.4); the same charset is a DB constraint (§4.2).
func ValidateLabels(labels []string) error {
	if len(labels) > MaxLabels {
		return fmt.Errorf("too many labels: %d > %d", len(labels), MaxLabels)
	}
	for _, l := range labels {
		if len(l) > MaxLabelLength || !labelRe.MatchString(l) {
			return fmt.Errorf("invalid label %q", l)
		}
	}
	return nil
}

var labelRe = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)

// ValidateAnnotations enforces reverse-DNS keys and the 1 KiB value cap.
func ValidateAnnotations(annotations map[string]string) error {
	for k, v := range annotations {
		if err := ValidateAnnotationKey(k); err != nil {
			return err
		}
		if len(v) > MaxAnnotationValueByte {
			return fmt.Errorf("annotation %q value exceeds %d bytes", k, MaxAnnotationValueByte)
		}
	}
	return nil
}

// SanitizePathElement guards against path traversal in any string used to
// build a backend repo path or tag (§7.3).
func SanitizePathElement(s string) error {
	if s == "" {
		return fmt.Errorf("empty path element")
	}
	if strings.ContainsAny(s, "/\\") || strings.Contains(s, "..") {
		return fmt.Errorf("path element %q contains traversal characters", s)
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("path element %q contains control characters", s)
		}
	}
	return nil
}
