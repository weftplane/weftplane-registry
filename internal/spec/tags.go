package spec

import (
	"fmt"
	"regexp"
	"strings"
)

// semverRe is the official SemVer 2.0.0 pattern; versions carry no leading
// 'v' (§3.4).
var semverRe = regexp.MustCompile(`^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-((?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*)(?:\.(?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*))*))?(?:\+([0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*))?$`)

// ValidateVersion enforces SemVer 2.0.0 without a leading 'v'.
func ValidateVersion(v string) error {
	if strings.HasPrefix(v, "v") {
		return fmt.Errorf("invalid version %q: must not carry a leading 'v'", v)
	}
	if !semverRe.MatchString(v) {
		return fmt.Errorf("invalid version %q: not SemVer 2.0.0", v)
	}
	return nil
}

// VersionTag is the immutable version tag for a version (§3.6).
func VersionTag(version string) string { return "v" + version }

// ValidateVersionTag enforces the `v<SemVer>` version-tag shape.
func ValidateVersionTag(tag string) error {
	if !strings.HasPrefix(tag, "v") {
		return fmt.Errorf("invalid version tag %q: missing 'v' prefix", tag)
	}
	return ValidateVersion(tag[1:])
}

// ReservedChannelNames may always be used as channel names (§3.6).
var ReservedChannelNames = []string{"latest", "stable", "alpha", "beta"}

var channelNameRe = regexp.MustCompile(`^[a-z0-9-]{1,32}$`)

// ValidateChannelName validates a channel name; reserved names are always
// accepted, custom names are `[a-z0-9-]{1,32}` (§3.6).
func ValidateChannelName(name string) error {
	for _, r := range ReservedChannelNames {
		if name == r {
			return nil
		}
	}
	if !channelNameRe.MatchString(name) {
		return fmt.Errorf("invalid channel name %q: must be reserved or match [a-z0-9-]{1,32}", name)
	}
	return nil
}

// ChannelTag is the mutable channel tag for a channel (§3.6).
func ChannelTag(channel string) string { return "channel-" + channel }

// ValidateChannelTag enforces the `channel-<name>` tag shape.
func ValidateChannelTag(tag string) error {
	const p = "channel-"
	if !strings.HasPrefix(tag, p) {
		return fmt.Errorf("invalid channel tag %q: missing %q prefix", tag, p)
	}
	return ValidateChannelName(tag[len(p):])
}

// ValidateTag dispatches on tag kind; only version and channel tags may be
// pushed — digests are the only deploy-time ref form (§3.6).
func ValidateTag(tag string) error {
	if strings.HasPrefix(tag, "channel-") {
		return ValidateChannelTag(tag)
	}
	return ValidateVersionTag(tag)
}
