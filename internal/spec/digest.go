package spec

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
)

var digestRe = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// ValidateDigest enforces the `sha256:<64 lowercase hex>` digest form.
func ValidateDigest(d string) error {
	if !digestRe.MatchString(d) {
		return fmt.Errorf("invalid digest %q: want sha256:<64 hex chars>", d)
	}
	return nil
}

// SHA256Hex returns the sha256 digest string of b.
func SHA256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}
