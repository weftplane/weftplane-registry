package oci

import "strings"

// GHCR is the GitHub Container Registry adapter: the OCI distribution
// protocol with GHCR's bearer-token challenge flow. Repository paths must be
// lowercase (GHCR rejects mixed-case names).
type GHCR struct {
	*Distribution
}

func NewGHCR(baseURL, username, token string) *GHCR {
	if strings.TrimSpace(baseURL) == "" {
		baseURL = "https://ghcr.io"
	}
	return &GHCR{Distribution: NewDistribution(baseURL, username, token)}
}
