// Package registry hosts the C2 HTTP surface of Weftplane Registry
// (docs/design-registry.md §5.2): the Registry REST API with RFC 9457
// problem+json errors, forwarded resolved context, degraded
// catalog-only mode (§6.6), and the two-phase publish flow (§6.1).
package registry

import (
	"net/http"

	"github.com/weftplane/weftplane-registry/internal/oci"
	"github.com/weftplane/weftplane-registry/internal/store"
)

// NewHandler returns the full C2 surface backed by in-process dev seams
// (memory store + memory OCI backend). Production wiring selects the
// Postgres store and the configured backend adapter at startup.
func NewHandler() http.Handler {
	return NewServer(store.NewMemoryStore(), oci.NewMemory(), nil).Handler()
}
