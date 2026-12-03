// Package registry — the C2 HTTP surface.
//
// The Registry REST API (contract C2, OpenAPI 3.1) is implemented per
// design-registry.md §5.2. C2 covers search,
// artifact detail and versions, verification metadata, two-phase publish
// sessions, curation, share grants, resolve, pull-credentials, quotas, and
// admin endpoints (tombstones, policy-state), with visibility enforced at
// the catalog layer per design-registry.md §4/§7.4.
package registry
