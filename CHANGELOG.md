# weftplane-registry — Changelog

The artifact catalog: C2 REST API, OCI storage, and cosign verification.

## v1.0.2 (2026-12-07)

Chart-only release: default `fullnameOverride: weftplane-registry` for
stable resource names. No code changes.

Install: `helm pull oci://ghcr.io/weftplane/weftplane-registry --version
1.0.2` (image tag `v1.0.2`).

## v1.0.1 (2026-12-05)

Re-cut from the consolidated post-GA main; republishes the component's
image and chart from current source. No functional changes in this cut.

Install: `helm pull oci://ghcr.io/weftplane/weftplane-registry --version
1.0.1` (image tag `v1.0.1`).

## v1.0.0

## Added

- C2 REST surface: publish flow with degraded mode and authz, catalog
  search with conjunctive label facets, resolve, and channel resolution
  that records `resolvedAt`.
- OCI backend abstraction with a distribution adapter: real attachment
  shapes, byte-faithful retagging, and index rejection.
- Cosign verification: bundle + key paths, sigstore SDK bundle parity
  (D2), and tlog entries bound to the bundle signature.
- C3 artifact-spec validation with a contract/conformance test suite.
- Postgres catalog store (pgx/v5) with cross-replica idempotency replay
  storage; optional env-gated TLS listener.

## Fixed

- Channel resolution serves the newest binding and supersedes stale
  rows.
- Re-publishing an existing `(name, version)` now returns 409.
- Digest-mismatch errors are actionable and verify the manifest body hash.
- Referral search is scoped to the resolved version, not the latest.
- Host-ful repository refs are normalized to bare paths on resolve and
  pull-credentials.
- Version paths scan all 11 columns and survive an artifact-insert race.
- Publish succeeds when no verification roots are configured.
- Chart probes follow the TLS mode; registry pod-port egress and optional
  registry CA trust wired in the chart.
