# weftplane-registry — Changelog

The artifact catalog: C2 REST API, OCI storage, and cosign verification.

## v1.0.3 (2026-12-30)

### Added

- Inline publish staging endpoint `POST /v1/workspaces/{ws}/publish/stage`:
  strict-JSON descriptor + base64 layers, layer allowlist/ordering/cap and
  required-layer validation, agent `instructionsDigest` cross-check, config +
  layer + digest-only manifest push, 409 version-tag precheck, and creation of
  a `validated` session ready for commit. Supports `Idempotency-Key` replay
  (byte-identical payload returns the stored 201 `{session,report}` without
  duplicate session/usage/audit; different payload returns 409
  `idempotency-conflict`), creates the session before pushing blobs (no orphan
  blobs on store failure; push failure marks the session `failed`), returns
  429 `quota-exceeded` for workspace layer/artifact caps, audits denials and
  failures, and initializes lazily discovered backend external hosts before
  pushing or returning host-ful push plans.
- Verification metadata ingestion beyond cosign: SBOM, provenance, and scan
  attachments discovered from `.sbom`/`.att`/`.scan` tags and the bare
  `sha256-<hex>` referrers index, with SLSA provenance statuses
  (`verified|untrusted|invalid|absent`) validated against configured roots.
- Trivy scan hook (`REGISTRY_SCANNER_URL`) and attachment scan ingestion with
  normalized, secret-redacted summaries (256 KiB cap) and idempotent
  `scan_history` appends.
- Promotion scan gate: `verified`/`featured` now require a fresh scan
  (`REGISTRY_SCAN_MAX_AGE`, default 7d) as well as verified cosign status and
  clear policy state; promotion refreshes the scan when a scanner is configured.
- GHCR, Harbor, and ECR backend adapters: GHCR bearer-token flow, Harbor API
  v2.0 tag delete (version tags refused), ECR SigV4 `GetAuthorizationToken`
  refresh with pre-minted token support and fail-closed `DeleteTag`; ECR
  `EnsureExternalHost` initializes the external host from the token response
  `proxyEndpoint` before host-ful session/stage operations.
- Operational jobs: session expiry sweep, retention prune, tag reconciliation,
  budgeted re-scan sweep, and weekly audit head-hash calculation, all
  configurable via environment and chart values. Each job runs in its own
  goroutine with its own timeout and timer, so the long rescan sweep cannot
  block expiry/retention/reconcile/audit; shutdown cancels in-flight jobs and
  `Server.Stop` waits for the scheduler and its goroutines to exit, bounded by
  a 5s shutdown fallback.
- Prometheus `/metrics` endpoint and registry metrics (search histogram,
  session states, degraded gauge, quota rejections, verification results).
- Configurable quotas, publish session TTL, hook concurrency, and
  verification roots loading (Fulcio/Rekor/keyring certificates plus optional
  identity allowlist).
- Chart resources and values: ServiceAccount, NetworkPolicy, verification-root
  Secret (with inline-root validation), Helm connection test, backend/ECR
  wiring, optional `backend.externalHost` (`REGISTRY_BACKEND_EXTERNAL_HOST`),
  scanner, quotas, TTLs, jobs, and `imagePullSecrets`/`service.type`
  documentation.
- Always-on fake-registry adapter tests (distribution, GHCR bearer challenge,
  Harbor tag delete, cross-host upload credential omission, ECR SigV4 token
  refresh and pre-minted token paths); live conformance tests for GHCR,
  Harbor, ECR, and LocalStack remain opt-in via environment; attachment
  discovery assertions added to the shared distribution/memory matrix.
- CI Helm lint/template scenario validation (default, TLS, inline roots,
  ECR/secret wiring, `backend.externalHost`, `imagePullSecrets`, `service.type`,
  NetworkPolicy toggle, and identity-only root failure); release workflow also
  templates the chart before packaging.

### Changed

- Publish session `pushPlan.repo` is now host-ful (matching `/resolve` and
  `/pull-credentials`); manifest validation cross-checks the agent descriptor
  `instructionsDigest` against the stored instructions layer blob.
- Strict JSON decoding rejects trailing data after the first JSON value;
  store scan-freshness checks treat a zero `now` as the current UTC time.
- Docs and OpenAPI note that without `REGISTRY_SCANNER_URL`,
  publisher-supplied `.scan` attachments are trusted and a missing `scanned_at`
  defaults to ingestion time.
- Memory backend mirrors attachment/signature conventions; bare referrers
  indices no longer leak SBOM/provenance/scan children into signature lookup.
- OpenAPI documents `/metrics`, provenance statuses, expired sessions,
  synchronous verification, and fresh-scan promotion gates.
- Design, README, and chart docs aligned with as-built backend adapters,
  operational hooks, job behavior, and test matrix.
- Memory-store getters return defensive copies so concurrent reads and job
  mutations cannot race; corrupt idempotency replay records — inline-stage
  malformed envelope or missing request hash, or out-of-range status or
  empty/non-JSON body on stage and commit replay — return 500 `internal` and
  audit `idempotency-corrupt`; ECR caches its token only after `proxyEndpoint`
  supplies a host, allowing recovery on later refresh; degraded `/resolve`
  returns a host-less `repo` only when no external host was configured or
  previously learned; CI runs the Go tests with `-race`.

### Fixed

- Chart integer env values render as decimal strings (`| int64 | quote`) so
  quota `REGISTRY_QUOTA_MAX_ARTIFACT_BYTES` / `REGISTRY_QUOTA_MAX_LAYER_BYTES`
  no longer emit scientific notation and the registry starts with default
  quotas; the default NetworkPolicy Postgres egress selector now matches the
  umbrella embedded datastore label `app.kubernetes.io/name: weftplane-postgres`
  instead of the non-matching `postgres` label.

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
