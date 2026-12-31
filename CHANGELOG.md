# weftplane-registry — Changelog

The artifact catalog: C2 REST API, OCI storage, and cosign verification.

## v1.0.4 (2026-12-31)

Release train: chart ownership of the embedded OCI distribution registry (chart/templates/oci-registry.yaml, embedded.* values, digest-pinned registry:2.8.3, hardened non-root pod, keep-annotated PVC), image.digest and embedded.image.digest pinning, chart-owned embedded OCI NetworkPolicy (chart/templates/oci-networkpolicy.yaml, ociIngressPeers), null-safe networkPolicy.enabled guard, default-egress documentation, and migration to the shared component-release.yml workflow.

### Added

- Embedded OCI distribution registry ownership moved into the chart
  (`chart/templates/oci-registry.yaml`, `embedded.*` values): setting
  `embedded.enabled=true` requires `backend.kind: distribution` (rendering
  fails otherwise) and renders Deployment/Service/PVC `weftplane-oci` (Service
  port 5000, `app.kubernetes.io/name: weftplane-oci` /
  `app.kubernetes.io/instance: <release>` labels) matching the former umbrella
  `ociRegistry` template so existing objects are adopted in place. The embedded
  image defaults to `registry:2.8.3` pinned by the multi-arch index digest
  `sha256:a3d8aaa63ed8681a604f1dea0aa03f100d5895b6a58ace528858a7b332415373`;
  `embedded.persistence.*` and `embedded.resources` configure the PVC and pod.
  With `embedded.enabled=true` and an empty `backend.url`, the registry
  Deployment defaults `REGISTRY_BACKEND_URL` to `http://weftplane-oci:5000`.
  The embedded workload is hardened: non-root UID/GID `65534` with `fsGroup:
  65534`, `runAsNonRoot`, read-only root filesystem, `capabilities.drop:
  ["ALL"]`, `RuntimeDefault` seccomp, `allowPrivilegeEscalation: false`,
  `automountServiceAccountToken: false`, a `/tmp` `emptyDir`, and a
  single-writer rollout (`maxSurge: 0`, `maxUnavailable: 1`) that starts the
  replacement pod only after the old one is marked unavailable, for the
  `ReadWriteOnce` PVC. The `weftplane-oci` PVC is
  annotated `helm.sh/resource-policy: keep`, so uninstall retains registry
  data (delete it manually to start fresh, or reuse it on reinstall); CSI
  drivers that do not honor `fsGroup` may require a pre-chowned volume.
- `image.digest` and `embedded.image.digest` values accept an optional
  `sha256:<64 lowercase hex>` digest (validated at render; rendered as
  `repository:tag@digest`).
- Chart-owned embedded OCI NetworkPolicy
  (`chart/templates/oci-networkpolicy.yaml`, `networkPolicy.ociIngressPeers`):
  when `embedded.enabled` and `networkPolicy.enabled` are true the chart
  renders `weftplane-registry-oci-networkpolicy` for the `weftplane-oci` pods
  with ingress TCP 5000 only from the registry pod and `ociIngressPeers` and
  egress DNS only (additive to the umbrella's `<release>-oci-networkpolicy`).

### Changed

- README.md, chart/README.md, and docs/design-registry.md document embedded
  registry ownership, values, and migration from the umbrella `ociRegistry`
  template (umbrella removes its template; resource names/labels are preserved
  so existing objects are adopted). `networkPolicy.enabled` must be a real
  boolean: a null or non-boolean value fails the render instead of silently
  dropping the NetworkPolicy.
- Default NetworkPolicy documentation now states that the egress TCP/443 rule
  matches all IPv4 destinations (`0.0.0.0/0`) by design for upstream
  OCI/ECR/scanner TLS (not fail-closed; narrow `networkPolicy.egress` in
  production) and that the `app.kubernetes.io/component: test` ingress selector
  admits Helm test pods. CI template scenarios assert the embedded workload's
  security contexts, RollingUpdate single-writer rollout strategy (`type: RollingUpdate`, `maxSurge: 0`, `maxUnavailable: 1`), PVC `keep` annotation, and that the
  default render emits no `weftplane-oci` Deployment/PVC.
- **Release workflow:** `.github/workflows/release.yml` is now a thin caller of
  the shared `component-release.yml` reusable workflow in `weftplane/weftplane`
  (pinned to `release-actions-v1`). Each release first waits for a successful
  `ci.yml` push run on `main` for the tagged commit, then guards the tag
  against the chart version, keyless cosign-sign the image with SPDX JSON
  SBOM and SLSA-lite provenance attestations (verified in-workflow), keyless
  cosign-sign the OCI chart, and create a GitHub release with the chart package
  attached. The
  design doc no longer states that signing/SBOM attestation is unwired.
  Previously published artifacts are not retroactively signed.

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
