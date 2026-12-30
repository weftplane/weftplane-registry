# weftplane-registry

[![CI](https://github.com/weftplane/weftplane-registry/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/weftplane/weftplane-registry/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/weftplane/weftplane-registry)](https://github.com/weftplane/weftplane-registry/releases)
[![License](https://img.shields.io/github/license/weftplane/weftplane-registry)](LICENSE)

The system of record for distributable AI artifacts (agents, MCP servers,
skills, prompts) in the [Weftplane](https://github.com/weftplane/weftplane)
platform: content-addressed OCI artifacts with referral resolution, search,
curation, verification metadata ingestion, and publish graduation from
community artifacts to verified/featured platform artifacts.

Part of the [Weftplane](https://github.com/weftplane/weftplane) platform —
[start with the umbrella documentation](https://github.com/weftplane/weftplane#readme)
and the [Registry design](docs/design-registry.md).

## Status

Latest tagged release: **v1.0.3** (2026-12-30). The checked-in chart declares
**1.0.3** in `chart/Chart.yaml` (`appVersion: "1.0.3"`), matching the published
OCI chart **1.0.3**; a checkout install renders image `v1.0.3`. The platform
umbrella chart (v1.2.4) still pins the registry component at the previous
**1.0.2** release, and [CHANGELOG.md](CHANGELOG.md) covers releases through
v1.0.3.

The registry provides the C2 REST surface (publish sessions plus inline
staging, catalog/version/verification reads, search, resolve, pull
credentials, curation, sharing, quotas, tombstones, policy state), the C3
artifact spec (descriptors,
manifests, tags, referral reports), a Postgres catalog (pgx/v5) with
cross-replica idempotency replay storage, and OCI backend adapters for
`memory`, `distribution`, GHCR, Harbor, and AWS ECR. Verification metadata
covers cosign signatures (sigstore bundles, keyring/DSSE signatures, Rekor
tlog checks), SBOM attachments, SLSA provenance validation, and normalized,
redacted Trivy scan summaries ingested from attachments or a configured
scanner hook. Without `REGISTRY_SCANNER_URL`, publisher-supplied `.scan`
attachments are trusted as the scan source and a missing `scanned_at` defaults
to ingestion time (`now`), so promotion freshness reflects ingestion time;
without a scanner the freshness gate cannot independently confirm scan origin
or scan time. Promotion to `verified`/`featured` requires verified cosign
status, a clear policy state, and a fresh scan. Inline staging supports
`Idempotency-Key` replay (identical payloads return the stored 201
`{session,report}`; different payloads return 409 `idempotency-conflict`).
Operational support includes `/metrics`, in-process expiry/retention/
reconciliation/rescan/audit-head jobs (one goroutine per job with its own
timeout so rescan cannot block other sweeps), and chart wiring for quotas,
session TTLs, backend external host, verification roots, ServiceAccount, and
NetworkPolicy. Native pull-credential minting is not implemented: all
backends return `mode=platform-managed`. See
[docs/design-registry.md](docs/design-registry.md) for the design and the
as-built notes.

## Documentation

- [docs/design-registry.md](docs/design-registry.md) — component design (contracts C2, C3) and as-built notes
- [docs/c3-spec.md](docs/c3-spec.md) — C3 artifact spec restated for implementers
- [api/openapi.yaml](api/openapi.yaml) — C2 REST contract (OpenAPI 3.1)
- [api/schemas/](api/schemas/) — descriptor + referral-report JSON Schemas (2020-12)
- [chart/README.md](chart/README.md) — Helm chart values and operational resources
- [CHANGELOG.md](CHANGELOG.md) — release history

## Development

```sh
go build ./... && go vet ./... && go test ./...
```

`go test` passes standalone — no cluster, database, or external registry
required. Live integration tests are opt-in via environment variables:

- Postgres store tests: `REGISTRY_TEST_DSN`
- Distribution conformance: `REGISTRY_TEST_DISTRIBUTION`
- GHCR conformance: `REGISTRY_TEST_GHCR=1` with
  `REGISTRY_TEST_GHCR_USERNAME`, `REGISTRY_TEST_GHCR_PASSWORD`,
  `REGISTRY_TEST_GHCR_NAMESPACE` (and optional `REGISTRY_TEST_GHCR_URL`)
- Harbor conformance: `REGISTRY_TEST_HARBOR_URL`,
  `REGISTRY_TEST_HARBOR_NAMESPACE` (optional `USERNAME`/`PASSWORD`)
- ECR conformance: `REGISTRY_TEST_ECR_URL`, `REGISTRY_TEST_ECR_NAMESPACE`
  with either SigV4 (`REGISTRY_TEST_ECR_REGION`,
  `REGISTRY_TEST_ECR_ACCESS_KEY_ID`, `REGISTRY_TEST_ECR_SECRET_ACCESS_KEY`,
  optional `_SESSION_TOKEN`) or a pre-minted token
  (`REGISTRY_TEST_ECR_USERNAME`/`_PASSWORD`)
- LocalStack ECR conformance: `REGISTRY_TEST_LOCALSTACK_ECR_URL` (optional
  namespace/region/access key/secret/token endpoint overrides)

Chart checks (no cluster needed):

```sh
helm lint chart
helm template weftplane-registry chart
```

### Configuration

| Env | Meaning |
|---|---|
| `PORT` | Listen port (default `9443`, see `docs/design-registry.md` §9; the T0 dev chart profile sets `8080` with TLS off) |
| `REGISTRY_BACKEND_KIND` | `memory` (default), `distribution`, `ghcr`, `harbor`, or `ecr` |
| `REGISTRY_BACKEND_URL` | Backend base URL; distribution defaults to `http://localhost:5000`, GHCR to `https://ghcr.io`; Harbor requires it; ECR may omit it with SigV4 (derived from the ECR token response's `proxyEndpoint`) but requires it for pre-minted username/password tokens |
| `REGISTRY_BACKEND_EXTERNAL_HOST` | Overrides the backend's external host for host-ful repository references; empty uses the backend's own external host (for ECR, initialized from the token refresh `proxyEndpoint` before stage/session responses) |
| `REGISTRY_BACKEND_USERNAME` / `REGISTRY_BACKEND_PASSWORD` | Backend credentials (or pre-minted ECR token); use chart Secret references in production |
| `REGISTRY_AWS_ACCESS_KEY_ID` / `REGISTRY_AWS_SECRET_ACCESS_KEY` / `REGISTRY_AWS_SESSION_TOKEN` | ECR SigV4 credentials (`AWS_*` fallbacks accepted); with keys set, the token is refreshed via SigV4 |
| `REGISTRY_ECR_REGION` | ECR region (`AWS_REGION` / `AWS_DEFAULT_REGION` fallbacks); required with SigV4 keys |
| `REGISTRY_ECR_TOKEN_ENDPOINT` | Optional ECR `GetAuthorizationToken` endpoint override (test/local endpoints) |
| `REGISTRY_DSN` | Postgres DSN; empty keeps the in-memory catalog. Apply the migrations in `migrations/` before use. Use the chart's Secret reference in production |
| `REGISTRY_PROBE_INTERVAL` | Backend health probe interval (default `10s`) |
| `REGISTRY_SESSION_TTL` | Publish session TTL (default `30m`) |
| `REGISTRY_SCAN_MAX_AGE` | Maximum scan age for promotion freshness (default `168h`) |
| `REGISTRY_HOOK_CONCURRENCY` | Maximum concurrent verification hooks (cosign/SBOM/provenance plus scan refresh; shared with the re-scan sweep; default `4`) |
| `REGISTRY_VERIFICATION_ROOTS` | Directory of verification trust anchors (`fulcio-root*.pem`/`.crt`, `rekor-pubkey*.pem`, `keyring*.pem`, optional `identity` regexp); unset means no trust anchors |
| `REGISTRY_VERIFICATION_IDENTITY` | Optional identity allowlist regexp overriding the file in the roots directory; requires configured roots |
| `REGISTRY_SCANNER_URL` | Optional Trivy scan hook endpoint (`POST {repo, manifestDigest}`); unset means publisher-supplied `.scan` attachments are trusted as the scan source and a missing `scanned_at` defaults to ingestion time (`now`) |
| `REGISTRY_QUOTA_PUBLISHES_PER_HOUR` / `REGISTRY_QUOTA_MAX_ARTIFACT_BYTES` / `REGISTRY_QUOTA_MAX_LAYER_BYTES` / `REGISTRY_QUOTA_MAX_LAYERS` / `REGISTRY_QUOTA_MAX_OPEN_SESSIONS` | Default per-workspace quota overrides (see chart defaults) |
| `REGISTRY_JOBS_ENABLED` | Enable in-process operational jobs (default `true`; one goroutine per job, each with its own timeout, canceled on shutdown) |
| `REGISTRY_JOB_TICK_INTERVAL` / `REGISTRY_EXPIRY_INTERVAL` / `REGISTRY_RETENTION_INTERVAL` / `REGISTRY_RECONCILE_INTERVAL` / `REGISTRY_RESCAN_INTERVAL` / `REGISTRY_AUDIT_INTERVAL` | Job scheduler and per-job intervals (defaults `1m`, `1h`, `24h`, `1h`, `24h`, `168h`) |
| `REGISTRY_RESCAN_AGE` / `REGISTRY_SCAN_BUDGET` | Re-scan staleness threshold (defaults to `REGISTRY_SCAN_MAX_AGE`) and per-sweep scan cap (default `100`) |
| `WEFTPLANE_TLS_CERT` / `WEFTPLANE_TLS_KEY` | TLS cert/key paths; when both set the listener serves HTTPS, while setting only one refuses to start (mTLS ingress is terminated upstream per §9) |

The Helm chart ([chart/](chart/)) wires the same values with Secret refs for
production. Shutdown is graceful on SIGTERM/SIGINT.

## License

[Apache-2.0](LICENSE).
