# weftplane-registry chart

Helm chart for the Weftplane Registry
([repo](https://github.com/weftplane/weftplane-registry)).

## Install

From the OCI registry (pinned release, chart 1.0.3):

```sh
helm install weftplane-registry oci://ghcr.io/weftplane/weftplane-registry --version 1.0.3
```

Or from a checkout of this repository:

```sh
helm install weftplane-registry ./chart
```

A checkout install renders the image tag from the chart's `appVersion` at the
checked-out commit, so it does not pin a released version. The checked-in
`Chart.yaml` declares chart `1.0.3` / `appVersion: "1.0.3"` (image `v1.0.3`),
matching the published OCI chart. The values and resources below describe the
current working tree at the 1.0.3 release.

## Values

| Key | Default | Description |
|---|---|---|
| `fullnameOverride` | `weftplane-registry` | Stable resource names: Deployment, Service, ServiceAccount, and NetworkPolicy render as `weftplane-registry` regardless of release name (cross-chart references assume it) |
| `replicaCount` | `1` | Deployment replicas |
| `image.repository` | `ghcr.io/weftplane/weftplane-registry` | Container image |
| `image.tag` | `""` (chart `appVersion`) | Image tag |
| `image.pullPolicy` | `IfNotPresent` | Image pull policy |
| `imagePullSecrets` | `[]` | Image pull secrets applied to the pod when non-empty |
| `serviceAccount.create` | `true` | Create a ServiceAccount for the pod (token automount is disabled; the registry makes no Kubernetes API calls) |
| `serviceAccount.name` | `""` | ServiceAccount name; defaults to the fullname when creating, or `default` when not creating |
| `serviceAccount.annotations` | `{}` | Annotations on the created ServiceAccount |
| `containerPort` | `8080` | The container defaults to `:9443` (§9); the T0 dev profile pins `:8080` with TLS off and renders it as `PORT` |
| `service.type` | `ClusterIP` | Service type |
| `service.port` | `8080` | Service port |
| `tls.secretRef` | `""` | Secret with `tls-cert` / `tls-key` keys; when set the listener serves HTTPS on `containerPort` and probes switch to HTTPS |
| `resources` | minimal requests/limits | Pod resources |
| `probes.livenessPath` | `/healthz` | Liveness probe path |
| `probes.readinessPath` | `/readyz` | Readiness probe path |
| `probeInterval` | `10s` | Backend health probe period (degraded-mode signal), rendered as `REGISTRY_PROBE_INTERVAL` |
| `backend.kind` | `memory` | OCI backend seam: `memory`, `distribution`, `ghcr`, `harbor`, or `ecr` |
| `backend.url` | `""` | Backend base URL; `distribution` defaults to `http://localhost:5000`, `ghcr` to `https://ghcr.io`, `harbor` requires a URL, and `ecr` may omit it when using SigV4 credentials (derived from the ECR token response's `proxyEndpoint`) but requires it for pre-minted username/password tokens |
| `backend.externalHost` | `""` | Optional external host[:port] advertised in host-ful repository references (`pushPlan.repo`, resolve, pull-credentials); rendered as `REGISTRY_BACKEND_EXTERNAL_HOST` when set, otherwise the backend's reported host (for ECR, the token response `proxyEndpoint`) is used |
| `backend.username` / `backend.password` | `""` | Development-only inline credentials; prefer `backend.existingSecret`. For `ecr`, this pair may carry a pre-minted registry token when no SigV4 keys are set |
| `backend.existingSecret` | `""` | Secret (`backend-username` / `backend-password` keys) overriding the inline values |
| `backend.ecr.region` | `""` | ECR region for SigV4 token refresh (`REGISTRY_ECR_REGION`) |
| `backend.ecr.tokenEndpoint` | `""` | Override for the ECR SigV4 token endpoint (test/local endpoints); defaults to the regional AWS endpoint |
| `backend.ecr.existingSecret` | `""` | Secret providing `aws-access-key-id` / `aws-secret-access-key` and optional `aws-session-token` for ECR SigV4 refresh |
| `postgres.dsn` | `""` | Postgres DSN; empty keeps the in-memory catalog. Prefer `postgres.existingSecret` |
| `postgres.existingSecret` | `""` | Secret providing the DSN (key `postgres.existingSecretKey`, default `dsn`) |
| `postgres.existingSecretKey` | `dsn` | Key in `postgres.existingSecret` holding the DSN |
| `verification.existingSecret` | `""` | Secret with verification trust anchors; overrides inline roots and disables rendering the chart-managed Secret |
| `verification.secretName` | `verification-roots` | Name of the Secret rendered from inline root values |
| `verification.fulcioRoot` | `""` | Inline Fulcio root certificate PEM; rendered as key `fulcio-root.pem` |
| `verification.rekorPubKey` | `""` | Inline Rekor public key PEM; rendered as key `rekor-pubkey.pem` |
| `verification.keyring` | `""` | Inline self-hosted cosign public key(s) PEM; rendered as key `keyring.pem` |
| `verification.identity` | `""` | Optional identity allowlist regexp; rendered as key `identity`. Requires at least one root/keyring value inline |
| `verification.scannerURL` | `""` | Trivy scan hook endpoint (`POST {repo, manifestDigest}` returning scan summary JSON); unset means publisher-supplied `.scan` attachments are trusted as the scan source and a missing `scanned_at` defaults to ingestion time (`now`), so freshness reflects ingestion time |
| `verification.maxScanAge` | `168h` | Maximum age of a scan for promotion to `verified`/`featured`; rendered as `REGISTRY_SCAN_MAX_AGE` |
| `verification.hookConcurrency` | `4` | Maximum concurrent verification hooks; the semaphore wraps the whole hook (cosign/SBOM/provenance plus scan refresh) and is shared with the re-scan sweep |
| `publish.sessionTTL` | `30m` | Publish session TTL; expired sessions are rejected at commit and swept |
| `quotas.publishesPerHour` | `60` | Per-workspace publish rate cap |
| `quotas.maxArtifactBytes` | `268435456` | Maximum total artifact bytes (256 MiB) |
| `quotas.maxLayerBytes` | `33554432` | Maximum bytes per layer (32 MiB) |
| `quotas.maxLayers` | `8` | Maximum layers per artifact |
| `quotas.maxOpenSessions` | `5` | Maximum concurrent open publish sessions per workspace |
| `jobs.enabled` | `true` | Enable in-process operational jobs (expiry, retention, reconcile, rescan, audit head); each job runs in its own goroutine with its own timeout and is canceled on shutdown |
| `jobs.tickInterval` | `1m` | Job scheduler tick interval |
| `jobs.expiryInterval` | `1h` | Session expiry sweep interval |
| `jobs.retentionInterval` | `24h` | Failed/expired session and usage-window retention prune interval |
| `jobs.reconcileInterval` | `1h` | Expired-session and missing-tag reconciliation interval |
| `jobs.rescanInterval` | `24h` | Budgeted re-scan sweep interval |
| `jobs.auditInterval` | `168h` | Weekly audit head-hash calculation interval |
| `jobs.rescanAge` | `168h` | Re-scan targets whose scan is older than this; rendered as `REGISTRY_RESCAN_AGE` |
| `jobs.scanBudget` | `100` | Maximum artifacts re-scanned per sweep |
| `networkPolicy.enabled` | `true` | Render the default-deny ingress/egress NetworkPolicy for the registry pod |
| `networkPolicy.ingress` | core/gate/helm-test (same namespace), port `http` | Ingress allowlist rules for the registry pod (described in `values.yaml`); plain `podSelector` peers only match pods in the release namespace |
| `networkPolicy.egress` | DNS (any namespace), umbrella embedded Postgres `weftplane-postgres` `:5432` (same namespace), OCI `:5000` (same namespace), HTTPS `:443` (any IPv4) | Egress allowlist rules for the registry pod; adjust for plain-HTTP scanners, different backend ports, Postgres with a different pod label, or cross-namespace Postgres/OCI backends |

Inline verification roots render an `Opaque` Secret with keys `fulcio-root.pem`,
`rekor-pubkey.pem`, `keyring.pem`, and `identity`, mounted read-only at
`/etc/weftplane/registry/verification-roots` and read via
`REGISTRY_VERIFICATION_ROOTS`. At least one trust anchor is required: setting
only `verification.identity` fails chart rendering, and the process refuses to
start if the directory contains no roots.

Without `postgres.dsn` or `postgres.existingSecret` the registry serves the
in-memory catalog. To use Postgres, apply both migrations
(`migrations/001_registry_schema.sql` and `migrations/002_idempotency.sql`) to
the database before pointing the chart at it. Development values are not
production-safe; use the Secret references above in production. The
`ghcr`, `harbor`, and `ecr` backend adapters and the verification roots,
scanner, quotas, TTLs, jobs, and NetworkPolicy are wired through the values
above; native pull-credential minting remains platform-managed (see
[`../docs/design-registry.md`](../docs/design-registry.md)).

Run `helm test <release>` to curl `/readyz` from a test pod. The Helm test pod
is labeled `app.kubernetes.io/component: test`, which the default
NetworkPolicy ingress allowlist admits; if you narrow `networkPolicy.ingress`,
keep that label allowed or run the test with the policy disabled.

The default NetworkPolicy uses bare `podSelector` peers for ingress
(`core`, `gate`, `test`) and egress (Postgres `weftplane-postgres`, OCI
backend). The default Postgres selector matches the umbrella embedded
datastore pod label `app.kubernetes.io/name: weftplane-postgres`; override
`networkPolicy.egress` for a differently labeled Postgres (for example a
customer-managed Postgres) or a cross-namespace Postgres. In Kubernetes a
bare `podSelector` written in a NetworkPolicy only matches pods in that
policy's own namespace, so the defaults work when Core, Gate, Postgres, and the
OCI sidecar share the release namespace. For cross-namespace peers, override
`networkPolicy.ingress`/`networkPolicy.egress` with explicit
`namespaceSelector` entries; the default DNS rule already spans namespaces via
`namespaceSelector: {}`. The default egress allowlist covers HTTPS (`:443`)
and plain-HTTP OCI on `:5000` in the release namespace only — add rules for a
plain-HTTP scanner or a backend on another port or namespace.
