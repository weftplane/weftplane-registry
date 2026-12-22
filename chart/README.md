# weftplane-registry chart

Helm chart for the Weftplane Registry
([repo](https://github.com/weftplane/weftplane-registry)).

## Install

From the OCI registry (pinned release, chart 1.0.2):

```sh
helm install weftplane-registry oci://ghcr.io/weftplane/weftplane-registry --version 1.0.2
```

Or from a checkout of this repository:

```sh
helm install weftplane-registry ./chart
```

A checkout install renders the image tag from the chart's `appVersion`
at the checked-out commit, so it does not pin a released version; the
checked-in `Chart.yaml` currently declares chart `1.0.2` / `appVersion:
"1.0.2"` (image `v1.0.2`), matching the OCI path above for the current
`1.0.2` release (image `v1.0.2`).

## Values

| Key | Default | Description |
|---|---|---|
| `fullnameOverride` | `weftplane-registry` | Stable resource names: Deployment and Service render as `weftplane-registry` regardless of release name (cross-chart references assume it) |
| `replicaCount` | `1` | Deployment replicas |
| `image.repository` | `ghcr.io/weftplane/weftplane-registry` | Container image |
| `image.tag` | `""` (chart `appVersion`) | Image tag |
| `containerPort` | `8080` | The container defaults to `:9443` (§9); the T0 dev profile pins `:8080` with TLS off and renders it as `PORT` |
| `service.port` | `8080` | Service port |
| `tls.secretRef` | `""` | Secret with `tls-cert` / `tls-key` keys; when set the listener serves HTTPS on `containerPort` and probes switch to HTTPS |
| `resources` | minimal requests/limits | Pod resources |
| `probes.livenessPath` | `/healthz` | Liveness probe path |
| `probes.readinessPath` | `/readyz` | Readiness probe path |
| `backend.kind` | `memory` | OCI backend seam: `memory` or `distribution` |
| `backend.url` | `""` | Distribution backend base URL (e.g. `http://weftplane-oci:5000`) |
| `backend.username` / `backend.password` | `""` | Development-only inline credentials; prefer `backend.existingSecret` |
| `backend.existingSecret` | `""` | Secret (`backend-username` / `backend-password` keys) overriding the inline values |
| `postgres.dsn` | `""` | Postgres DSN; empty keeps the in-memory catalog. Prefer `postgres.existingSecret` |
| `postgres.existingSecret` | `""` | Secret providing the DSN (key `postgres.existingSecretKey`, default `dsn`) |

Without `postgres.dsn` or `postgres.existingSecret` the registry serves the
in-memory catalog. To use Postgres, apply both migrations
(`migrations/001_registry_schema.sql` and `migrations/002_idempotency.sql`) to
the database before pointing the chart at it. Development values are not
production-safe; use the Secret references above in production. This chart
wires one OCI backend (`memory` or `distribution`) and one catalog store;
additional backend adapters and verification-root configuration are not
exposed as chart values in this version (see
[`../docs/design-registry.md`](../docs/design-registry.md)).
