# weftplane-registry

The system of record for distributable AI artifacts (agents, MCP servers,
skills, prompts) in the [Weftplane](https://github.com/weftplane/weftplane)
platform: content-addressed OCI artifacts with referral resolution, search,
curation, and verification metadata recording.

Part of the [Weftplane](https://github.com/weftplane/weftplane) platform.

## Status

Current release: **v1.0.0** (2026-11-27). The registry provides the C2
REST surface (publish sessions, search, resolve, curation, sharing,
tombstones, policy state), the C3 artifact spec (descriptors, manifests,
tags, referral reports), cosign verification recording, a Postgres
catalog (pgx/v5), and a distribution-class OCI backend adapter. See
[docs/design-registry.md](docs/design-registry.md) for the design.

## Documentation

- [docs/design-registry.md](docs/design-registry.md) — component design (contracts C2, C3)
- [docs/c3-spec.md](docs/c3-spec.md) — C3 artifact spec restated for implementers
- [api/openapi.yaml](api/openapi.yaml) — C2 REST contract (OpenAPI 3.1)
- [api/schemas/](api/schemas/) — descriptor + referral-report JSON Schemas (2020-12)

## Development

```sh
go build ./... && go vet ./... && go test ./...
```

`go test` passes standalone — no cluster or database required. The
`internal/store` PG tests additionally run against a live Postgres when
`REGISTRY_TEST_DSN` is set (schema in `migrations/`), and the OCI adapter
conformance runs against a distribution-class registry when
`REGISTRY_TEST_DISTRIBUTION` is set.

### Configuration

| Env | Meaning |
|---|---|
| `PORT` | Listen port (default `9443`, see `docs/design-registry.md` §9; the T0 dev chart profile sets `8080` with TLS off) |
| `REGISTRY_BACKEND_KIND` | `memory` (default) or `distribution` |
| `REGISTRY_BACKEND_URL` | Distribution backend base URL |
| `REGISTRY_BACKEND_USERNAME` / `REGISTRY_BACKEND_PASSWORD` | Development backend credentials; use chart Secret references in production |
| `REGISTRY_DSN` | Postgres DSN; empty keeps the in-memory catalog. Use the chart's Secret reference in production |
| `WEFTPLANE_TLS_CERT` / `WEFTPLANE_TLS_KEY` | TLS cert/key paths; when both set the listener serves HTTPS (mTLS ingress is terminated upstream per §9) |

The Helm chart ([chart/](chart/)) wires the same values with Secret refs for
production. Shutdown is graceful on SIGTERM/SIGINT.

## License

[Apache-2.0](LICENSE).
