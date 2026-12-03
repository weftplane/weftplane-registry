# C3: Weftplane OCI Artifact Specification (v1)

Authoritative source: `docs/design-registry.md` §3-§5.1. This
page restates the wire-facing rules for implementers; where wording differs,
the design doc wins. Machine-readable counterparts live in `internal/spec/`
(Go) and `api/schemas/` (JSON Schema 2020-12), with goldens in
`tests/conformance/`.

## Artifact types

Four distributable kinds: `agent`, `mcp`, `skill`, `prompt`. New types
require a spec change to the design document.

## Naming (§3.3)

- Artifact name: DNS label, `[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?`, 3-63
  chars, no dots, uppercase rejected (never folded).
- Repository path: `<backend-namespace>/weftplane/<type>/<name>`. The
  registry never parses the workspace out of the path; adapters
  URL-encode before any backend call (§7.3).
- All path/tag elements are traversal-checked (`SanitizePathElement`): no
  `/`, `\`, `..`, or control characters.

## Media types (§3.4-§3.5)

| Content | Media type |
| --- | --- |
| Manifest | `application/vnd.oci.image.manifest.v1+json` |
| Config (per type) | `application/vnd.weftplane.<type>.v1+json` |
| Readme layer | `application/vnd.weftplane.readme.v1+markdown` |
| License layer | `application/vnd.weftplane.license.v1+text` |
| Agent instructions | `application/vnd.weftplane.agent.instructions.v1+markdown` |
| Agent evals | `application/vnd.weftplane.agent.evals.v1+json` |
| Skill assets | `application/vnd.weftplane.skill.assets.v1+tar` |

The layer allowlist is strict (§3.5): readme and license are allowed for all
types; agent additionally instructions + evals; skill additionally assets.
Unknown layer media types are validation errors, not warnings. Agent
publishes require the instructions layer; the readme layer, when present,
must be first.

## Descriptor (config blob, §3.4)

The config blob is an envelope: `{"schemaVersion":1,"type":"<type>","spec":{…}}`.
Decoding is strict — unknown fields at any level are rejected —
and size-capped at 1 MiB (`MaxDescriptorBytes`).

Per-type `spec` requirements:

- **agent**: `name`, `version`, `instructionsDigest` (sha256 of the
  instructions layer); optional `references` buckets (`tools`, `mcp`,
  `skills`, `prompts`, `subAgents`), `io.input`/`io.output` JSON Schemas
  (≤ 256 KiB each), `model`, `evals`.
- **mcp**: `name`, `version`, `transport` — `stdio` needs `command`,
  `sse`/`streamable-http` need `endpoint`.
- **skill**: `name`, `version`; `requiredTools` may be name-only.
- **prompt**: `name`, `version`, `templates` (≥ 1, each with `name` +
  `body`).

Shared rules: `version` is SemVer 2.0.0 **without** a leading `v`; labels
are kebab-case, ≤ 20; annotation keys are reverse-DNS with values ≤ 1 KiB;
keys matching password/token/apikey/privatekey/credentials (case-insensitive)
are structurally rejected anywhere in the spec (§7.3) — secrets belong
in platform config, never artifact payloads.

## Referrals (§5.1)

- Artifact referrals (mcp/skill/prompt/subAgent) carry `name` plus a
  `version` and/or `digest` pin.
- **Tools are external capabilities**: name-only entries with an
  optional version pin, and never a digest. The resolver reports them
  `external` with the `sha256:external` sentinel, which is never accepted
  from publishers.
- Referrals resolve within the publishing workspace only — other
  workspaces' artifacts and share grants never satisfy one.
  Failures are reported per-entry with statuses `resolved`, `missing`,
  `missing-version`, `digest-mismatch`, `tombstoned`, `external` in a
  `weftplane.referral-report.v1` blob (see `api/schemas/referral-report.v1.json`);
  publish validation fails on any non-resolved/external entry.

## Tags and channels (§3.6)

- Version tag: `v<SemVer>` — immutable. The registry's adapter is the only
  actor that pushes tags (§6.1 step 9).
- Channel tag: `channel-<name>` — mutable. Reserved names: `latest`,
  `stable`, `alpha`, `beta`; custom names are `[a-z0-9-]{1,32}`.
- Only version and channel tags may be pushed; deploys reference digests.

## Limits (§3.4, §3.5, §7.2)

| Limit | Value |
| --- | --- |
| Descriptor | 1 MiB |
| Instructions layer | 256 KiB |
| Readme layer | 512 KiB |
| License layer | 256 KiB |
| Evals layer | 4 MiB |
| Skill assets layer | 8 MiB |
| io / tool JSON Schemas | 256 KiB |
| Layers per artifact | 8 |
| Referrals per descriptor | 100 |
| Labels | 20 (≤ 63 chars each) |
| Annotation values | 1 KiB |
| Total artifact size | 256 MiB |
| Referral report | 1 MiB |

## Manifest reconciliation (§6.1 step 6)

At manifest-report time the registry fetches the manifest from the backend
and reconciles: `schemaVersion=2`, config media type exactly the type's
config media type, config digest = validated descriptor digest, layer
allowlist/caps/order, required layers present, and required annotations
(`org.opencontainers.image.created` RFC 3339,
`org.opencontainers.image.version`, `io.weftplane.name`,
`io.weftplane.type`, `io.weftplane.workspace`). Any divergence fails the
session with the field errors.
