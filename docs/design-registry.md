# Weftplane — Registry Design

> Design record for weftplane-registry. Platform-wide context: [design-platform.md](https://github.com/weftplane/weftplane/blob/main/docs/design-platform.md). Sibling records: [design-core.md](https://github.com/weftplane/weftplane-core/blob/main/docs/design-core.md), [design-operator.md](https://github.com/weftplane/weftplane-operator/blob/main/docs/design-operator.md), [design-gate.md](https://github.com/weftplane/weftplane-gate/blob/main/docs/design-gate.md), [design-fleet.md](https://github.com/weftplane/weftplane-fleet/blob/main/docs/design-fleet.md), [design-gateway.md](https://github.com/weftplane/weftplane-gateway/blob/main/docs/design-gateway.md), [design-lens.md](https://github.com/weftplane/weftplane-lens/blob/main/docs/design.md), [design-cli.md](https://github.com/weftplane/weftplane-cli/blob/main/docs/design-cli.md).

---

## 1. Purpose

The Registry is Weftplane's system of record for **distributable AI artifacts**: agents, MCP servers, skills, and prompts. It answers three questions with cryptographic confidence:

1. **What exists?** — a searchable catalog of artifacts, scoped to the caller's workspace plus platform-shared artifacts.
2. **What exactly is in it?** — content-addressed OCI artifacts with Weftplane config media types (platform design §5.1), a structured descriptor per type, and a fully resolved referral graph (every internal reference pinned to a digest at publish time).
3. **Can I trust it?** — recorded verification metadata (cosign signature, SPDX 2.3 SBOM, SLSA v1.0 provenance, Trivy scan summary) that Gate and the Operator consume at deploy time. The Registry **records** this metadata; it never **decides** policy — that is Gate's job, orchestrated by Core.

Storage is delegated to an OCI backend selected by configuration: adapters exist for `distribution/distribution`, GHCR, Harbor, and AWS ECR, plus an in-memory seam for tests/dev. Weftplane adds no blob store of its own. The catalog, curation, search, and governance metadata live in the `registry` schema of the platform Postgres, of which the Registry is the **single writer**.

This document defines contracts **C2** (Registry REST API) and **C3** (OCI artifact spec) and specifies the search engine choice (§4.5).

## 2. Goals / Non-goals

### 2.1 Goals

| # | Goal | Trace |
|---|---|---|
| G1 | Publish the 4 artifact types as OCI artifacts with Weftplane media types, content-addressed and immutable | §3.4 |
| G2 | Workspace-scoped visibility: private-by-default, promotion or share grant to cross boundaries | §3.7 |
| G3 | Two-phase publish (validate → commit) so Core can interleave Gate policy evaluation | §6.1 |
| G4 | Mechanical immutability of `(name, version)` and digest-recorded referrals | §4.2 |
| G5 | Registry-owned publish quotas and per-workspace rate limits with RFC 9457 `429`s | §4.4 |
| G6 | Verification metadata ingestion (cosign, SBOM, provenance, scan) surfaced via API and stored in `registry` schema | §4.3 |
| G7 | Search (text + facets) meeting the SLO: p95 < 250 ms at ≤ 10k artifacts | §9 |
| G8 | Operate read-only against the catalog when the OCI backend is unavailable (degraded mode) | §6.6 |
| G9 | Air-gapped deployable (S6): private mirror backend, bundled verification roots | §9 |

### 2.2 Non-goals

| # | Non-goal | Reason |
|---|---|---|
| N1 | No policy decisions. Registry never approves/blocks a deploy; it only records verification facts and shape-validates. | Gate decides policy, fail-closed (§6.1) |
| N2 | No blob storage. All blobs live in the OCI backend of the customer's choice. | §5.2 |
| N3 | No agent *execution* or sandboxing (Studio/Gateway territory). | scope |
| N4 | No cross-workspace search federation in v1.0 — search is workspace-scoped + shared only. | §4.5 |
| N5 | No artifact signing service in v1.0. Publishers sign with cosign; Registry verifies. (A platform signing service is an open question, §11.) | §4.3 |
| N6 | No new artifact types beyond the 4 in v1.0. New types require a spec change to this document. | §3.4 |
| N7 | No re-push of an existing `(name, version)` — ever. Immutability is not configurable per workspace. | §4.2 |

## 3. Architecture

### 3.1 Component view

```
                        ┌──────────────────────────────────────────────┐
                        │                  Core (hub)                  │
                        │   orchestrates publish: shape → policy →     │
                        │   commit; sequences C2 calls                 │
                        └───────┬──────────────────────────┬───────────┘
                          C2 REST (:9443 mTLS)            │ events (C11)
                                │                         ▼
  ┌─────────────┐   OCI push  ┌───────────────────────┐  ┌──────────────┐
  │ wftctl / CI │────────────▶│      Registry         │─▶│ Postgres     │
  │ publisher   │  (blobs,    │  API + orchestration  │  │ schema:      │
  └─────────────┘   manifest) │ ┌───────────────────┐ │  │ registry     │
                              │ │ backend adapter   │ │  │ (single      │
  ┌─────────────┐   OCI read  │ │ (GHCR/Harbor/ECR/ │ │  │  writer S1)  │
  │ Operator,   │◀────────────│ │  distribution)    │ │  └──────────────┘
  │ Gate, CLI   │  by digest  │ └───────────────────┘ │
  └─────────────┘             │  scan hook (Trivy),   │
        ▲                     │  cosign verifier,     │
        │ verify metadata     │  quota meter          │
        └─────────────────────┴───────────────────────┘
```

The Registry process is a single Go service exposing:

- **C2 REST API** (public contract, consumed by Core and `wftctl`) on the internal port `:9443` over ConnectRPC-compatible HTTP with mTLS (§7.5); a read-mostly surface (`search`, `detail`, `versions`, `verification`) is also exposed to `wftctl` via Core's edge auth — the Registry never authenticates end users directly, it trusts the workspace identity asserted by Core (or CLI bearer tokens minted by Core login).
- **Backend adapter** (§3.2): thin OCI 1.1 client to the configured backend; the Registry *never proxies blob traffic through itself* — publishers and readers talk to the backend directly using backend/platform credentials. The adapter is used for manifest verification, tag pushes/reconciliation, signatures, and attachment discovery.
- **Hooks**: cosign verifier, SBOM/provenance/scan attachment ingestion, and an optional Trivy scanner HTTP hook that write results into the `registry` schema. Verification runs synchronously post-commit (and on promotion/rescan) rather than in a separate worker fleet.

### 3.2 Backend abstraction

| Concern | Approach |
|---|---|
| Interface | Go interface `Backend` with `Ping`, `RepoExists`, `PushBlob`, `PushManifest`, `PushManifestBytes`, `Retag`, `PullManifest`, `PullBlob`, `BlobExists`, `ResolveTag`, `DeleteTag`, `FindSignature`; optional `AttachmentFinder` (`FindAttachments`) for SBOM/provenance/scan attachments, `ExternalHoster` (`ExternalHost`), and `HostEnsurer` (`EnsureExternalHost`) for backends whose external host is discovered lazily (ECR token refresh). Exactly one implementation per backend, selected by `REGISTRY_BACKEND_KIND`. |
| Supported backends | `memory` (test/dev seam), `distribution` (local/kind T0/T1), GHCR (bearer-token challenge via the distribution adapter), Harbor (distribution traffic plus Harbor API v2.0 tag delete), and AWS ECR (distribution traffic plus SigV4 `GetAuthorizationToken` refresh, or a pre-minted token). Conformance matrix in §8. |
| Repo creation | Repos are created implicitly on first push where the backend allows; on GHCR the repo maps to an org package — the adapter maps Weftplane naming (§3.4) to backend-native layout |
| Credentials | Registry holds a backend credential (operator-configured secret) for adapter operations. Native scoped pull-credential minting is **not implemented**: `/pull-credentials` serves catalog-visible content only and returns `mode=platform-managed` with a 15-minute expiry hint for all backends; readers use platform-managed pull secrets. Publish push credentials are also platform-managed; the Registry does not mint session-scoped push credentials and does not proxy manifest PUTs. `/resolve` and `/pull-credentials` serve **catalog-visible content only** — uncataloged pushes are never resolvable. |
| Tag immutability | Adapters do not configure backend-native immutability rules. Version-tag immutability rests on the API-layer checks + DB constraint (§4.2) and adapter re-push rejection; Harbor/ECR native immutability rules remain operator-configured where desired. |
| GC | The Registry never deletes blobs; `DeleteTag` is channel-tag-only and implemented by the Harbor adapter (`distribution`/GHCR and ECR return `ErrUnsupported`). Automatic deletion of tombstoned versions' channel tags is not yet wired into the retention job (§6.5). |

**Design rule B1:** the adapter is the *only* code that knows a backend's quirks. Adding a backend = one adapter + conformance-suite pass; no changes to contracts C2/C3. The optional `AttachmentFinder` interface keeps SBOM/provenance/scan discovery out of the core `Backend` contract.

### 3.3 OCI repo naming (C3)

| Rule | Value |
|---|---|
| Pattern | `<backend-namespace>/weftplane/<type>/<name>` — e.g. `ghcr.io/acme-corp/weftplane/agent/sre-assistant` |
| `<type>` | one of `agent`, `mcp`, `skill`, `prompt` (lowercase, fixed) |
| `<name>` | `[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?` — DNS-label charset, 3–63 chars, no dots, no `..`, no leading/trailing `-` |
| `<backend-namespace>` | backend-native namespace (GHCR org/user, Harbor project, ECR namespace); maps to the publishing **workspace** via the `workspaces` table mapping in the `registry` schema — *the workspace is identified by catalog metadata, not parsed from the repo path* |
| Rejected patterns | `..`, control characters, uppercase (rejected, not silently folded), names that escape the prefix (path traversal), any name not matching the regex |

**Rationale:** workspace visibility is enforced at the **catalog layer** (Postgres, §3.7), not by carving one backend namespace per workspace. This keeps the storage layer dumb, portable across backends, and avoids leaking workspace structure into repo names when workspaces are renamed. Backend namespaces are a deployment-mapping concern.

### 3.4 Manifest and config (C3)

Every Weftplane artifact is an OCI image manifest (`application/vnd.oci.image.manifest.v1+json`) whose **config** blob carries the Weftplane payload. No index/multi-arch unless a future type needs it (agent containers are *referred to*, not stored — see layers).

| Field | Value |
|---|---|
| `config.mediaType` | `application/vnd.weftplane.<type>.v1+json` (agent / mcp / skill / prompt per umbrella §5.1) |
| `config.digest` | digest of the config blob = the **descriptor JSON** (below) |
| `config.size` | bytes of descriptor JSON |
| `layers` | per-type, §3.5 |
| `annotations` | `org.opencontainers.image.created` (RFC 3339), `org.opencontainers.image.version`, `io.weftplane.workspace` (publishing workspace id), `io.weftplane.name`, `io.weftplane.type`, `io.weftplane.referral-report` (digest of the referral validation report blob, when references exist) |
| Push order | config blob → layer blobs → manifest → tags (manifest last, so a tag never resolves to a partial artifact) |

**Descriptor JSON** (the config blob) is the umbrella §5.1 payload for the type, serialized as one JSON document with envelope `schemaVersion: 1` + `type` + `spec`. Schemas per type:

- **agent** (`application/vnd.weftplane.agent.v1+json`): `name`, `version` (SemVer 2.0.0, no leading `v`), `description`, `license` (SPDX id), `authors[]` (name, email), `labels[]` (kebab-case strings, ≤ 20), `model` (requirements: `providers[]`, `minContextTokens`, `capabilities[]`), `references` (`tools[]`, `mcp[]`, `skills[]`, `prompts[]`, `subAgents[]` — each a referral object, §5.1 C3 referral schema), `io` (`input` JSON Schema, `output` JSON Schema), `instructionsDigest` (sha256 of the `agent.instructions` layer — the body lives only in the layer), `evals` (optional: `datasets[]`, `suites[]`), `annotations` (free-form `map<string,string>`, keys reverse-DNS).
- **mcp** (`application/vnd.weftplane.mcp.v1+json`): `name`, `version`, `description`, `license`, `authors[]`, `labels[]`, `transport` (`stdio` | `sse` | `streamable-http` + endpoint/command config), `capabilities[]`, `tools[]` (name, description, `inputSchema`), `container` (image ref — digest-pinned recommended, tag allowed), `annotations`.
- **skill** (`application/vnd.weftplane.skill.v1+json`): `name`, `version`, `description`, `license`, `labels[]`, `procedure` (markdown), `examples[]`, `requiredTools[]` (referral objects, may be name-only), `annotations`.
- **prompt** (`application/vnd.weftplane.prompt.v1+json`): `name`, `version`, `description`, `license`, `labels[]`, `templates[]` (name, body, `variables[]` with type/required/default), `modelHints` (providers, temperature ranges), `tests[]` (optional inline eval cases), `annotations`.

Descriptor hard limits (enforced at shape-validation, reject on exceed): descriptor ≤ 1 MiB; `agent.instructions` layer body ≤ 256 KiB (the descriptor stores `instructionsDigest` only); ≤ 20 labels; ≤ 100 referrals total; JSON Schema docs ≤ 256 KiB each; `annotations` values ≤ 1 KiB.

### 3.5 Layer layout per type (C3)

| Type | Layer | Media type | Content |
|---|---|---|---|
| all | optional `readme` | `application/vnd.weftplane.readme.v1+markdown` | README.md ≤ 512 KiB, first layer if present |
| all | optional `license` | `application/vnd.weftplane.license.v1+text` | full license text ≤ 256 KiB |
| agent | required `instructions` | `application/vnd.weftplane.agent.instructions.v1+markdown` | system instructions (descriptor stores a digest of it, body lives here) |
| agent | optional `evals` | `application/vnd.weftplane.agent.evals.v1+json` | eval datasets/suites ≤ 4 MiB |
| mcp | none required | — | container image is *referenced* in the descriptor, never layered (no image-in-image) |
| skill | optional `assets` | `application/vnd.weftplane.skill.assets.v1+tar` | tar of example files ≤ 8 MiB; entries must be relative paths, no `..`, no absolute paths (traversal-checked on push and pull) |
| prompt | none required | — | templates live in the descriptor |

Layer count ≤ 8 per artifact. Every layer's media type MUST come from this table — unknown layer types are a validation error, not a warning (strict media-type allowlist).

### 3.6 Tags and channels (C3)

| Kind | Tag syntax | Mutable? | Example |
|---|---|---|---|
| Version tag | `v<version>` (SemVer, exact) | **immutable** — pushing an existing version tag is rejected | `v1.2.0` |
| Channel tag | `channel-<name>`; reserved `latest`, `stable`, `alpha`, `beta`; custom `[a-z0-9-]{1,32}` | **mutable pointer** | `channel-stable` |
| Digest ref | `sha256:…` | n/a | the only form used at deploy time |

Channel semantics: a channel is a **convenience pointer resolved at AgentRelease-write time**. Core/`wftctl` resolve `channel-stable` → digest once and write the digest into the CRD (`annotations.weftplane.io/digest`); the platform thereafter uses only that digest. Channels are never re-resolved at runtime. The Registry records channel → digest mappings in `tags_channels` for observability and listing, but the OCI tag is the mechanical truth.

Digest pinning: a referral may be written `(name, version)`, `(name, digest)`, or `(name, version, digest)`; the Registry resolves and records the digest for all of them at publish time. Deploy-time consumers (Gate, Operator) compare against recorded digests and fail closed on mismatch.

### 3.7 Position in the platform and degraded mode

- The Registry is a **spoke** (platform design §6.3): only Core calls it over C2 during publish orchestration; Console reaches read paths via Core (C1); `wftctl` reaches C2 read paths for `inspect`/`pull` via Core's edge, which forwards the resolved context per the forwarded-context auth model (§5.2). **Documented exception (platform design §6.3):** read-only C2 metadata reads by Gate — resolve, verification status, pull-credentials, and the per-digest publish-state view (`policy_state`, §4.2; consumed by Gate admission per [design-gate.md §5.7](https://github.com/weftplane/weftplane-gate/blob/main/docs/design-gate.md)) — are part of C2's service surface; spokes still never call each other for orchestration or mutations.
- **Degraded mode:** if the OCI backend is unreachable, the Registry serves catalog/search/verification from Postgres read-only (`X-Weftplane-Degraded: catalog-only` response header; pushes rejected with a 503 problem+json). `wftctl search`, Console browsing, and Gate metadata lookups stay alive during a backend outage; blob pulls fail until the backend recovers.

## 4. Data model

Postgres, schema `registry`, single writer = Registry (DB role `registry_rw` with privileges on schema `registry` only). DDL sketches below (`sk` = `registry.`); generated columns and constraints encode the immutability and visibility invariants directly.

### 4.1 Workspaces mapping

```sql
CREATE TABLE sk.workspace_backends (          -- workspace -> backend namespace mapping
  -- Workspaces are owned by Core (C1); this is a read-only mirror synced via
  -- Core's admin API. A missing mapping blocks publish (fail closed).
  workspace_id   uuid PRIMARY KEY,             -- Core-owned id, mirrored here
  display_name   text NOT NULL,
  backend_ns     text NOT NULL,                -- e.g. GHCR org / Harbor project
  backend_kind   text NOT NULL,                -- 'ghcr'|'harbor'|'ecr'|'distribution'
  created_at     timestamptz NOT NULL DEFAULT now(),
  updated_at     timestamptz NOT NULL DEFAULT now()
);
```

The Registry never *owns* workspaces — Core does (C1). The mirror is populated externally from Core's workspace lifecycle; event-driven sync and an hourly full reconcile are Core/deployment-side concerns and are not implemented by this repository. A missing mapping blocks publish (fail closed).

### 4.2 Catalog core

```sql
CREATE TABLE sk.artifacts (
  id                uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id      uuid NOT NULL REFERENCES sk.workspace_backends(workspace_id),
  type              text NOT NULL CHECK (type IN ('agent','mcp','skill','prompt')),
  name              text NOT NULL CHECK (name ~ '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$'),
  display_name      text,
  description       text,
  latest_version_id uuid,                     -- FK added after versions exist (deferrable)
  deprecated        boolean NOT NULL DEFAULT false,
  created_at        timestamptz NOT NULL DEFAULT now(),
  updated_at        timestamptz NOT NULL DEFAULT now(),
  UNIQUE (workspace_id, type, name)           -- one artifact identity per workspace
);

CREATE TABLE sk.artifact_versions (
  id                uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  artifact_id       uuid NOT NULL REFERENCES sk.artifacts(id),
  version           text NOT NULL,            -- SemVer 2.0.0, no leading v
  digest            text NOT NULL,            -- sha256 of the OCI manifest
  manifest_mt       text NOT NULL,            -- 'application/vnd.weftplane.<type>.v1+json' family
  config_digest     text NOT NULL,            -- descriptor JSON digest
  size_bytes        bigint NOT NULL,          -- total (config + layers)
  layer_count       int NOT NULL CHECK (layer_count <= 8),
  published_by      text NOT NULL,            -- principal (OIDC sub) via Core
  published_at      timestamptz NOT NULL DEFAULT now(),
  policy_state      text NOT NULL DEFAULT 'clear'
                    CHECK (policy_state IN ('clear','pending')),
                    -- 'pending' = committed while Core's policy pre-check was unavailable
                    -- writable only by Core's service identity via the C2 admin
                    -- endpoint (§5.2 #15); clearance via the same endpoint is audited
  UNIQUE (artifact_id, version)               -- mechanical immutability
);
-- commit path: INSERT ... ON CONFLICT (artifact_id, version) DO NOTHING,
-- then SELECT to compare digest — if a row exists with a different digest,
-- return 409 problem+json (see §5.2); the OCI version tag push is the final step.

CREATE TABLE sk.tags_channels (
  version_id     uuid NOT NULL REFERENCES sk.artifact_versions(id) ON DELETE CASCADE,
  -- tag: version tags '^v' + SemVer, or channel tags '^channel-[a-z0-9-]{1,32}$'
  -- (full SemVer regex applied app-side; sketch elides it)
  tag            text NOT NULL CHECK (tag ~ '^v[0-9]+\.' OR tag ~ '^channel-[a-z0-9-]{1,32}$'),
  kind           text NOT NULL CHECK (kind IN ('version','channel')),
  -- kind and tag shape are tied together: a version-kind row carries a `v`-tag and
  -- vice versa
  CHECK ((tag ~ '^v[0-9]+\.') = (kind = 'version')),
  moved_at       timestamptz,                -- for channel tags: last resolution
  created_at     timestamptz NOT NULL DEFAULT now(),
  UNIQUE (version_id, tag)
);

CREATE TABLE sk.artifact_labels (
  version_id  uuid NOT NULL REFERENCES sk.artifact_versions(id) ON DELETE CASCADE,
  label       text NOT NULL CHECK (label ~ '^[a-z0-9]+(-[a-z0-9]+)*$' AND length(label) <= 63),
  PRIMARY KEY (version_id, label)
);
```

`artifact_versions.policy_state` carries the policy-pending state (set only by Core's service identity via the C2 admin endpoint, §5.2 #15); `/resolve` responses carry it and curation promotion gates on it (§5.2, §5.3); Core refuses deploys of policy-pending versions, and Gate admission consumes publish state via a Core-served snapshot (bounded staleness ≤ 60 s; unavailable ⇒ deny) so GitOps-written releases of policy-pending artifacts are denied — Core/Gate-side behavior, cited here. `tags_channels` ties `kind` to tag shape.

### 4.3 Visibility, curation, verification, referrals

```sql
CREATE TABLE sk.share_grants (                -- explicit cross-workspace grants
  id                   uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  artifact_id          uuid NOT NULL REFERENCES sk.artifacts(id) ON DELETE CASCADE,
  granted_to_workspace uuid NOT NULL REFERENCES sk.workspace_backends(workspace_id),
  granted_by           text NOT NULL,          -- principal that created the grant
  scope                text NOT NULL CHECK (scope IN ('read','deploy')),
  created_at           timestamptz NOT NULL DEFAULT now(),
  expires_at           timestamptz,            -- NULL = until revoked
  revoked_at           timestamptz
);
-- Uniqueness is partial so a revoked grant never blocks re-granting: re-grants insert
-- a new row; revoked rows are retained history. Scope upgrades replace by revoking the
-- prior grant and inserting the new one.
CREATE UNIQUE INDEX uq_share_grants_active ON sk.share_grants (artifact_id, granted_to_workspace)
  WHERE revoked_at IS NULL;
-- 'read'  = discover/detail/verify/pull. 'deploy' = read + Operator/Gate may resolve
-- for deploy. Grants never grant write. Promotion (curation verified/featured) makes
-- an artifact platform-shared instead of per-grant.

CREATE TABLE sk.curations (
  artifact_id   uuid PRIMARY KEY REFERENCES sk.artifacts(id) ON DELETE CASCADE,
  status        text NOT NULL DEFAULT 'community'
                CHECK (status IN ('community','reviewed','verified','featured','deprecated')),
  reviewer      text,                          -- principal of last transition (Gate/Core id for verified)
  notes         text,
  updated_at    timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE sk.curation_history (
  id           bigserial PRIMARY KEY,
  artifact_id  uuid NOT NULL REFERENCES sk.artifacts(id) ON DELETE CASCADE,
  from_status  text, to_status text NOT NULL,
  actor        text NOT NULL, reason text,
  at           timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE sk.verifications (               -- one row per version; Registry RECORDS, Gate DECIDES
  version_id        uuid PRIMARY KEY REFERENCES sk.artifact_versions(id) ON DELETE CASCADE,
  cosign_status     text NOT NULL CHECK (cosign_status IN ('unsigned','verified','untrusted','error')),
  cosign_details    jsonb,                    -- signers, Fulcio issuer, rekor entry, checked_at
  sbom_digest       text,                     -- SPDX/CycloneDX SBOM blob or attestation digest when supplied (Gate decides whether required)
  sbom_mt           text,
  provenance_digest text,                     -- SLSA v1.0 attestation digest, if publisher supplied
  provenance_status text NOT NULL DEFAULT 'absent'
                    CHECK (provenance_status IN ('verified','untrusted','invalid','absent')),
                    -- DSSE envelope signature + predicate type verified against bundled roots
                    -- BEFORE recording; builder-allowlist enforcement is Gate's
  scan_summary      jsonb,                    -- normalized Trivy summary: {critical:n, high:n, medium:n, low:n, unknown:n, secrets:n, misconfigurations:n, scanned_at, trivy_version}; secrets/match fields redacted at write time
  verified_at       timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE sk.scan_history (                -- append-only re-scan history
  id            bigserial PRIMARY KEY,
  version_id    uuid NOT NULL REFERENCES sk.artifact_versions(id) ON DELETE CASCADE,
  scan_summary  jsonb NOT NULL,               -- same shape as verifications.scan_summary
  scanned_at    timestamptz NOT NULL DEFAULT now()
);
-- verifications.scan_summary always mirrors the LATEST scan_history row (current row =
-- latest); Gate enforces max-result-age policy against scanned_at.

CREATE TABLE sk.referrals (                   -- resolved reference graph
  id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  from_version_id uuid NOT NULL REFERENCES sk.artifact_versions(id) ON DELETE CASCADE,
  kind           text NOT NULL CHECK (kind IN ('tool','mcp','skill','prompt','subAgent')),
  to_name        text NOT NULL,
  to_version     text,                         -- as written by publisher (nullable)
  to_digest      text,                         -- as written by publisher (nullable)
  resolved_version_id uuid REFERENCES sk.artifact_versions(id), -- NULL if kind='tool' (external)
  resolved_digest     text NOT NULL,           -- sha256 recorded at publish; NOT NULL for internal refs
  report_index   int NOT NULL,                 -- position in the validation report
  UNIQUE (from_version_id, kind, to_name, report_index)
);

CREATE TABLE sk.tombstones (
  artifact_id  uuid NOT NULL REFERENCES sk.artifacts(id) ON DELETE CASCADE,
  version_id   uuid REFERENCES sk.artifact_versions(id),   -- NULL = whole artifact
  reason       text NOT NULL CHECK (reason IN ('security','license','author-request','admin','retention')),
  detail       text NOT NULL,
  tombstoned_by text NOT NULL,
  at           timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (artifact_id, coalesce(version_id, '00000000-0000-0000-0000-000000000000'::uuid))
);
```

**Tombstone semantics (§5.1 rule 2):** a tombstone is the only form of "deletion". Tombstoned versions disappear from search/list/resolve by default (`?include_tombstones=true` for admins); pulls of a tombstoned digest return 410 problem+json with the reason **only to callers who satisfy the visibility predicate** — they would have seen the version absent the tombstone; everyone else receives the byte-identical 404 (no cross-workspace existence oracle). "Loud" applies to entitled callers and admins only. The OCI blobs remain (backend retention policy decides physical GC). A tombstone is written to `registry_audit` and emitted as `io.weftplane.artifact.tombstoned`.

### 4.4 Publish machinery, quotas, audit

```sql
CREATE TABLE sk.publish_sessions (            -- two-phase publish (validate -> commit), TTL'd
  id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id   uuid NOT NULL REFERENCES sk.workspace_backends(workspace_id),
  artifact_key   text NOT NULL,               -- '<type>/<name>'
  version        text NOT NULL,
  state          text NOT NULL DEFAULT 'validating'
                 CHECK (state IN ('validating','validated','committed','failed','expired')),
  spec_digest    text NOT NULL,               -- descriptor digest pinned at validate time
  manifest_digest text,                       -- set when blobs are pushed and manifest exists
  validation_report jsonb NOT NULL,           -- machine-readable: referrals, shape, size checks
  requested_by   text NOT NULL,
  created_at     timestamptz NOT NULL DEFAULT now(),
  expires_at     timestamptz NOT NULL,        -- created_at + session TTL (default 30 min, configurable)
  committed_at   timestamptz
);
-- 'validated' is set only when: shape OK, referrals resolved, blobs pushed, quota OK.
-- commit consumes a 'validated' session (single transition, guarded by state check) and
-- rejects sessions where expires_at < now() — an expired-but-unswept session is not
-- committable; the expiry sweeper marks stale validating/validated sessions expired.

CREATE TABLE sk.publish_quotas (
  workspace_id   uuid PRIMARY KEY REFERENCES sk.workspace_backends(workspace_id),
  publishes_per_hour  int NOT NULL DEFAULT 60,
  max_artifact_bytes  bigint NOT NULL DEFAULT 268435456,   -- 256 MiB total per artifact
  max_layer_bytes     bigint NOT NULL DEFAULT 33554432,    -- 32 MiB per layer
  max_layers          int NOT NULL DEFAULT 8,
  max_open_sessions   int NOT NULL DEFAULT 5
);

CREATE TABLE sk.publish_usage (              -- sliding-window counters, pruned hourly
  workspace_id  uuid NOT NULL REFERENCES sk.workspace_backends(workspace_id),
  window_start  timestamptz NOT NULL,        -- top of hour
  publishes     int NOT NULL DEFAULT 0,
  PRIMARY KEY (workspace_id, window_start)
);

CREATE TABLE sk.registry_audit (             -- append-only: INSERT/SELECT only for registry_rw
  id            bigserial PRIMARY KEY,
  at            timestamptz NOT NULL DEFAULT now(),
  actor         text NOT NULL,               -- principal via Core
  workspace_id  uuid,
  action        text NOT NULL,               -- 'publish.validate'|'publish.commit'|'share.grant'|…
  subject       text NOT NULL,               -- '<type>/<name>@<version|digest>'
  outcome       text NOT NULL CHECK (outcome IN ('allowed','denied','error')),
  detail        jsonb,
  request_id    text NOT NULL                -- X-Request-Id, joins to Core/Gate audit
);
```

Registry computes a hash over all `registry_audit` rows in append order on the audit interval (default weekly) and logs the head hash (`RunAuditHead` / `REGISTRY_AUDIT_INTERVAL`). Shipping that hash to an external append-only sink is deployment-side and is not configured by this process or chart in this version.

### 4.5 Search indexes (SLO support)

```sql
-- Text search: FTS + trigram
CREATE INDEX idx_artifacts_fts ON sk.artifacts
  USING gin (to_tsvector('simple',
    coalesce(display_name,'') || ' ' || coalesce(description,'')));
CREATE EXTENSION IF NOT EXISTS pg_trgm;
CREATE INDEX idx_artifacts_trgm ON sk.artifacts
  USING gin ((coalesce(display_name,'') || ' ' || coalesce(description,'')) gin_trgm_ops);

-- Facets
CREATE INDEX idx_artifacts_ws_type ON sk.artifacts (workspace_id, type);
CREATE INDEX idx_artifacts_ws_name ON sk.artifacts (workspace_id, name);
CREATE INDEX idx_versions_artifact ON sk.artifact_versions (artifact_id, published_at DESC);
CREATE INDEX idx_labels_label      ON sk.artifact_labels (label, version_id);
CREATE INDEX idx_curations_status  ON sk.curations (status);
CREATE INDEX idx_verif_cosign      ON sk.verifications (cosign_status);
CREATE INDEX idx_share_grants_to   ON sk.share_grants (granted_to_workspace, artifact_id) WHERE revoked_at IS NULL;
CREATE INDEX idx_sessions_expiry   ON sk.publish_sessions (expires_at) WHERE state IN ('validating','validated');
```

Search query shape: visibility predicate (workspace = caller OR exists share grant OR curation ∈ {verified, featured}) AND facet filters, with FTS `websearch_to_tsquery` OR'd with trigram similarity for fuzzy matching; ranking `ts_rank` + `similarity` blended; cursor = (rank_score, artifact_id) encoded as an opaque cursor (§5.2). Capacity ceiling for this design: ~50k artifacts / ~200k versions before ranking latency breaches p95 < 250 ms (§9) — seam to OpenSearch/Meilisearch behind the `SearchIndex` interface at that scale.

## 5. Interfaces / APIs

### 5.1 C3 referral schema and validation report

**Referral object** (as written by publishers in descriptors):

```json
{ "kind": "mcp", "name": "github-tools", "version": "2.1.0", "digest": "sha256:…" }
```

| Field | Required | Notes |
|---|---|---|
| `kind` | yes | `tool` \| `mcp` \| `skill` \| `prompt` \| `subAgent` |
| `name` | yes | artifact name; resolution is scoped to `(publishing workspace, name, version)` — a same-named artifact from another workspace NEVER satisfies a referral |
| `version` | one of v/d | SemVer; `digest` may be given instead or in addition |
| `digest` | one of v/d | `sha256:…`; when given with `version`, both must match the same version row |
| `kind=tool` special case | — | tools are *capabilities*, not artifacts: `name` is a free string, `resolved_digest` is the digest of nothing — the referral row is recorded with `resolved_version_id = NULL` and `resolved_digest = ''` sentinel `sha256:external`; Gate evaluates tool policy, not the Registry |

The `sha256:external` sentinel is never accepted as a publisher-supplied digest: shape-validation rejects any referral whose `digest` equals it. Sentinel consumers (Gate, Operator) treat `sha256:external` as "no digest — skip comparison" and never include it in digest-sets.

**Validation report** (blob referenced by manifest annotation `io.weftplane.referral-report`, digest recorded; also stored verbatim in `publish_sessions.validation_report`):

```json
{
  "schema": "weftplane.referral-report.v1",
  "status": "failed",
  "checked_at": "2026-11-16T12:00:00Z",
  "workspace": "0f0e…",
  "references": [
    { "index": 0, "kind": "mcp", "name": "github-tools", "requested": {"version": "2.1.0"},
      "status": "resolved", "resolved_version": "2.1.0", "resolved_digest": "sha256:abc…" },
    { "index": 1, "kind": "subAgent", "name": "triage-bot", "requested": {"version": "1.0.0"},
      "status": "missing", "detail": "no version 1.0.0 of agent/triage-bot in workspace; nearest: 1.0.1" },
    { "index": 2, "kind": "skill", "name": "k8s-logs", "requested": {"version": "1.4.0", "digest": "sha256:bad…"},
      "status": "digest-mismatch", "detail": "version 1.4.0 has digest sha256:good…; immutable" }
  ],
  "failures": 2
}
```

Statuses: `resolved` | `missing` (no artifact/name) | `missing-version` | `digest-mismatch` | `tombstoned` | `external` (kind=tool). Publish validation fails (422) if any reference has status ≠ `resolved|external`. Reports are machine-readable per the brief; `wftctl` renders them as a table, Core forwards them in problem+json `detail`.

### 5.2 C2 — Registry REST API (OpenAPI 3.1)

Conventions: RFC 9457 `application/problem+json` errors; opaque cursor pagination (`?limit=` ≤ 100, response `nextCursor` base64 of `(rank, id)`); `Idempotency-Key` replay is honored on inline stage and commit POSTs (other POSTs do not replay); `X-Request-Id` propagated and written to `registry_audit`; all paths under `/v1`; timestamps RFC 3339; digests `sha256:<hex>`.

**Auth:** the Registry never decodes end-user tokens — Core access JWTs carry only `sub, typ, sid, iat/exp` (no authz claims; bindings resolve server-side so stale tokens cannot bypass deny-by-default). Instead, every request carries **forwarded resolved context** as explicit request metadata: `actor_type`, `actor_id`, `workspace_id`, the caller's resolved role for the target scope, and `request_id`. Core brokers all user/CLI traffic and attaches it; Gate service calls (mTLS SPIFFE ids; Operator has no direct C2 access in v1.0 — §7.5) attach their resolved context the same way. Context-less requests are denied (401 `unauthenticated`); the role→operation matrix below keys off the forwarded resolved role, and the Registry re-checks visibility on **every** query path, never accepting a workspace parameter that contradicts the forwarded context. Trusted service identities (SPIFFE allowlist) pass the effective workspace explicitly — Core from orchestration context, Gate from the CR's `weftplane.io/workspace` label — validated against the identity allowlist, logged to `registry_audit` with the asserted workspace, and treated as platform-authoritative.

| Roles → | search/detail | verify status | publish | curation | share grant | admin (quotas, tombstone) |
|---|---|---|---|---|---|---|
| viewer | ✅ | ✅ | — | — | — | — |
| deployer | ✅ | ✅ | — | — | — | — |
| publisher | ✅ | ✅ | ✅ | community→reviewed own; any→deprecated own | — | — |
| approver | ✅ | ✅ | — | reviewed→verified | ✅ | — |
| admin | ✅ | ✅ | ✅ | any | ✅ | ✅ |
| auditor | ✅ | ✅ | — | — | — | — |

The `auditor` role is read-only (search/detail/verification; no publish/curation/grants/admin); auditors may also reach verification reports via Core.

**Endpoints:**

| # | Endpoint | Methods | Purpose |
|---|---|---|---|
| 1 | `/v1/search` | GET | Workspace-scoped search: `q`, `type`, `curation`, `label`, `sig=verified`, facets in response; visibility = own workspace ∪ share grants ∪ platform-shared (verified/featured) |
| 2 | `/v1/artifacts/{artifactId}` | GET | Detail: descriptor, README, versions summary, referrals, verification, curation, share grants (if admin) |
| 3 | `/v1/artifacts/{artifactId}/versions` | GET | Paginated version list (incl. channels pointing at each) |
| 4 | `/v1/artifacts/{artifactId}/versions/{version}/verification` | GET | Signature/SBOM/provenance/scan metadata (consumed by Gate, Operator, `wftctl inspect --verify`) |
| 5 | `/v1/workspaces/{ws}/publish/sessions` | POST | **Phase 1 validate**: shape-validate descriptor, quota check, referral resolution, create session (`validating`); returns session + validation report + push plan (host-ful `repo`, tag, size limits) |
| 5a | `/v1/workspaces/{ws}/publish/stage` | POST | **Inline stage**: strict JSON + EOF body (32 MiB cap); validate descriptor/quota/referrals and base64 layers; create the session before pushing config + layers + digest-only manifest (store failure leaves no backend blobs; push failure marks the session `failed`), then set `validated` (no version/channel tags); 409 `version-conflict` precheck when the version tag points elsewhere; quota caps return 429 `quota-exceeded`; supports `Idempotency-Key` replay (same key + byte-identical payload returns the stored 201 `{session,report}` without new session/usage/audit; different payload returns 409 `idempotency-conflict`); denials/failures audited |
| 6 | `/v1/publish/sessions/{id}/manifest` | PUT | Publisher reports blobs pushed + manifest digest; Registry fetches manifest from backend, verifies against declared spec and limits (including agent `instructionsDigest` vs instructions blob), sets session `validated` (or `failed` with report) |
| 7 | `/v1/publish/sessions/{id}/commit` | POST | **Phase 2 commit**: Core calls after Gate policy passes; rejects sessions with `expires_at < now()` (§4.4); race-safe insert; marks `policy_state='pending'` when the policy pre-check was unavailable (§4.2); backend version/channel tag push; synchronous post-commit verification hook; event emit; idempotent via `Idempotency-Key` |
| 8 | `/v1/publish/sessions/{id}` | GET/DELETE | Session status / cancel |
| 9 | `/v1/artifacts/{artifactId}/curation` | GET/POST | Get / transition curation status (transition graph §5.2); transitions to `verified`/`featured` require cosign verified, `policy_state='clear'`, and a fresh scan; `policy_state='pending'` returns `422 policy-pending` (§4.2) |
| 10 | `/v1/artifacts/{artifactId}/share` | GET/POST/DELETE | Share grants: create `{grantedTo, scope: read\|deploy, expiresAt}`, list, revoke |
| 11 | `/v1/resolve` | GET | Resolve one ref → `{digest, repo, manifestMediaType}`; input `type,name` + (`version` \| `digest` \| `channel`); used by Operator/Gate/CLI at release-write time; respects visibility (deploy scope); responses carry `policy_state` (§4.2); degraded catalog-only mode skips lazy host discovery, so `repo` is host-less only when no external host was configured or previously learned (§6.6) |
| 12 | `/v1/pull-credentials` | POST | Pull credential hint scoped to the resolved repository, TTL ≤ 15 min; all backends return `mode=platform-managed` (native minting not implemented); serves catalog-visible content only (§3.2) |
| 13 | `/v1/workspaces/{ws}/quotas` | GET | Effective publish quotas + current usage |
| 14 | `/v1/admin/tombstones` | POST | Create tombstone (artifact- or version-scoped); GET with `include_tombstones=true` for audit views |
| 15 | `/v1/admin/policy-state` | POST | Set/clear `policy_state` on a version — Core service identity only (§7.5); clearance (retrospective pre-check) is audited |
| 16 | `/metrics` | GET | Prometheus text exposition for registry metrics (§9) |

Verbs not listed are not supported; unknown fields in request bodies are rejected (`400`, `weftplane.io/problems/strict-schema`) — the Registry is a contract endpoint, not lenient.

**Error model** (problem+json, `type` URIs under `https://weftplane.io/problems/registry/`):

| Status | `type` slug | When |
|---|---|---|
| 401 | `unauthenticated` | missing/invalid token or cert |
| 403 | `forbidden` | insufficient role — evaluated BEFORE any existence/visibility evaluation and never dependent on artifact state (body MUST NOT reveal whether the artifact exists in another workspace — same response either way) |
| 404 | `not-found` | invisible or absent; identical response for both (no existence oracle) |
| 409 | `version-conflict` | commit hit existing `(artifact, version)` with a different digest (§4.2); body includes the existing digest |
| 409 | `idempotency-conflict` | inline stage `Idempotency-Key` reused with a different request payload |
| 410 | `tombstoned` | resolve/pull of tombstoned content, for callers satisfying the visibility predicate (§4.3); everyone else receives the byte-identical 404; includes reason + tombstoned_by |
| 422 | `validation-failed` | shape/referral/limit failure; `detail` = validation report |
| 422 | `policy-pending` | curation transition to `verified`/`featured` while `policy_state='pending'` (§4.2) |
| 429 | `quota-exceeded` | publish quota/rate limit (§4.4), including workspace layer/artifact caps (`max_layers`, `max_layer_bytes`, `max_artifact_bytes`); includes `Retry-After` header and the quota key hit |
| 503 | `backend-unavailable` | degraded mode (§3.7) |

**Curation transition graph** (endpoint 9): `community→reviewed` (publisher, own workspace) · `reviewed→verified` (approver/admin; *preconditions*: `cosign_status=verified` — no signature, no verified badge; `policy_state='pending'` ⇒ 422 `policy-pending` (§4.2); a Trivy scan summary younger than `REGISTRY_SCAN_MAX_AGE` (default 7 d) — when `REGISTRY_SCANNER_URL` is configured, the transition triggers a fresh scan first and returns 422 `validation-failed` with a generic detail if it fails, then the store gate requires freshness; scans dated more than 5 minutes ahead of the Registry clock are rejected; without a scanner, the stored scan attachment/result must already be fresh, and publisher-supplied `.scan` attachments are trusted as the scan source — a missing `scanned_at` is normalized to ingestion time (`now`), so the freshness gate reflects when the attachment was ingested rather than when the scan actually ran) · `verified→featured` (admin; same policy-freshness gate) · `any→deprecated` (admin anywhere, or publisher in the artifact's own workspace) · deprecation is reversible via `verified` re-transition only with reviewer action. Role, ownership, and transition legality are checked before any scanner refresh runs. Every transition appends to `curation_history`.

**Events (C11):** the Registry emits CloudEvents on the platform bus — `io.weftplane.artifact.published`, `.verification.updated`, `.curation.changed`, `.shared`, `.tombstoned`, `.tag.reconciled` — envelope per the platform event contract; payload = artifact/version ids, digests, workspace, actor. Events are emitted *after* commit (at-least-once; consumers idempotent on `(artifact, version, event)`). In this repository's in-process implementation they are written to the server event log/handler seam rather than an external broker client.

## 6. Key flows

### 6.1 S1 — Publish (two-phase, hub-and-spoke)

```
 Publisher(wftctl/CI)     Core(hub)              Registry                Gate        OCI backend
        │                    │                      │                     │              │
 1. wftctl publish ───────▶ │                      │                     │              │
 2.                     POST /publish/sessions ───▶│                     │              │
 3.                          │            shape-validate, quota check,    │              │
    │                        │            resolve referrals ─────────────│───read──▶    │
 4.                          │◀── 201 session(validating) + report + push plan           │
 5. push config+layers (direct OCI) ─────────────────────────────────────────────────▶ │
 6. PUT /publish/sessions/{id}/manifest ────────────▶ Registry fetches manifest,       │
    │                        │            verifies vs declared spec → 'validated'       │
 7. Core policy step: POST /policies/evaluate ─────▶│                     │              │
    │                    │                      │     │──── signature/policy check ──▶ │
 8. Gate verdict ──▶ deny: Core marks session 'failed', 422 → publisher gets report
 9. allow: POST /publish/sessions/{id}/commit ─────▶ race-safe INSERT,        │
    │                        │            push v<version> + channel tags ────────────▶ │
10. commit DB rows, emit io.weftplane.artifact.published, 201 version resource
```

Numbered: (1) `wftctl publish agent -f agent.yaml` builds descriptor + layers, computes digests, calls **Core** (never Gate directly — §3.7). (2) Core forwards to Registry *validate*; Registry shape-validates against §3.4, checks `publish_quotas`/`publish_usage`, resolves every referral within `(workspace, name, version)` and writes the report. (3) Registry returns a push plan: host-ful target repo `<backend-external-host>/<backend-ns>/weftplane/<type>/<name>` (adapter paths stay host-less), tag `v<version>`, layer limits. The external host comes from `REGISTRY_BACKEND_EXTERNAL_HOST` when configured, otherwise from the backend; backends that discover it lazily (ECR token refresh `proxyEndpoint`) are initialized before session/push-plan or stage responses, and a missing host fails with 503 `backend-unavailable`. (4–5) Publisher pushes blobs **directly to the backend** using platform-managed backend credentials; Registry never proxies blob traffic and does not mint session-scoped push credentials (§3.2). (6) Publisher reports the manifest digest; Registry fetches the manifest from the backend and reconciles it against the declared spec (digests, sizes, media types, layer count), also verifying an agent descriptor's `instructionsDigest` against the pulled instructions layer blob — any divergence fails the session with a report. Manifest PUT proxying is not implemented. **Inline alternative:** `POST /v1/workspaces/{ws}/publish/stage` accepts the descriptor and strict-base64 layers in one 32 MiB-cap strict-JSON (EOF-enforced) request, applies the same validation rules, checks allowed/unique/required layers and caps (workspace caps return 429 `quota-exceeded` with `quotaKey` and `Retry-After`), requires the agent `instructionsDigest` to match the decoded instructions layer, pushes config/layers and a digest-only manifest (layers ordered canonically: readme first, then instructions, license, evals, assets; annotations created/version/name/type/workspace), prechecks the version tag for 409 conflict, and leaves a `validated` session without pushing tags; commit then tags it normally. The session row is created before any backend push, so a store failure leaves no orphan blobs and a push failure marks the session `failed`; denials and failures are audited. With `Idempotency-Key`, the keyed response envelope is stored after success: a retry with a byte-identical payload replays the stored 201 `{session,report}` without creating another session or bumping usage/audit, while a different payload returns 409 `idempotency-conflict`. (7–8) Core calls Gate for policy (signature requirements, license, scan thresholds per C5); a deny marks the session `failed` — the publisher receives the policy report, not an internal error. (9) On allow, Core commits: the session must not be expired — `expires_at < now()` rejects in addition to the state check; when Core's policy pre-check was unavailable, Core marks the version `policy_state='pending'` at commit; the INSERT is `ON CONFLICT DO NOTHING` + digest precheck (concurrent publish of the same `(name, version)` → exactly one wins, loser gets 409 `version-conflict`); the Registry's adapter — the only actor that pushes tags — pushes the version tag (immutable) and requested channel tags. (10) Catalog rows (artifact, version, labels, referrals, tags) and audit rows land in one transaction; the `published` event is emitted after commit. The OCI tag push happens *before* the DB commit so a tag never exists without a catalog row for longer than a retry window (crash between them → reconciliation job repairs missing tags from the session record).

Verification hooks run synchronously *after* commit in the commit request (and again on promotion/rescan), gated by `REGISTRY_HOOK_CONCURRENCY`; the semaphore wraps the entire verification hook (cosign, SBOM, provenance, and scan work for one version), and promotion scan refreshes share the same cap: cosign verification (sigstore bundle with configured roots/keyring, or legacy payload+signature against the keyring), SBOM attachment recording (SPDX/CycloneDX presence; Registry does not itself require SBOM for agent/mcp — Gate decides), SLSA provenance validation from `.att` attachments (DSSE/Sigstore-bundle signature and predicate type verified before recording; the provenance subject digest must match the artifact manifest digest; statuses `verified|untrusted|invalid|absent`), and scan ingestion from `.scan` attachments or a configured scanner HTTP hook. Scan summaries are normalized from Trivy `Results` and redacted at **write time** (sensitive keys/`match`, URL credentials, inline secrets, private keys, 256 KiB cap) before storage; findings/summaries carry redaction markers, never raw discovered secrets. Without `REGISTRY_SCANNER_URL`, publisher-supplied `.scan` attachments are trusted as the scan source and a missing `scanned_at` defaults to ingestion time (`now`), so the freshness gate reflects when the attachment was ingested, not when the scan actually ran; future `scanned_at` beyond the 5-minute clock skew is rejected. With a configured scanner, scanner output is normalized and redacted the same way. Governance metadata is recorded in `verifications` and a budgeted re-scan sweep refreshes missing or stale results (older than `REGISTRY_RESCAN_AGE`, budget `REGISTRY_SCAN_BUDGET`, per-target `ScanTimeout`, overall sweep timeout covering the budget) appending to `scan_history` (current row = latest); promotion to `verified`/`featured` refreshes the scan when a scanner is configured and gates on the store's freshness check. Gate treats "not yet scanned" per its policy (fail-closed is Gate's call).

### 6.2 S2 — Discover / inspect (`wftctl inspect --verify`)

```
 wftctl                 Core                  Registry               OCI backend     Rekor/Fulcio
   │  search "sre" ─────▶│ GET /v1/search ─────▶│ (visibility: own ∪   │               │
   │◀─ table + facets ───│◀─────────────────────│  shared; scoped SQL) │               │
   │  inspect agent/sre-assistant --verify      │                      │               │
   │────────────────────▶│ 4: verification ───▶│ cosign metadata      │               │
   │◀─ descriptor, refs, verification ──────────│                      │               │
   │  local verify: pull manifest+layers by digest ──────────────────────────▶        │
   │  cosign verify --bundle/--keyless locally (bundled roots) ──────────────────────▶│
   │  SBOM diff vs previous version (local spdx diff)                                  │
```

`inspect --verify` is **client-side**: `wftctl` pulls blobs by digest from the backend (using platform-managed pull credentials; `/pull-credentials` returns a platform-managed hint), runs cosign locally against bundled Fulcio/Rekor roots (works offline/air-gapped — S6), and diffs the SBOM against the previously pinned version. The Registry's `verifications` row is advisory context; the local check is authoritative for the operator at that moment. Exit codes: 0 verified, 1 verification failed, 2 unsigned (with actionable message pointing at the artifact's verification endpoint).

### 6.3 Share grant + cross-workspace pull

```
 Approver (ws A)          Core                Registry                Operator/CLI (ws B)
   │ POST /artifacts/{id}/share ──▶ POST ─────▶│                       │
   │   {grantedTo: B, scope: deploy}           │ role check (approver),│
   │◀── 201 grant ─────────────────────────────│ INSERT share_grants,  │
   │                                           │ audit + .shared event │
   │                                           │                       │
 B deployer runs deploy of sre-assistant@sha256:…                          │
   │                    resolve (C2 #11) ─────▶│ visibility check:     │
   │                    │                      │ grant (scope deploy)? │
   │                    │                      │ OR curation verified/ │
   │                    │                      │ featured → allowed    │
   │                    │◀── {digest, repo} ───│ (deny = 404, no       │
   │                    │                      │  existence oracle)    │
   │                    │                      │                       │
   │ pull blobs by recorded digest ────────────────────────────────────▶│
```

Rules: grants are per-artifact (not per-name-pattern); `deploy` implies `read`; visibility for resolution is `own ∪ granted(deploy) ∪ curation ∈ {verified, featured}` — read paths use `granted(read)`. Grant creation requires approver/admin in the *granting* workspace and records `granted_by`; revocation is immediate (next resolve fails). Cross-workspace *referral resolution* at publish time never uses grants: referrals resolve only within the publishing workspace; the report says `missing` otherwise.

### 6.4 Channel resolution (release-write time only)

```
 Core/CLI writing AgentRelease           Registry                     OCI backend
   │ resolve type,name,channel=stable ──▶│                             │
   │   (C2 #11; deploy visibility)        │ read channel tag ─────────▶│
   │◀── {digest, resolvedTag, resolvedAt} ────── tag → digest            │
   │ write AgentRelease with spec.name + annotations.weftplane.io/digest │
```

Exactly once, at CRD-write time. Runtime components (Operator, Gate, kagent) read only `annotations.weftplane.io/digest`; nothing ever re-resolves a channel after write. Registry records the resolution event in `registry_audit` with `resolvedTag` for traceability. If a channel tag is later moved, already-written releases are unaffected.

### 6.5 Tombstone + retention job

| Step | Actor | Action |
|---|---|---|
| 1 | Admin (or automated security feed via Core) | `POST /v1/admin/tombstones {artifactId, versionId?, reason, detail}` — requires admin role; writes `tombstones` + `registry_audit`, emits `.tombstoned` |
| 2 | Registry (immediate) | Version drops out of search/resolve; resolves return 410 with reason |
| 3 | Retention job (nightly) | **Not yet automated:** tombstoned versions' backend channel tags are not deleted by the retention job in this version. `DeleteTag` exists for channel tags only (Harbor implements it; `distribution`/GHCR and ECR return `ErrUnsupported`), and the Registry never deletes version tags or blobs (physical GC is the backend's policy). Operators can retag/delete backend channel tags manually. |
| 4 | Retention job (nightly) | Failed/expired sessions older than 7 days are pruned; `publish_usage` windows older than 48 h are pruned |
| 5 | Reconciliation job (hourly) | Marks `validating`/`validated` sessions past TTL `expired`; scans committed sessions (newest first) and repairs missing OCI version/channel tags from the session record (`io.weftplane.artifact.tag.reconciled`), logging tag drift rather than failing sessions |

### 6.6 Backend failover — degraded read-only catalog mode

```
 Registry health probe: OCI backend Ping (HEAD /v2/) every 10 s
   ├─ up:    normal operation
   └─ down:  set degraded=true (atomic config flag)
             ├─ read paths (search/detail/verify): served from Postgres,
             │   responses carry X-Weftplane-Degraded: catalog-only
             ├─ resolve: serves catalog digest + repo without a live backend tag check;
             │   skips lazy external-host discovery (ECR token refresh), so repo is
             │   host-less only if no host was configured or learned before degrade;
             │   response carries X-Weftplane-Degraded: catalog-only
             ├─ publish/commit/credentials: 503 problem+json backend-unavailable
             └─ metrics: registry_degraded=1 (alerting rules are deployment-side)
   └─ up again: clear flag; the hourly reconciliation job repairs missing tags and logs drift
```

Gate and Operator treat the degraded header per *their* fail-closed policies (they may refuse deploys when metadata is stale — that is their decision, not the Registry's).

## 7. Security considerations

Least-privilege defaults throughout; this section is written to be auditable against the platform threat model (workspace-scoped visibility, service-identity mTLS, mechanical immutability, publish quotas, and append-only audit).

### 7.1 Signature verification algorithm

Registry-side (hook, records into `verifications` — Gate decides policy, D6):

1. Locate signature material via the cosign attachment conventions: the legacy `<sha256>-<hex>.sig` tag (image manifest; every layer is an independent bundle candidate) and the cosign 3.x referrers index at `sha256-<hex>` (each child manifest's layers). There is no live Rekor-by-digest lookup; the Registry evaluates only attachments present in the backend. SBOM/provenance/scan attachments are discovered separately via `.sbom`/`.att`/`.scan` tags and the bare `sha256-<hex>` referrers index, classified by artifact type/media type and content.
2. **Bundle path**: accept sigstore bundle media types v0.1–v0.3 with a DSSE envelope of the expected payload type. Verify the certificate chain to the configured Fulcio root pool (validated at the tlog entry's integrated time when present), check the signer SAN against the configured identity regexp when set, and require the signed payload to attest the manifest digest. When Rekor public keys are configured, require a valid inclusion proof/checkpoint from an entry whose canonicalized body binds this envelope's signature; with no Rekor keys configured the tlog gate is skipped.
3. **Key path** (self-hosted, air-gapped): verify legacy payload+signature pairs (PAE over `simplesigning`) or a bundle carrying a public-key key hint against operator-supplied keyring public key(s) — no network.
4. Outcomes → `cosign_status`: `verified` (all checks pass) | `untrusted` (signature material present but chain/identity/tlog/payload check fails — recorded, *not* silently dropped) | `unsigned` (no signature attachment found) | `error` (hook failure, discovery failure, or signature material present with no verification roots configured — recorded as error, never as `unsigned`).

Missing/untrusted signatures are **recorded facts**, not rejections: the Registry never blocks a publish on signature (Gate/Core policy does, fail-closed). But *setting curation `verified` requires `cosign_status='verified'`* (§5.2) — the trust signal is coupled to promotion. Offline/air-gapped: verification uses configured roots/keyring only; no network calls are made by the verifier. There is no automatic retry of `error` hooks in this version; the commit/promotion hook can be re-run by a new commit, promotion, or the rescan sweep (which refreshes scan summaries only).

### 7.2 DoS and resource limits

| Vector | Control |
|---|---|
| Oversized bodies | Hard `Content-Length` caps per endpoint: descriptor 1 MiB, README 512 KiB, license 256 KiB, evals 4 MiB, assets 8 MiB, inline stage 32 MiB; request bodies > cap rejected 413 *before* parse |
| Layer bombs | ≤ 8 layers; per-layer ≤ 32 MiB and total ≤ 256 MiB enforced at validate AND re-checked against the fetched manifest (§6.1 step 6) — declared sizes that mismatch actual blobs fail the session; workspace caps on inline stage / manifest attach return 429 `quota-exceeded` (`max_layers`, `max_layer_bytes`, `max_artifact_bytes`) |
| Referral explosion | ≤ 100 referrals; resolution is a single indexed query set, N+1 prevented; report capped at 1 MiB |
| Publish floods | Per-workspace quotas (§4.4): `publishes_per_hour`, `max_open_sessions` (default 5), plus layer/artifact caps — session creation or stage/manifest over quota → 429 + `Retry-After`; sliding window in `publish_usage` |
| Search cost | `limit` ≤ 100; `q` ≤ 256 chars; FTS query planner pinned via statement timeout (250 ms) — slow queries return partial facets with `truncated: true` rather than saturating Postgres |
| Session exhaust | `validating` sessions TTL 30 min; expiry sweeper hourly; per-workspace open-session cap counted in quota check |

### 7.3 Input strictness

- **Media types**: config must be exactly `application/vnd.weftplane.<type>.v1+json`; layer types from the §3.5 allowlist; anything else → 422. No wildcard accepts, no silent version bumps (`v1+json` ≠ `v2+json`).
- **OCI repo names / tags** (path traversal): `<name>` and `<tag>` validated against the §3.3/§3.6 regexes *before* any backend call; `..`, `/`, `\`, control chars, percent-encoding, and leading `-` rejected; the adapter additionally URL-encodes repo paths so even a bug upstream cannot traverse (`weftplane/<type>/<name>` is always the exact path shape).
- **Descriptor JSON**: parsed strictly (unknown fields rejected — `weftplane.io/problems/strict-schema`); `annotations` keys must be reverse-DNS; label charset enforced at DB level too (constraint in §4.2).
- **skill assets tar**: entries must be relative, no `..` segments, no absolute paths, no device/symlink escapes; checked at push *and* pull (defense in depth; a malicious tar is also inert because consumers extract with the same validator).
- **No secrets in bundles**: shape-validation flags descriptor fields whose keys match secret-ish patterns (`password`, `token`, `apiKey`, `privateKey`, `credentials`) and *fails* publish with a report entry (Registry shape-validates; CEL-shaped enforcement at deploy is Gate's job). Values are never scanned heuristically beyond this — the rule is structural, deterministic, and documented in the descriptor spec.

### 7.4 Visibility enforcement

- Every query path composes the visibility predicate in SQL (§4.5); there is **no** code path that fetches an artifact without it, enforced by a repository-layer wrapper that *requires* the caller to pass a visibility context (own workspace, grant set, shared set).
- 404 for "not visible" and "not found" are byte-identical → no existence oracle for cross-workspace probing.
- `/resolve` for deploy checks grant `scope=deploy` or platform-shared; `/resolve` for release-write by CLI uses the caller's token workspace.
- Share grants grant *read/deploy*, never write; curation transitions and grants require the role matrix (§5.2) — a viewer in ws A cannot grant themselves anything in ws B.
- Tombstoned content: invisible by default; 410 with reason on direct digest resolve **only for callers who satisfy the visibility predicate** (they would have seen the version absent the tombstone) — everyone else gets the byte-identical 404; "loud" applies to entitled callers and admins only.

### 7.5 Transport, identity, database

| Layer | Control |
|---|---|
| Transport | Chart supports server TLS via `WEFTPLANE_TLS_CERT`/`WEFTPLANE_TLS_KEY`. Client-certificate (mTLS) validation and SPIFFE identity checks are expected at the mesh/ingress; this binary does not enforce client certs itself. Forwarded-context headers are trusted, so external traffic must be stripped/authenticated by the mesh. The chart's optional NetworkPolicy defaults to allowing ingress from core, gate, and Helm test pods on the service port and egress to DNS, Postgres (`app.kubernetes.io/name: weftplane-postgres`, the umbrella embedded datastore label; override `networkPolicy.egress` for a differently labeled or cross-namespace Postgres), the OCI backend, and TCP/443 to all IPv4 destinations (`0.0.0.0/0`) for upstream OCI/ECR/scanner TLS (destination-open by design, not fail-closed; narrow `networkPolicy.egress` in production). The ingress allowlist includes `app.kubernetes.io/component: test`, which admits Helm test pods. Plain `podSelector` peers (core, gate, Helm test, Postgres, OCI backend) only match pods in the Registry's own namespace; cross-namespace deployments must add `namespaceSelector` rules (the default DNS rule already spans namespaces). |
| DB role | `registry_rw`: CREATE/USAGE on schema `registry` only; no other schema; `registry_audit` additionally restricted (INSERT/SELECT — no UPDATE/DELETE); the process computes and logs the audit head hash on schedule (§4.4) but does not ship it to an external sink |
| Credentials | Backend credentials in K8s Secrets, referenced by config; never logged, never returned by C2. Native short-lived token minting is not implemented; `/pull-credentials` returns `mode=platform-managed` (§3.2) |
| Audit | Every state-changing C2 call writes `registry_audit` with `request_id`; joins to Core/Gate audit chains for the full publish decision trail |

### 7.6 Supply-chain guidance for publishers

Publishers SHOULD: sign with cosign keyless (Fulcio/Rekor) or bundle; attach SPDX 2.3 SBOM (required for `verified` curation on agent/mcp); attach SLSA v1.0 provenance; pin `container.image` digests in MCP descriptors; run Trivy themselves before publish. The Registry records all of it; Gate's policy set decides what is *required* for deploy in a given workspace. `wftctl publish` offers `--sign`, `--sbom`, `--provenance` flags that wire these steps in one command.

## 8. Testing strategy

| Suite | Covers | Detail / status |
|---|---|---|
| **C2 contract tests** | REST API | Hand-written `tests/contract` suite plus `internal/registry` HTTP tests: role/forwarded-context matrix, byte-identical 404/403 behavior, RFC 9457 problem shapes, strict schema (including trailing-JSON rejection), cursor/limit edges, idempotent commit and inline-stage replay/conflict, inline-stage session-first/quota caps/external-host init, quotas/429, degraded mode, curation, sharing, tombstones, policy state, pull credentials. It is not generated from OpenAPI; `tests/conformance` includes an OpenAPI parse/drift guard. |
| **C3 conformance** | Artifact spec | Implemented in `tests/conformance`: golden descriptors for all 4 types, manifest/rejection matrix, tag/naming/layer rules, referral-report goldens and violations, descriptor size cap, schema drift guard, OpenAPI parse test. |
| **OCI backend conformance matrix** | Adapters | Shared matrix (`internal/oci/conformance_test.go`) runs in-memory on every `go test`, covering push/pull, tag resolution and version-tag immutability, signature lookup, and SBOM/provenance/scan attachment discovery. Fake-registry adapter tests (`internal/oci/adapters_test.go`) run on every `go test` against an in-process OCI registry: distribution, GHCR bearer challenge (asserting upload auth), Harbor tag delete, cross-host upload credential omission, and ECR SigV4 token refresh plus pre-minted token/error paths. Live tests are **opt-in via environment variables** — `REGISTRY_TEST_DISTRIBUTION`, GHCR (`REGISTRY_TEST_GHCR=1` + credentials/namespace), Harbor (`REGISTRY_TEST_HARBOR_URL`), ECR (`REGISTRY_TEST_ECR_URL` + SigV4 or pre-minted token), and LocalStack ECR (`REGISTRY_TEST_LOCALSTACK_ECR_URL`). There are no testcontainers fixtures or nightly CI real-account runs wired in this repository; native tag-immutability configuration and credential minting are not implemented and therefore not tested. |
| **Helm chart validation** | Chart | CI runs `helm lint chart` and `helm template` scenarios (default, TLS, inline verification roots, backend/ECR secret wiring, `imagePullSecrets`, `service.type`, disabled NetworkPolicy, and identity-only roots failing rendering). Render-time validation additionally rejects `embedded.enabled=true` unless `backend.kind=distribution` and rejects malformed `image.digest`/`embedded.image.digest` values (`sha256:<64 lowercase hex>`). The embedded scenario asserts the hardened `weftplane-oci` Deployment (security contexts, single-pod rollout strategy `maxSurge: 0`/`maxUnavailable: 1`, `/tmp` `emptyDir`, no SA token) and PVC (`helm.sh/resource-policy: keep`), and the default render asserts no `weftplane-oci` Deployment/PVC is emitted. No cluster install is performed in CI. |
| **Referral validation unit tests** | §5.1 | Workspace-scoped resolution (same-named artifact in another workspace → `missing`), digest mismatch fail-closed, deterministic report covered by store tests and referral goldens in `tests/conformance`; CLI table goldens live in the CLI repository. |
| **Immutability race tests** | §4.2 | Store tests cover concurrent same-`(name, version)` commits with single-winner conflict behavior (memory every run; Postgres when `REGISTRY_TEST_DSN` is set); HTTP tests cover 409 `version-conflict` digest body. Reconciliation queries are unit-tested in memory store; live crash-window repair is exercised through `Reconcile` unit tests, not a fault-injection cluster test. |
| **Visibility scoping tests** | §4.5 | Cross-workspace leak attempts across search/list/resolve/detail with private, granted, verified, and tombstoned artifacts assert byte-identical 404s and no existence oracle; grant revoke immediate effect; context-less requests denied. Memory store runs standalone; Postgres visibility tests are env-gated. |
| **Verification pipeline** | §4.3/§7.1 | `internal/verify` tests cover valid/invalid bundles, chains, identities, tlog binding, provenance, and root loading; `internal/registry` tests cover attachment ingestion, scanner normalization/redaction (including missing-`scanned_at` ingestion-time default), scan freshness gate on curation, `scan_history` idempotency, and metrics; `internal/store` tests cover zero-now and future-skew freshness checks. |
| **Quota/rate tests** | §4.4 | 429 + `Retry-After` + `quotaKey`, per-workspace isolation, open-session cap, and quota counters are covered by contract/store tests; hour-boundary behavior is covered by the window-start logic tests (no time-travel load test). |
| **Load test** | §9 SLO | Not present in this repository; the p95 < 250 ms @ ≤ 10k artifacts target remains an SLO to validate with an external k6/load harness. |
| **CLI golden tests** | C10 | Owned by `weftplane-cli`, not this repository. |

Test data is generated, never real-world artifacts. Standalone `go test ./...` requires no cluster or external registry; live backend tests run only when their environment variables are set.

## 9. Deployment / operations

| Aspect | Value |
|---|---|
| Image | `ghcr.io/weftplane/weftplane-registry:<v>`, multi-arch amd64/arm64; optional `image.digest` (`sha256:<64 lowercase hex>`) pins the rendered reference as `repository:tag@digest`. The release workflow (shared `component-release.yml` in `weftplane/weftplane`, invoked by `.github/workflows/release.yml`) builds/pushes the image and chart; images are keyless cosign-signed with SPDX JSON SBOM and SLSA-lite provenance attestations (verified in-workflow), the OCI chart is keyless cosign-signed, and a GitHub release is created with the chart package attached. |
| Chart | `weftplane-registry` Helm chart (OCI in GHCR); values cover backend kind (`memory`/`distribution`/`ghcr`/`harbor`/`ecr`) + secret refs + optional `backend.externalHost` (`REGISTRY_BACKEND_EXTERNAL_HOST`), Postgres DSN (schema `registry`), quotas, publish session TTL, verification roots/scanner/max scan age/hook concurrency, jobs, ServiceAccount, NetworkPolicy, probes, TLS, `imagePullSecrets`/`service.type`, and `image.digest` pinning. The chart also owns the optional embedded OCI distribution registry (`embedded.enabled=true`, requires `backend.kind=distribution`): it renders Deployment/Service/PVC `weftplane-oci` (Service port 5000) with the umbrella `app.kubernetes.io/name: weftplane-oci` / `app.kubernetes.io/instance` labels (so existing objects are adopted in place), defaults `REGISTRY_BACKEND_URL` to `http://weftplane-oci:5000` when `backend.url` is empty, and pins `registry:2.8.3` by multi-arch index digest (`embedded.image.digest`, default `sha256:a3d8aaa63ed8681a604f1dea0aa03f100d5895b6a58ace528858a7b332415373`); `embedded.persistence.*` and `embedded.resources` configure the PVC and pod. The embedded workload is hardened: non-root UID/GID `65534` with `fsGroup: 65534`, read-only root filesystem, `capabilities.drop: ["ALL"]`, `allowPrivilegeEscalation: false`, `RuntimeDefault` seccomp, `automountServiceAccountToken: false`, a `/tmp` `emptyDir`, and a single-writer rollout (`maxSurge: 0`, `maxUnavailable: 1`) that does not create the replacement pod until the old one is marked unavailable, for the `ReadWriteOnce` PVC; the `weftplane-oci` PVC is annotated `helm.sh/resource-policy: keep` so uninstall retains registry data (manual deletion/reuse on reinstall; CSI drivers not honoring `fsGroup` may require a pre-chowned volume). CI lints and template-renders the default and scenario values without a cluster. |
| Ports | Default `:9443`; TLS is config-gated via `WEFTPLANE_TLS_CERT`/`WEFTPLANE_TLS_KEY` (T0 chart profile overrides `PORT` to `:8080` with TLS off; client-cert/mTLS validation is expected at the mesh/ingress). |
| Topologies | T0: embedded `distribution` registry (`embedded.enabled=true`) + bundled Postgres; T1/T2: customer backend (GHCR/Harbor/ECR) + platform Postgres; S6 air-gap: local `distribution` mirror + bundled roots (§7.1) |
| SLOs | Target: search p95 < 250 ms @ ≤ 10k artifacts; pull-path availability 99.95% (resolve + credentials — blob availability is the backend's SLO); catalog PITR RPO 15 min / RTO 1 h (platform design §11). No load-test harness is included in this repository. |
| Metrics | `/metrics` exposes `registry_search_duration_seconds{outcome}` (histogram), `registry_publish_sessions{state}` (gauge), `registry_degraded` (gauge), `registry_quota_rejections_total{quota}` (counter), and `registry_verification_results_total{status}` (counter). Alert rules (e.g. degraded > 5 min, commit failure rate, hook backlog) are deployment-side and not shipped as chart PrometheusRule resources. |
| Degraded mode | §6.6; runbook: check backend probe, fail over backend endpoint (chart value), inspect hourly reconciliation logs for tag drift/repair |
| Backups | Postgres PITR per platform backup policy; `registry` schema is the sole state — backend blobs are *not* backed up by us (they are the customer's registry content; documented) |
| Jobs | In-process scheduler (`REGISTRY_JOBS_ENABLED`, default on): expiry sweeper (hourly), retention prune (nightly: sessions > 7d, usage windows > 48h), reconciliation (hourly; expires stale sessions, repairs missing tags, logs drift), budgeted re-scan sweep (nightly; scanner HTTP hook), weekly audit head-hash calculation (logged). Each job runs in its own goroutine (one goroutine per job, so a sweep never overlaps itself) with its own timer and timeout, so the long rescan sweep cannot block expiry/retention/reconcile/audit; an in-flight job context is canceled on shutdown and `Server.Stop` waits for the scheduler and its goroutines to exit (bounded by a 5s fallback). Each sweep has a per-job timeout (default 5 min); the rescan sweep gives each target scan its own timeout (default 2 min) and an overall cap of `budget × 2 min + 5 min`, so one slow scan does not truncate the rest of the sweep. Verification/scanning hooks run synchronously on commit/promotion and in the rescan sweep, capped by `REGISTRY_HOOK_CONCURRENCY`; they are not separate K8s Jobs. |
| Keys/roots | Fulcio root + Rekor pubkey + keyring PEMs and optional identity regexp are loaded at startup from `REGISTRY_VERIFICATION_ROOTS` (chart secret `verification-roots` rendered inline or supplied via `verification.existingSecret`). Rotation requires updating the Secret and restarting pods; verification is not automatically re-run on root rotation (the rescan sweep refreshes scan summaries only). With no trust anchors, signature material records `cosign_status=error`; provenance attachments with no keyring/roots record `untrusted` (structural/predicate errors record `invalid`). |

## 10. Risks

| # | Risk | Impact | Mitigation |
|---|---|---|---|
| R1 | Backend quirks leak into contracts (tag immutability, repo-name rules differ) | Contract drift, adapter sprawl | B1 rule (§3.2): quirks confined to adapters; shared conformance plus fake-registry adapter tests run on every `go test`, while live backend tests are opt-in manual checks and do not gate release; unsupported features degrade explicitly (documented immutability gap) |
| R2 | Postgres FTS hits the ~50k ceiling earlier than modeled | Search SLO breach | Statement timeout + partial facets (§7.2); `SearchIndex` seam keeps swap cheap; usage metric `registry_search_duration` alerts at p80 > 150 ms |
| R3 | Two-phase publish orphaned sessions / partial pushes (publisher dies mid-flow) | Backend garbage, stuck artifacts | TTL + expiry sweeper + reconciliation job (§6.5); committed-session tag-drift repair; quota caps bound the garbage |
| R4 | Verification hook backlog (Trivy on many large artifacts) | Stale verification metadata | Synchronous hooks with `REGISTRY_HOOK_CONCURRENCY` cap and a budgeted nightly rescan sweep; `verified` curation requires completed cosign verification plus a fresh scan (§5.2); Gate policy decides how to treat "not yet scanned" |
| R5 | Workspace mirror drift between Core and Registry | Publish blocks or misrouted visibility | Fail-closed on missing mapping (§4.1); mirror population is Core/deployment-side (event-driven sync/refresh is not implemented in this repository); Registry never creates workspaces |
| R6 | Cross-repo dependency: the Gate policy API (C5) used by Core for publish orchestration | Integration slip | Registry's contract is policy-agnostic (Core sequences); the C5 contract is defined by the Gate component design (§11) |
| R7 | Direct-to-backend pushes exceed Registry's view (out-of-band pushes to `weftplane/**` repos) | Catalog/backend divergence | Documented operator rule: `weftplane/` repo prefix is Registry-managed. The reconciliation job repairs missing tags for committed sessions and logs drift; detection/alerting of uncataloged manifests is not implemented in this repository. |

## 11. Open questions

| # | Question |
|---|---|
| 1 | Should the Registry offer an optional *platform signing service* (signing on behalf of workspaces with per-workspace keys) in a future release? Publishers currently bring their own cosign setup. |
| 2 | ECR adapter: native tag immutability is not configured by the adapter; operators may set immutable tags on ECR repositories. ECR has no tag-only delete API (BatchDeleteImage removes image and tags), so `DeleteTag` fails closed with `ErrUnsupported`; tombstone channel-tag cleanup is not automated here. |
| 3 | Publish orchestration (§6.1 step 7) assumes Core can evaluate signature-requirement and scan-threshold policies; that policy surface is defined by the Gate component design ([design-gate.md](https://github.com/weftplane/weftplane-gate/blob/main/docs/design-gate.md)) and must remain aligned with it. |
| 4 | Search ranking blend weight (`ts_rank` vs `similarity`) — tune after load testing with realistic artifact names. |
| 5 | Do prompts/skills need SBOM/provenance (agent/mcp require them per §4.3)? Assumed not required in v1.0. |

