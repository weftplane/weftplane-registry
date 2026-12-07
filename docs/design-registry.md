# Weftplane — Registry Design

> Design record for weftplane-registry. Platform-wide context: [design-platform.md](https://github.com/weftplane/weftplane/blob/main/docs/design-platform.md). Sibling records: [design-core.md](https://github.com/weftplane/weftplane-core/blob/main/docs/design-core.md), [design-operator.md](https://github.com/weftplane/weftplane-operator/blob/main/docs/design-operator.md), [design-gate.md](https://github.com/weftplane/weftplane-gate/blob/main/docs/design-gate.md), [design-fleet.md](https://github.com/weftplane/weftplane-fleet/blob/main/docs/design-fleet.md), [design-gateway.md](https://github.com/weftplane/weftplane-gateway/blob/main/docs/design-gateway.md), [design-lens.md](https://github.com/weftplane/weftplane-lens/blob/main/docs/design.md), [design-cli.md](https://github.com/weftplane/weftplane-cli/blob/main/docs/design-cli.md).

---

## 1. Purpose

The Registry is Weftplane's system of record for **distributable AI artifacts**: agents, MCP servers, skills, and prompts. It answers three questions with cryptographic confidence:

1. **What exists?** — a searchable catalog of artifacts, scoped to the caller's workspace plus platform-shared artifacts.
2. **What exactly is in it?** — content-addressed OCI artifacts with Weftplane config media types (platform design §5.1), a structured descriptor per type, and a fully resolved referral graph (every internal reference pinned to a digest at publish time).
3. **Can I trust it?** — recorded verification metadata (cosign signature, SPDX 2.3 SBOM, SLSA v1.0 provenance, Trivy scan summary) that Gate and the Operator consume at deploy time. The Registry **records** this metadata; it never **decides** policy — that is Gate's job, orchestrated by Core.

Storage is delegated to **any OCI 1.1-compliant registry backend** (GHCR, Harbor, ECR, `distribution/distribution`, a JFrog Artifactory). Weftplane adds no blob store of its own. The catalog, curation, search, and governance metadata live in the `registry` schema of the platform Postgres, of which the Registry is the **single writer**.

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
- **Backend adapter** (§3.3): thin OCI 1.1 client to the configured backend; the Registry *never proxies blob traffic through itself* — publishers and readers talk to the backend directly, using scoped credentials obtained through the adapter.
- **Hooks**: cosign verifier, SBOM/provenance validators, and a Trivy scan job runner that write results into the `registry` schema.

### 3.2 Backend abstraction

| Concern | Approach |
|---|---|
| Interface | Go interface `OCIBackend` with `Push/Pull/BlobExists/ResolveTag/DeleteTag/RepoExists` and `Credentials(scope)` — exactly one implementation per backend, selected by config |
| Supported backends (v1.0) | `distribution` (local/kind, T0/T1), GHCR, Harbor, AWS ECR — all OCI 1.1; conformance matrix in §8. `distribution` applies to T0/T1 (T2 is multi-cluster). |
| Repo creation | Repos are created implicitly on first push where the backend allows; on GHCR the repo maps to an org package — the adapter maps Weftplane naming (§3.4) to backend-native layout |
| Credentials | Registry holds a **push-capable** credential (operator-configured secret) and mints **time-boxed, repo-path-scoped pull credentials** (exactly one repo path, TTL ≤ 15 min — never namespace- or registry-wide) for readers where the backend supports it (ECR token, Harbor robot); otherwise it instructs readers to use platform-managed pull secrets. Publish-session push credentials are session-scoped: pinned to the session's exact repo path, single-use, TTL ≤ 15 min — the only tag push is the Registry's own adapter push at commit (§6.1 step 9); where the backend's auth cannot prevent tag pushes, the Registry proxies the manifest PUT itself (§6.1 step 6). `/resolve` and `/pull-credentials` serve **catalog-visible content only** — uncataloged pushes are never resolvable. |
| Tag immutability | Where supported (Harbor, ECR with immutable tags on, `distribution` ≥ 3.0) the adapter configures immutability rules on `weftplane/**` repos; where unsupported, immutability rests on the API-layer + DB constraint alone (§4.2) — documented per backend in the compatibility matrix |
| GC | The Registry never deletes blobs; `DeleteTag` is used only by the tombstone/retention flow (§6.5) and only for channel tags, never version tags |

**Design rule B1:** the adapter is the *only* code that knows a backend's quirks. Adding a backend = one adapter + conformance-suite pass; no changes to contracts C2/C3.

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

The Registry never *owns* workspaces — Core does (C1). This mirror is refreshed from Core's `workspace.created` / `workspace.updated` / `workspace.deleted` events plus an hourly full reconcile; a missing mapping blocks publish (fail closed).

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
  sbom_digest       text,                     -- SPDX 2.3 attestation/blob digest (agent/mcp required)
  sbom_mt           text,
  provenance_digest text,                     -- SLSA v1.0 attestation digest, if publisher supplied
  provenance_status text NOT NULL DEFAULT 'absent'
                    CHECK (provenance_status IN ('verified','untrusted','invalid','absent')),
                    -- DSSE envelope signature + predicate type verified against bundled roots
                    -- BEFORE recording; builder-allowlist enforcement is Gate's
  scan_summary      jsonb,                    -- Trivy: {critical:n, high:n, …, scanned_at, trivy_version}; findings/summaries redacted per design-lens §7.2 at write time — markers only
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
  expires_at     timestamptz NOT NULL,        -- created_at + 30 min (TTL)
  committed_at   timestamptz
);
-- 'validated' is set only when: shape OK, referrals resolved, blobs pushed, quota OK.
-- commit consumes a 'validated' session (single transition, guarded by state check) and
-- rejects sessions where expires_at < now() — an expired-but-unswept session (≤ 1 h
-- sweeper window) is not committable.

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

Registry appends a weekly `registry_audit` head hash to the operator-configured append-only sink — the same sink as Core's hash chain — so a compromised DBA cannot rewrite audit history undetected.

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

Conventions: RFC 9457 `application/problem+json` errors; opaque cursor pagination (`?limit=` ≤ 100, response `nextCursor` base64 of `(rank, id)`); `Idempotency-Key` honored on all POSTs; `X-Request-Id` propagated and written to `registry_audit`; all paths under `/v1`; timestamps RFC 3339; digests `sha256:<hex>`.

**Auth:** the Registry never decodes end-user tokens — Core access JWTs carry only `sub, typ, sid, iat/exp` (no authz claims; bindings resolve server-side so stale tokens cannot bypass deny-by-default). Instead, every request carries **forwarded resolved context** as explicit request metadata: `actor_type`, `actor_id`, `workspace_id`, the caller's resolved role for the target scope, and `request_id`. Core brokers all user/CLI traffic and attaches it; Gate service calls (mTLS SPIFFE ids; Operator has no direct C2 access in v1.0 — §7.5) attach their resolved context the same way. Context-less requests are denied (401 `unauthenticated`); the role→operation matrix below keys off the forwarded resolved role, and the Registry re-checks visibility on **every** query path, never accepting a workspace parameter that contradicts the forwarded context. Trusted service identities (SPIFFE allowlist) pass the effective workspace explicitly — Core from orchestration context, Gate from the CR's `weftplane.io/workspace` label — validated against the identity allowlist, logged to `registry_audit` with the asserted workspace, and treated as platform-authoritative.

| Roles → | search/detail | verify status | publish | curation | share grant | admin (quotas, tombstone) |
|---|---|---|---|---|---|---|
| viewer | ✅ | ✅ | — | — | — | — |
| deployer | ✅ | ✅ | — | — | — | — |
| publisher | ✅ | ✅ | ✅ | community→reviewed own | — | — |
| approver | ✅ | ✅ | — | reviewed→verified→featured | ✅ | — |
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
| 5 | `/v1/workspaces/{ws}/publish/sessions` | POST | **Phase 1 validate**: shape-validate descriptor, quota check, referral resolution, create session (`validating`); returns session + validation report + push plan (repo, tag, size limits) |
| 6 | `/v1/publish/sessions/{id}/manifest` | PUT | Publisher reports blobs pushed + manifest digest; Registry fetches manifest from backend, verifies against declared spec and limits, sets session `validated` (or `failed` with report) |
| 7 | `/v1/publish/sessions/{id}/commit` | POST | **Phase 2 commit**: Core calls after Gate policy passes; rejects sessions with `expires_at < now()` (§4.4); race-safe insert; marks `policy_state='pending'` when the policy pre-check was unavailable (§4.2); backend version/channel tag push; event emit; idempotent via `Idempotency-Key` |
| 8 | `/v1/publish/sessions/{id}` | GET/DELETE | Session status / cancel |
| 9 | `/v1/artifacts/{artifactId}/curation` | GET/POST | Get / transition curation status (transition graph §5.3); transitions to `verified`/`featured` return `422 policy-pending` while `policy_state='pending'` (§4.2) |
| 10 | `/v1/artifacts/{artifactId}/share` | GET/POST/DELETE | Share grants: create `{grantedTo, scope: read\|deploy, expiresAt}`, list, revoke |
| 11 | `/v1/resolve` | GET | Resolve one ref → `{digest, repo, manifestMediaType}`; input `type,name` + (`version` \| `digest` \| `channel`); used by Operator/Gate/CLI at release-write time; respects visibility (deploy scope); responses carry `policy_state` (§4.2) |
| 12 | `/v1/pull-credentials` | POST | Pull credential scoped to exactly one backend repo path, TTL ≤ 15 min (per §3.2), for CLI/Operator pull paths; serves catalog-visible content only (§3.2) |
| 13 | `/v1/workspaces/{ws}/quotas` | GET | Effective publish quotas + current usage |
| 14 | `/v1/admin/tombstones` | POST | Create tombstone (artifact- or version-scoped); GET with `include_tombstones=true` for audit views |
| 15 | `/v1/admin/policy-state` | POST | Set/clear `policy_state` on a version — Core service identity only (§7.5); clearance (retrospective pre-check) is audited |

Verbs not listed are not supported; unknown fields in request bodies are rejected (`400`, `weftplane.io/problems/strict-schema`) — the Registry is a contract endpoint, not lenient.

**Error model** (problem+json, `type` URIs under `https://weftplane.io/problems/registry/`):

| Status | `type` slug | When |
|---|---|---|
| 401 | `unauthenticated` | missing/invalid token or cert |
| 403 | `forbidden` | insufficient role — evaluated BEFORE any existence/visibility evaluation and never dependent on artifact state (body MUST NOT reveal whether the artifact exists in another workspace — same response either way) |
| 404 | `not-found` | invisible or absent; identical response for both (no existence oracle) |
| 409 | `version-conflict` | commit hit existing `(artifact, version)` with a different digest (§4.2); body includes the existing digest |
| 410 | `tombstoned` | resolve/pull of tombstoned content, for callers satisfying the visibility predicate (§4.3); everyone else receives the byte-identical 404; includes reason + tombstoned_by |
| 422 | `validation-failed` | shape/referral/limit failure; `detail` = validation report |
| 422 | `policy-pending` | curation transition to `verified`/`featured` while `policy_state='pending'` (§4.2) |
| 429 | `quota-exceeded` | publish quota/rate limit (§4.4); includes `Retry-After` header and the quota key hit |
| 503 | `backend-unavailable` | degraded mode (§3.7) |

**Curation transition graph** (endpoint 9): `community→reviewed` (publisher, own workspace) · `reviewed→verified` (approver/admin; *preconditions*: `cosign_status=verified` — no signature, no verified badge; `policy_state='pending'` ⇒ 422 `policy-pending` (§4.2); a Trivy result younger than the policy max age (default 7 d) — the transition triggers a fresh scan and gates on its completion (§4.3)) · `verified→featured` (admin; same policy-freshness gate) · `any→deprecated` (admin or author) · deprecation is reversible via `verified` re-transition only with reviewer action. Every transition appends to `curation_history`.

**Events (C11):** the Registry emits CloudEvents on the platform bus — `io.weftplane.artifact.published`, `.verification.updated`, `.curation.changed`, `.shared`, `.tombstoned` — envelope per the platform event contract; payload = artifact/version ids, digests, workspace, actor. Events are emitted *after* commit (at-least-once; consumers idempotent on `(artifact, version, event)`).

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

Numbered: (1) `wftctl publish agent -f agent.yaml` builds descriptor + layers, computes digests, calls **Core** (never Gate directly — §3.7). (2) Core forwards to Registry *validate*; Registry shape-validates against §3.4, checks `publish_quotas`/`publish_usage`, resolves every referral within `(workspace, name, version)` and writes the report. (3) Registry returns a push plan: target repo `<backend-ns>/weftplane/<type>/<name>`, tag `v<version>`, layer limits. (4–5) Publisher pushes blobs **directly to the backend** with session-scoped push credentials pinned to the session's exact repo path (single-use, TTL ≤ 15 min); Registry never proxies blob traffic (§3.2). (6) Publisher reports the manifest digest; Registry fetches the manifest from the backend and reconciles it against the declared spec (digests, sizes, media types, layer count) — any divergence fails the session with a report. Where the backend's auth cannot prevent tag pushes, the Registry instead **proxies the manifest PUT** itself (sizes already capped ≤ 256 MiB) so no publisher-held credential can create a tag (§3.2, push leg only). (7–8) Core calls Gate for policy (signature requirements, license, scan thresholds per C5); a deny marks the session `failed` — the publisher receives the policy report, not an internal error. (9) On allow, Core commits: the session must not be expired — `expires_at < now()` rejects in addition to the state check; when Core's policy pre-check was unavailable, Core marks the version `policy_state='pending'` at commit; the INSERT is `ON CONFLICT DO NOTHING` + digest precheck (concurrent publish of the same `(name, version)` → exactly one wins, loser gets 409 `version-conflict`); the Registry's adapter — the only actor that pushes tags — pushes the version tag (immutable) and requested channel tags. (10) Catalog rows (artifact, version, labels, referrals, tags) and audit rows land in one transaction; the `published` event is emitted after commit. The OCI tag push happens *before* the DB commit so a tag never exists without a catalog row for longer than a retry window (crash between them → recovery job reconciles from the session record).

Verification hooks run asynchronously *after* commit: cosign verify (bundle and/or keyless with bundled roots), SBOM presence check (agent/mcp), SLSA provenance verification — the DSSE envelope signature and predicate type are validated against bundled roots *before* recording, and results carry `verified|untrusted|invalid|absent`; builder-allowlist enforcement remains Gate's policy decision — Trivy scan job → rows in `verifications` + `verification.updated` event. A nightly budgeted re-scan sweep refreshes `verifications` for results older than N days, appending to `scan_history` (current row = latest) so Gate can enforce max-result-age policy against `scanned_at`; promotion to `verified`/`featured` triggers a fresh scan and gates on its completion (§5.3). Gate treats "not yet scanned" per its policy (fail-closed is Gate's call). Scan findings/summaries are redacted at **write time**: the shared redaction ruleset (design-lens §7.2, reused verbatim) is applied before any scan record is stored or served — stored and served scan records carry redaction markers only, never raw discovered secrets.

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

`inspect --verify` is **client-side**: `wftctl` pulls blobs by digest from the backend (using time-boxed pull credentials obtained via Core → `/pull-credentials`), runs cosign locally against bundled Fulcio/Rekor roots (works offline/air-gapped — S6), and diffs the SBOM against the previously pinned version. The Registry's `verifications` row is advisory context; the local check is authoritative for the operator at that moment. Exit codes: 0 verified, 1 verification failed, 2 unsigned (with actionable message pointing at the artifact's verification endpoint).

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
| 3 | Retention job (nightly) | For tombstoned versions: delete **channel tags** pointing at them in the backend; *never* delete version tags or blobs (immutability; physical GC is the backend's own policy) |
| 4 | Retention job | Sessions in `failed`/`expired` state older than 7 days are pruned; `publish_usage` windows older than 48 h pruned |
| 5 | Reconciliation job (hourly) | Scan sessions stuck in `validating` past TTL → mark `expired`; scan committed sessions missing an OCI tag (crash window §6.1 step 9) → re-push tag or fail session with report |

### 6.6 Backend failover — degraded read-only catalog mode

```
 Registry health probe: OCI backend Ping (HEAD /v2/) every 10 s
   ├─ up:    normal operation
   └─ down:  set degraded=true (atomic config flag)
             ├─ read paths (search/detail/verify/resolve-metadata): served from Postgres,
             │   responses carry X-Weftplane-Degraded: catalog-only
             ├─ resolve: returns catalog digest + repo WITHOUT live tag check,
             │   header warns "digest not re-verified against backend"
             ├─ publish/commit/credentials: 503 problem+json backend-unavailable
             └─ metrics: registry_degraded=1 fires alert (§9)
   └─ up again: clear flag; reconciliation job verifies no tag drift occurred
```

Gate and Operator treat the degraded header per *their* fail-closed policies (they may refuse deploys when metadata is stale — that is their decision, not the Registry's).

## 7. Security considerations

Least-privilege defaults throughout; this section is written to be auditable against the platform threat model (workspace-scoped visibility, service-identity mTLS, mechanical immutability, publish quotas, and append-only audit).

### 7.1 Signature verification algorithm

Registry-side (hook, records into `verifications` — Gate decides policy, D6):

1. Locate signature: cosign **bundle** attached to the manifest as a **referrer artifact** (cosign tag convention `sha256-<digest>.sig` / `.bundle`; OCI referrers API where the backend supports it) — never a manifest layer, §3.5's allowlist excludes it — else keyless lookup in Rekor by `sha256:<manifest digest>`.
2. **Bundle path**: verify the bundle's certificate chain against the *configured* roots; check the SAN against an allowlist if `verified` curation is requested; verify the transparency log inclusion proof; confirm the signed payload digest equals the manifest digest.
3. **Keyless path**: same as (2) plus Fulcio chain to the bundled root CA and Rekor entry validity; identity match against the artifact's declared `authors` or the workspace's configured identity regex.
4. **Key path** (self-hosted, air-gapped): verify against operator-supplied public key(s) — no network.
5. Outcomes → `cosign_status`: `verified` (all checks pass) | `untrusted` (signature present but chain/identity/Rekor check fails — recorded, *not* silently dropped) | `unsigned` | `error` (infra failure; retried, never cached as `unsigned`).

Missing/untrusted signatures are **recorded facts**, not rejections: the Registry never blocks a publish on signature (Gate/Core policy does, fail-closed). But *setting curation `verified` requires `cosign_status='verified'`* (§5.2) — the trust signal is coupled to promotion. Offline/air-gapped: verification uses bundled roots/keyring only; no Rekor network access in S6 mode (bundle path carries its own inclusion proof).

### 7.2 DoS and resource limits

| Vector | Control |
|---|---|
| Oversized bodies | Hard `Content-Length` caps per endpoint: descriptor 1 MiB, README 512 KiB, license 256 KiB, evals 4 MiB, assets 8 MiB; request bodies > cap rejected 413 *before* parse |
| Layer bombs | ≤ 8 layers; per-layer ≤ 32 MiB and total ≤ 256 MiB enforced at validate AND re-checked against the fetched manifest (§6.1 step 6) — declared sizes that mismatch actual blobs fail the session |
| Referral explosion | ≤ 100 referrals; resolution is a single indexed query set, N+1 prevented; report capped at 1 MiB |
| Publish floods | Per-workspace quotas (§4.4): `publishes_per_hour`, `max_open_sessions` (default 5) — session creation over quota → 429 + `Retry-After`; sliding window in `publish_usage` |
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
| mTLS | All internal calls require client certs (SPIFFE ids); Registry validates `Core` and `Gate` identities for their respective endpoints — Operator has no direct C2 access in v1.0 (removed from the allowlist for least privilege; may be added in a future release if a need is proven) — and requires forwarded resolved context on every call (§5.2 — context-less requests denied); NetworkPolicy default-deny with allowlist `core→registry:9443`, `gate→registry:9443`, `registry→postgres:5432` |
| DB role | `registry_rw`: CREATE/USAGE on schema `registry` only; no other schema; `registry_audit` additionally restricted (INSERT/SELECT — no UPDATE/DELETE); Registry appends a weekly `registry_audit` head hash to the operator-configured append-only sink (§4.4) |
| Credentials | Backend push/pull credentials in K8s Secrets, referenced by config; never logged, never returned by C2 (only short-lived minted tokens, §3.2) |
| Audit | Every state-changing C2 call writes `registry_audit` with `request_id`; joins to Core/Gate audit chains for the full publish decision trail |

### 7.6 Supply-chain guidance for publishers

Publishers SHOULD: sign with cosign keyless (Fulcio/Rekor) or bundle; attach SPDX 2.3 SBOM (required for `verified` curation on agent/mcp); attach SLSA v1.0 provenance; pin `container.image` digests in MCP descriptors; run Trivy themselves before publish. The Registry records all of it; Gate's policy set decides what is *required* for deploy in a given workspace. `wftctl publish` offers `--sign`, `--sbom`, `--provenance` flags that wire these steps in one command.

## 8. Testing strategy

| Suite | Covers | Detail |
|---|---|---|
| **C2 contract tests** | REST API | Generated from the OpenAPI 3.1 doc: every endpoint × role × visibility state; RFC 9457 error shapes; cursor pagination edges (empty, last page, cursor tampering); `Idempotency-Key` replay of commit is a no-op |
| **C3 conformance** | Artifact spec | Golden descriptors for all 4 types; manifest structure (media types, annotations, push order); referral-report fixtures (`resolved`, `missing`, `digest-mismatch`, `tombstoned`, `external`); tag syntax validation; negative cases (unknown media type, oversized layer, `..` in name, secret-ish descriptor keys) |
| **OCI backend conformance matrix** | Adapters | Testmatrix run per backend (`distribution` via testcontainers, GHCR via a CI project, Harbor, ECR via LocalStack + one nightly real-account run): push/pull, tag-immutability config, credential minting, degraded-mode probe |
| **Referral validation unit tests** | §5.1 | Resolution scoped to workspace (same-named artifact in other workspace → `missing`); digest-mismatch fails closed; report is deterministic and machine-parsed by `wftctl` goldens |
| **Immutability race tests** | §4.2 | 50 goroutines committing the same `(name, version)` with different digests → exactly one 201, rest 409 `version-conflict`; DB constraint is the arbiter, not app-level check; OCI tag push ordering (crash between tag push and DB commit) covered by the reconciliation job test |
| **Visibility scoping tests** | §4.5 | Cross-tenant leak attempts: ws B context searching/listing/resolving ws A artifacts (private, read-granted, deploy-granted, verified, tombstoned) — assert byte-identical 404s and no existence oracle; grant revoke immediate effect; context-less requests denied (§5.2) |
| **Verification pipeline** | §4.3 | Fixture signatures (valid bundle, expired chain, wrong identity, no Rekor entry) → expected `cosign_status`; SBOM presence for agent/mcp; scan-summary ingestion idempotency |
| **Quota/rate tests** | §4.4 | 429s include `Retry-After`; per-workspace isolation; open-session cap; sliding window correctness across hour boundary |
| **Load test** | §9 SLO | Seed 10k artifacts / 40k versions / 5 labels each; k6 against `search` p95 < 250 ms (pass gate in CI nightly); catalog-only degraded mode read path under load |
| **CLI golden tests** | C10 | `wftctl search/publish/inspect --verify/pull` output goldens incl. validation-report table rendering; exit codes 0/1/2 for verify |

Test data is generated, never real-world artifacts; the conformance matrix runs against ephemeral backends in CI and against the nightly T2 topology for GHCR/ECR.

## 9. Deployment / operations

| Aspect | Value |
|---|---|
| Image | `ghcr.io/weftplane/weftplane-registry:<v>`, multi-arch amd64/arm64, cosign-signed, SBOM-attached |
| Chart | `weftplane-registry` Helm chart (OCI in GHCR); values: backend kind + secret refs, Postgres DSN (schema `registry`), quotas defaults, verification hook concurrency, TTLs |
| Ports | `:9443` mTLS API (C2) (T0 dev profile: plain HTTP `:8080` via chart values — T0 runs without the platform CA; the listener port and TLS/mTLS are config-gated) |
| Topologies | T0: `distribution` sidecar + bundled Postgres; T1/T2: customer backend (GHCR/Harbor/ECR) + platform Postgres; S6 air-gap: local `distribution` mirror + bundled roots (§7.1) |
| SLOs | Search p95 < 250 ms @ ≤ 10k artifacts; pull-path availability 99.95% (resolve + credentials — blob availability is the backend's SLO); catalog PITR RPO 15 min / RTO 1 h (platform design §11) |
| Metrics | `registry_search_duration_seconds{outcome}`, `registry_publish_sessions{state}`, `registry_degraded`, `registry_quota_rejections_total`, `registry_verification_results_total{status}`; alerts: degraded > 5 min, commit failure rate > 1%, verification hook backlog > 100 |
| Degraded mode | §6.6; runbook: check backend probe, fail over backend endpoint (chart value), reconcile tag drift post-recovery |
| Backups | Postgres PITR per platform backup policy; `registry` schema is the sole state — backend blobs are *not* backed up by us (they are the customer's registry content; documented) |
| Jobs | Expiry sweeper (hourly), retention job (nightly), reconciliation job (hourly), verification hook workers (K8s Jobs per scan, concurrency-capped), budgeted re-scan sweep (nightly), weekly `registry_audit` head-hash append to the operator sink |
| Keys/roots | Fulcio root + Rekor pubkey (and any custom CA) shipped via chart secret `verification-roots`, rotatable; rotation re-runs verification hooks on `verified`-curated artifacts within 24 h |

## 10. Risks

| # | Risk | Impact | Mitigation |
|---|---|---|---|
| R1 | Backend quirks leak into contracts (tag immutability, repo-name rules differ) | Contract drift, adapter sprawl | B1 rule (§3.2): quirks confined to adapters; conformance matrix per backend gates release; unsupported features degrade explicitly (documented immutability gap) |
| R2 | Postgres FTS hits the ~50k ceiling earlier than modeled | Search SLO breach | Statement timeout + partial facets (§7.2); `SearchIndex` seam keeps swap cheap; usage metric `registry_search_duration` alerts at p80 > 150 ms |
| R3 | Two-phase publish orphaned sessions / partial pushes (publisher dies mid-flow) | Backend garbage, stuck artifacts | TTL + expiry sweeper + reconciliation job (§6.5); committed-session tag-drift repair; quota caps bound the garbage |
| R4 | Verification hook backlog (Trivy on many large artifacts) | Stale verification metadata | Concurrency-capped K8s Jobs; `verified` curation requires *completed* cosign check plus a scan younger than the policy max age (§5.3); Gate policy decides how to treat "not yet scanned" |
| R5 | Workspace mirror drift between Core and Registry | Publish blocks or misrouted visibility | Fail-closed on missing mapping (§4.1); mirror refresh event-driven (`workspace.created`/`workspace.updated`/`workspace.deleted`) + hourly full reconcile; Registry never creates workspaces |
| R6 | Cross-repo dependency: the Gate policy API (C5) used by Core for publish orchestration | Integration slip | Registry's contract is policy-agnostic (Core sequences); the C5 contract is defined by the Gate component design (§11) |
| R7 | Direct-to-backend pushes exceed Registry's view (out-of-band pushes to `weftplane/**` repos) | Catalog/backend divergence | Documented operator rule: `weftplane/` repo prefix is Registry-managed; reconciliation job detects uncataloged manifests and reports (v1.0: alert, not auto-adopt) |

## 11. Open questions

| # | Question |
|---|---|
| 1 | Should the Registry offer an optional *platform signing service* (signing on behalf of workspaces with per-workspace keys) in a future release? Publishers currently bring their own cosign setup. |
| 2 | ECR adapter: tag immutability requires per-repo configuration via API — confirm the IAM policy surface, and whether `distribution` ≥ 3.0 tag immutability is generally available at implementation time. |
| 3 | Publish orchestration (§6.1 step 7) assumes Core can evaluate signature-requirement and scan-threshold policies; that policy surface is defined by the Gate component design ([design-gate.md](https://github.com/weftplane/weftplane-gate/blob/main/docs/design-gate.md)) and must remain aligned with it. |
| 4 | Search ranking blend weight (`ts_rank` vs `similarity`) — tune after load testing with realistic artifact names. |
| 5 | Do prompts/skills need SBOM/provenance (agent/mcp require them per §4.3)? Assumed not required in v1.0. |

