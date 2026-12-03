-- Weftplane Registry — initial schema (design-registry.md §4).
-- Single writer: DB role registry_rw with privileges on schema registry only.

CREATE SCHEMA IF NOT EXISTS registry;

CREATE TABLE IF NOT EXISTS registry.workspace_backends (
  workspace_id   uuid PRIMARY KEY,             -- Core-owned id, mirrored here
  display_name   text NOT NULL,
  backend_ns     text NOT NULL,
  backend_kind   text NOT NULL CHECK (backend_kind IN ('ghcr','harbor','ecr','distribution')),
  created_at     timestamptz NOT NULL DEFAULT now(),
  updated_at     timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS registry.artifacts (
  id                uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id      uuid NOT NULL REFERENCES registry.workspace_backends(workspace_id),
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

CREATE TABLE IF NOT EXISTS registry.artifact_versions (
  id                uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  artifact_id       uuid NOT NULL REFERENCES registry.artifacts(id),
  version           text NOT NULL,            -- SemVer 2.0.0, no leading v
  digest            text NOT NULL,            -- sha256 of the OCI manifest
  manifest_mt       text NOT NULL,
  config_digest     text NOT NULL,            -- descriptor JSON digest
  size_bytes        bigint NOT NULL,          -- total (config + layers)
  layer_count       int NOT NULL CHECK (layer_count <= 8),
  published_by      text NOT NULL,
  published_at      timestamptz NOT NULL DEFAULT now(),
  policy_state      text NOT NULL DEFAULT 'clear'
                    CHECK (policy_state IN ('clear','pending')),
  UNIQUE (artifact_id, version)               -- S2.6 mechanical immutability
);

ALTER TABLE registry.artifacts
  DROP CONSTRAINT IF EXISTS artifacts_latest_version_fk;
ALTER TABLE registry.artifacts
  ADD CONSTRAINT artifacts_latest_version_fk
  FOREIGN KEY (latest_version_id) REFERENCES registry.artifact_versions(id)
  DEFERRABLE INITIALLY DEFERRED;

CREATE TABLE IF NOT EXISTS registry.tags_channels (
  version_id     uuid NOT NULL REFERENCES registry.artifact_versions(id) ON DELETE CASCADE,
  tag            text NOT NULL CHECK (tag ~ '^v[0-9]+\.' OR tag ~ '^channel-[a-z0-9-]{1,32}$'),
  kind           text NOT NULL CHECK (kind IN ('version','channel')),
  -- kind and tag shape are tied together (S-reg-3.2)
  CHECK ((tag ~ '^v[0-9]+\.') = (kind = 'version')),
  moved_at       timestamptz,
  created_at     timestamptz NOT NULL DEFAULT now(),
  UNIQUE (version_id, tag)
);

CREATE TABLE IF NOT EXISTS registry.artifact_labels (
  version_id  uuid NOT NULL REFERENCES registry.artifact_versions(id) ON DELETE CASCADE,
  label       text NOT NULL CHECK (label ~ '^[a-z0-9]+(-[a-z0-9]+)*$' AND length(label) <= 63),
  PRIMARY KEY (version_id, label)
);

CREATE TABLE IF NOT EXISTS registry.share_grants (
  id                   uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  artifact_id          uuid NOT NULL REFERENCES registry.artifacts(id) ON DELETE CASCADE,
  granted_to_workspace uuid NOT NULL REFERENCES registry.workspace_backends(workspace_id),
  granted_by           text NOT NULL,
  scope                text NOT NULL CHECK (scope IN ('read','deploy')),
  created_at           timestamptz NOT NULL DEFAULT now(),
  expires_at           timestamptz,           -- NULL = until revoked
  revoked_at           timestamptz
);
-- Partial uniqueness so a revoked grant never blocks re-granting.
CREATE UNIQUE INDEX IF NOT EXISTS uq_share_grants_active
  ON registry.share_grants (artifact_id, granted_to_workspace)
  WHERE revoked_at IS NULL;

CREATE TABLE IF NOT EXISTS registry.curations (
  artifact_id   uuid PRIMARY KEY REFERENCES registry.artifacts(id) ON DELETE CASCADE,
  status        text NOT NULL DEFAULT 'community'
                CHECK (status IN ('community','reviewed','verified','featured','deprecated')),
  reviewer      text,
  notes         text,
  updated_at    timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS registry.curation_history (
  id           bigserial PRIMARY KEY,
  artifact_id  uuid NOT NULL REFERENCES registry.artifacts(id) ON DELETE CASCADE,
  from_status  text, to_status text NOT NULL,
  actor        text NOT NULL, reason text,
  at           timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS registry.verifications (
  version_id        uuid PRIMARY KEY REFERENCES registry.artifact_versions(id) ON DELETE CASCADE,
  cosign_status     text NOT NULL CHECK (cosign_status IN ('unsigned','verified','untrusted','error')),
  cosign_details    jsonb,
  sbom_digest       text,
  sbom_mt           text,
  provenance_digest text,
  provenance_status text NOT NULL DEFAULT 'absent'
                    CHECK (provenance_status IN ('verified','untrusted','invalid','absent')),
  scan_summary      jsonb,
  verified_at       timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS registry.scan_history (
  id            bigserial PRIMARY KEY,
  version_id    uuid NOT NULL REFERENCES registry.artifact_versions(id) ON DELETE CASCADE,
  scan_summary  jsonb NOT NULL,
  scanned_at    timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS registry.referrals (
  id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  from_version_id uuid NOT NULL REFERENCES registry.artifact_versions(id) ON DELETE CASCADE,
  kind           text NOT NULL CHECK (kind IN ('tool','mcp','skill','prompt','subAgent')),
  to_name        text NOT NULL,
  to_version     text,
  to_digest      text,
  resolved_version_id uuid REFERENCES registry.artifact_versions(id),
  resolved_digest     text NOT NULL,
  report_index   int NOT NULL,
  UNIQUE (from_version_id, kind, to_name, report_index)
);

CREATE TABLE IF NOT EXISTS registry.tombstones (
  artifact_id  uuid NOT NULL REFERENCES registry.artifacts(id) ON DELETE CASCADE,
  version_id   uuid REFERENCES registry.artifact_versions(id),
  reason       text NOT NULL CHECK (reason IN ('security','license','author-request','admin','retention')),
  detail       text NOT NULL,
  tombstoned_by text NOT NULL,
  at           timestamptz NOT NULL DEFAULT now()
);
-- Expression PK is not allowed; the coalesce key is a unique index so the
-- artifact-wide row (version_id NULL) and per-version rows coexist and the
-- ON CONFLICT upsert has a matching arbiter.
CREATE UNIQUE INDEX IF NOT EXISTS uq_tombstones_key
  ON registry.tombstones (artifact_id, coalesce(version_id, '00000000-0000-0000-0000-000000000000'::uuid));

CREATE TABLE IF NOT EXISTS registry.publish_sessions (
  id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id   uuid NOT NULL REFERENCES registry.workspace_backends(workspace_id),
  artifact_key   text NOT NULL,
  version        text NOT NULL,
  state          text NOT NULL DEFAULT 'validating'
                 CHECK (state IN ('validating','validated','committed','failed','expired')),
  spec_digest    text NOT NULL,
  manifest_digest text,
  validation_report jsonb NOT NULL,
  requested_by   text NOT NULL,
  created_at     timestamptz NOT NULL DEFAULT now(),
  expires_at     timestamptz NOT NULL,
  committed_at   timestamptz
);

CREATE TABLE IF NOT EXISTS registry.publish_quotas (
  workspace_id   uuid PRIMARY KEY REFERENCES registry.workspace_backends(workspace_id),
  publishes_per_hour  int NOT NULL DEFAULT 60,
  max_artifact_bytes  bigint NOT NULL DEFAULT 268435456,
  max_layer_bytes     bigint NOT NULL DEFAULT 33554432,
  max_layers          int NOT NULL DEFAULT 8,
  max_open_sessions   int NOT NULL DEFAULT 5
);

CREATE TABLE IF NOT EXISTS registry.publish_usage (
  workspace_id  uuid NOT NULL REFERENCES registry.workspace_backends(workspace_id),
  window_start  timestamptz NOT NULL,
  publishes     int NOT NULL DEFAULT 0,
  PRIMARY KEY (workspace_id, window_start)
);

CREATE TABLE IF NOT EXISTS registry.registry_audit (
  id            bigserial PRIMARY KEY,
  at            timestamptz NOT NULL DEFAULT now(),
  actor         text NOT NULL,
  workspace_id  uuid,
  action        text NOT NULL,
  subject       text NOT NULL,
  outcome       text NOT NULL CHECK (outcome IN ('allowed','denied','error')),
  detail        jsonb,
  request_id    text NOT NULL
);

-- §4.5 search indexes (SLO support).
CREATE EXTENSION IF NOT EXISTS pg_trgm;
CREATE INDEX IF NOT EXISTS idx_artifacts_fts ON registry.artifacts
  USING gin (to_tsvector('simple',
    coalesce(display_name,'') || ' ' || coalesce(description,'')));
CREATE INDEX IF NOT EXISTS idx_artifacts_trgm ON registry.artifacts
  USING gin ((coalesce(display_name,'') || ' ' || coalesce(description,'')) gin_trgm_ops);
CREATE INDEX IF NOT EXISTS idx_artifacts_ws_type ON registry.artifacts (workspace_id, type);
CREATE INDEX IF NOT EXISTS idx_artifacts_ws_name ON registry.artifacts (workspace_id, name);
CREATE INDEX IF NOT EXISTS idx_versions_artifact ON registry.artifact_versions (artifact_id, published_at DESC);
CREATE INDEX IF NOT EXISTS idx_labels_label      ON registry.artifact_labels (label, version_id);
CREATE INDEX IF NOT EXISTS idx_curations_status  ON registry.curations (status);
CREATE INDEX IF NOT EXISTS idx_verif_cosign      ON registry.verifications (cosign_status);
CREATE INDEX IF NOT EXISTS idx_share_grants_to   ON registry.share_grants (granted_to_workspace, artifact_id) WHERE revoked_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_sessions_expiry   ON registry.publish_sessions (expires_at) WHERE state IN ('validating','validated');
