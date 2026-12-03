-- Cross-replica idempotency replay storage (D4, §5.2). The server stores
-- the first response per scoped key and replays it byte-identically;
-- writers use ON CONFLICT DO NOTHING so a concurrent duplicate can never
-- clobber a stored replay.
CREATE TABLE IF NOT EXISTS registry.idempotency (
    key         text PRIMARY KEY,
    status_code integer NOT NULL,
    body        bytea NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now()
);
