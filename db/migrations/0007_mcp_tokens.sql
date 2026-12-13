-- MCP server credentials and audit trail.
--
-- api_tokens holds long-lived, revocable bearer tokens for external MCP
-- clients. Only the SHA-256 hash of the plaintext is stored (the plaintext
-- is shown once at creation); token_prefix keeps the first characters so a
-- token can be recognised in listings. scopes/company_ids are JSON arrays
-- validated by the server-side whitelist.
CREATE TABLE IF NOT EXISTS api_tokens (
    id            BIGSERIAL PRIMARY KEY,
    name          TEXT NOT NULL,
    token_hash    TEXT NOT NULL UNIQUE,
    token_prefix  TEXT NOT NULL,
    scopes        JSONB NOT NULL DEFAULT '[]',
    company_ids   JSONB NOT NULL DEFAULT '[]',
    expires_at    TIMESTAMPTZ,
    last_used_at  TIMESTAMPTZ,
    revoked_at    TIMESTAMPTZ,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- One row per tools/call made through /mcp. token_id intentionally has no
-- foreign key: audit rows outlive deleted tokens, and token_name snapshots
-- the name at call time.
CREATE TABLE IF NOT EXISTS mcp_audit_log (
    id           BIGSERIAL PRIMARY KEY,
    token_id     BIGINT NOT NULL,
    token_name   TEXT NOT NULL DEFAULT '',
    tool         TEXT NOT NULL,
    args         TEXT NOT NULL DEFAULT '',
    ok           BOOLEAN NOT NULL,
    result       TEXT NOT NULL DEFAULT '',
    remote_addr  TEXT NOT NULL DEFAULT '',
    duration_ms  BIGINT NOT NULL DEFAULT 0,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_mcp_audit_token_id ON mcp_audit_log(token_id, id DESC);
