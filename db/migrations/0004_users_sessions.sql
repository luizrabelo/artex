-- Users and revocable sessions (replaces the single settings-held password
-- hash + denylist-of-settings-keys model).
--
-- users.password_hash uses the same bcrypt format the legacy
-- auth.password_hash setting held; the server migrates that row into an
-- ARTEX user on first boot under this binary (see db.migrateLegacyAuthUser).
--
-- sessions is keyed by JWT jti: one row per issued token, revocable
-- individually (revoked_at) or en masse per user. The JWT itself is
-- unchanged (HS256, iss/aud pinned, 24h TTL).

CREATE TABLE IF NOT EXISTS users (
    id            BIGSERIAL PRIMARY KEY,
    username      TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    enabled       BOOLEAN NOT NULL DEFAULT true,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS sessions (
    jti        TEXT PRIMARY KEY,
    user_id    BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    username   TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ,
    user_agent TEXT NOT NULL DEFAULT '',
    ip         TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS sessions_user_idx ON sessions (user_id, expires_at);
CREATE INDEX IF NOT EXISTS sessions_live_idx ON sessions (expires_at) WHERE revoked_at IS NULL;
