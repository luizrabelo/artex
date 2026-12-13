-- Target gate: operator-approved egress scope + denied-host approvals.
-- Scope entries are written only through the authenticated, step-up-gated
-- HTTP API — no agent tool can create them. task_id NULL means global
-- (applies to every task).

CREATE TABLE IF NOT EXISTS task_egress_scope (
    id         BIGSERIAL PRIMARY KEY,
    task_id    BIGINT,
    kind       TEXT NOT NULL CHECK (kind IN ('domain', 'suffix', 'cidr', 'ip')),
    value      TEXT NOT NULL,
    port       INTEGER NOT NULL DEFAULT 0 CHECK (port BETWEEN 0 AND 65535),
    note       TEXT NOT NULL DEFAULT '',
    created_by TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX IF NOT EXISTS task_egress_scope_uq
    ON task_egress_scope (COALESCE(task_id, 0), kind, value, port);

CREATE INDEX IF NOT EXISTS task_egress_scope_task_idx
    ON task_egress_scope (task_id);

CREATE TABLE IF NOT EXISTS egress_approvals (
    id           BIGSERIAL PRIMARY KEY,
    host         TEXT NOT NULL,
    port         INTEGER NOT NULL DEFAULT 0,
    status       TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'rejected')),
    task_id      BIGINT,
    requested_by TEXT NOT NULL DEFAULT '',
    decided_by   TEXT NOT NULL DEFAULT '',
    decided_at   TIMESTAMPTZ,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- At most one pending request per host:port (the proxy auto-records denials).
CREATE UNIQUE INDEX IF NOT EXISTS egress_approvals_pending_uq
    ON egress_approvals (host, port) WHERE status = 'pending';

CREATE INDEX IF NOT EXISTS egress_approvals_status_idx
    ON egress_approvals (status, created_at);
