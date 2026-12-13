# Versioned migrations

Numbered `NNNN_slug.sql` files, applied once, in ascending order, at
startup under the schema advisory lock. Each runs in its own transaction
together with its `schema_migrations` row (version, name, SHA-256 checksum).

- `0001` is the baseline: the frozen `db/schema.sql`. **Do not edit
  `schema.sql`** — all later changes go in new migration files here.
- **Append only.** Never edit an applied migration (the runner fails
  closed on checksum drift), never insert a version below the newest
  applied one.
- Postgres DDL is transactional, so a failed migration rolls back cleanly;
  fix the file (it was never recorded) and restart.
- Keep each migration focused; write idempotent SQL where practical
  (`IF NOT EXISTS`, `ADD COLUMN IF NOT EXISTS`) so a crash around the
  transaction boundary stays recoverable by simply restarting.
