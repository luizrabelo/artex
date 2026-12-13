package db

// Versioned schema migrations.
//
// Rules (enforced by the runner where possible):
//   - Migration 1 is the baseline: the snapshot of schema.sql at the time
//     versioning was introduced. schema.sql is FROZEN from now on — every
//     later change ships as a new numbered migration file in
//     db/migrations/NNNN_slug.sql (NNNN >= 0002), appended in order.
//   - Applied migrations are immutable: the runner records the SHA-256 of
//     each file in schema_migrations and fails closed on checksum or name
//     drift, on versions applied in the database but missing from the
//     binary, and on a pending version older than the newest applied one
//     (migrations are appended, never inserted in the middle).
//   - Each pending migration runs in its own transaction together with its
//     schema_migrations row; a failure rolls that one back and stops.
//   - Existing databases adopt the baseline on first boot under this
//     binary: schema.sql has always been idempotent (IF NOT EXISTS
//     everywhere), so re-running it once as migration 1 is safe, after
//     which it is recorded and never executed again.
//
// Startup applies migrations under the schema advisory lock (see Open), so
// concurrent instances cannot race; the deadlock-retry wrapper reruns the
// whole (idempotent) check-and-apply pass on a 40P01.

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"embed"
	"encoding/hex"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"sort"
	"strconv"
	"time"
)

//go:embed migrations
var embeddedMigrationFiles embed.FS

// migrationsFS is the embedded migrations directory, rooted so file names
// are the bare NNNN_slug.sql names.
func migrationsFS() fs.FS {
	sub, err := fs.Sub(embeddedMigrationFiles, "migrations")
	if err != nil {
		panic(err) // the embed pattern guarantees the directory exists
	}
	return sub
}

const schemaMigrationsTable = `
CREATE TABLE IF NOT EXISTS schema_migrations (
    version    INTEGER PRIMARY KEY,
    name       TEXT,
    checksum   TEXT,
    applied_at TIMESTAMPTZ DEFAULT now()
);
`

var migrationNameRE = regexp.MustCompile(`^([0-9]{4})_[a-z0-9_]+\.sql$`)

// baselineMigrationName is the recorded name of migration 1 (schema.sql).
const baselineMigrationName = "0001_baseline.sql"

type migration struct {
	version  int
	name     string // file name, e.g. 0002_add_target_gate.sql
	sql      string
	checksum string // hex SHA-256 of the SQL content
}

func migrationChecksum(content string) string {
	sum := sha256.Sum256([]byte(content))
	return hex.EncodeToString(sum[:])
}

// loadMigrations reads every *.sql file at the root of fsys plus the
// baseline (version 1 from baselineSQL), sorted by version. A .sql file
// that does not follow NNNN_slug.sql, a duplicated version, or version 1
// competing with the baseline is an error so a typo cannot silently skip a
// migration.
func loadMigrations(fsys fs.FS, baselineSQL string) ([]migration, error) {
	out := []migration{{
		version: 1, name: baselineMigrationName, sql: baselineSQL,
		checksum: migrationChecksum(baselineSQL),
	}}
	seen := map[int]string{1: baselineMigrationName}
	entries, err := fs.ReadDir(fsys, ".")
	if err != nil {
		return nil, fmt.Errorf("read migrations: %w", err)
	}
	for _, e := range entries {
		if e.IsDir() || path.Ext(e.Name()) != ".sql" {
			continue
		}
		m := migrationNameRE.FindStringSubmatch(e.Name())
		if m == nil {
			return nil, fmt.Errorf("migration file %s: name must be NNNN_slug.sql", e.Name())
		}
		version, _ := strconv.Atoi(m[1])
		if version == 0 {
			return nil, fmt.Errorf("migration file %s: version must be > 0", e.Name())
		}
		if prev, dup := seen[version]; dup {
			if version == 1 {
				return nil, fmt.Errorf("migration file %s: version 0001 is reserved for the schema.sql baseline", e.Name())
			}
			return nil, fmt.Errorf("migration version %04d is used by both %s and %s", version, prev, e.Name())
		}
		seen[version] = e.Name()
		content, err := fs.ReadFile(fsys, e.Name())
		if err != nil {
			return nil, fmt.Errorf("read migration %s: %w", e.Name(), err)
		}
		out = append(out, migration{
			version: version, name: e.Name(), sql: string(content),
			checksum: migrationChecksum(string(content)),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].version < out[j].version })
	return out, nil
}

// withMigrationRetry reruns run on deadlock (40P01) with the schema retry
// delays; any other error is returned immediately.
func withMigrationRetry(run func() error, sleep func(time.Duration)) error {
	for attempt := 0; ; attempt++ {
		err := run()
		if err == nil {
			return nil
		}
		if !isPostgresDeadlock(err) || attempt >= len(schemaDeadlockRetryDelays) {
			return err
		}
		sleep(schemaDeadlockRetryDelays[attempt])
	}
}

// applyMigrationsWithRetry applies pending migrations, retrying the whole
// pass on deadlock. conn must hold the schema advisory lock.
func applyMigrationsWithRetry(ctx context.Context, conn *sql.Conn, fsys fs.FS, sleep func(time.Duration)) error {
	return withMigrationRetry(func() error {
		return applyMigrations(ctx, conn, fsys)
	}, sleep)
}

// applyMigrations brings the database to the migrations in fsys (plus the
// schema.sql baseline). It fails closed before applying anything when the
// database records a version this binary does not ship, an applied
// migration whose name or checksum differs, or a pending migration older
// than the newest applied one.
func applyMigrations(ctx context.Context, conn *sql.Conn, fsys fs.FS) error {
	migrations, err := loadMigrations(fsys, schemaSQL)
	if err != nil {
		return err
	}
	if _, err := conn.ExecContext(ctx, schemaMigrationsTable); err != nil {
		return fmt.Errorf("create schema_migrations: %w", err)
	}

	type appliedRow struct{ name, checksum string }
	applied := map[int]appliedRow{}
	rows, err := conn.QueryContext(ctx, `SELECT version, COALESCE(name,''), COALESCE(checksum,'') FROM schema_migrations ORDER BY version`)
	if err != nil {
		return fmt.Errorf("read schema_migrations: %w", err)
	}
	var appliedVersions []int
	for rows.Next() {
		var v int
		var r appliedRow
		if err := rows.Scan(&v, &r.name, &r.checksum); err != nil {
			rows.Close()
			return fmt.Errorf("read schema_migrations: %w", err)
		}
		applied[v] = r
		appliedVersions = append(appliedVersions, v)
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("read schema_migrations: %w", err)
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("read schema_migrations: %w", err)
	}

	byVersion := map[int]migration{}
	for _, m := range migrations {
		byVersion[m.version] = m
	}
	for _, v := range appliedVersions {
		r := applied[v]
		m, ok := byVersion[v]
		if !ok {
			return fmt.Errorf("migration %04d (%s) is applied in the database but missing from this binary", v, r.name)
		}
		if r.name != m.name {
			return fmt.Errorf("migration %04d: database records file %s but this binary has %s", v, r.name, m.name)
		}
		if r.checksum != m.checksum {
			return fmt.Errorf("migration %04d (%s): checksum changed since it was applied (database %s, file %s); published migrations must not be edited", v, m.name, r.checksum, m.checksum)
		}
	}

	// A pending version below the newest applied one would run out of order
	// on this database: refuse it before writing anything.
	if len(appliedVersions) > 0 {
		maxVersion := appliedVersions[len(appliedVersions)-1]
		for _, m := range migrations {
			if _, done := applied[m.version]; !done && m.version < maxVersion {
				return fmt.Errorf("migration %s (%04d) is older than the applied migration %s (%04d); migrations must be appended, never inserted",
					m.name, m.version, applied[maxVersion].name, maxVersion)
			}
		}
	}

	for _, m := range migrations {
		if _, done := applied[m.version]; done {
			continue
		}
		if err := applyMigration(ctx, conn, m); err != nil {
			return fmt.Errorf("migration %04d (%s): %w", m.version, m.name, err)
		}
	}
	return nil
}

func applyMigration(ctx context.Context, conn *sql.Conn, m migration) error {
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit
	// No args: pgx sends it over the simple protocol, which allows several statements.
	if _, err := tx.ExecContext(ctx, m.sql); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO schema_migrations(version, name, checksum) VALUES ($1, $2, $3)`, m.version, m.name, m.checksum); err != nil {
		return fmt.Errorf("record: %w", err)
	}
	return tx.Commit()
}

// AppliedMigration is one row of schema_migrations.
type AppliedMigration struct {
	Version  int
	Name     string
	Checksum string
}

// AppliedMigrations lists the migrations recorded in the database, oldest
// first. Used by the startup configuration snapshot and support tooling.
func (d *DB) AppliedMigrations() ([]AppliedMigration, error) {
	rows, err := d.Query(`SELECT version, COALESCE(name,''), COALESCE(checksum,'') FROM schema_migrations ORDER BY version`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AppliedMigration
	for rows.Next() {
		var m AppliedMigration
		if err := rows.Scan(&m.Version, &m.Name, &m.Checksum); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}
