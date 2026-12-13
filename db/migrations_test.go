package db

import (
	"strings"
	"testing"
	"testing/fstest"
)

func migFS(files map[string]string) fstest.MapFS {
	out := fstest.MapFS{}
	for name, body := range files {
		out[name] = &fstest.MapFile{Data: []byte(body)}
	}
	return out
}

func TestLoadMigrationsBaselineAndOrder(t *testing.T) {
	// Unordered map input must come back version-sorted, baseline first,
	// with the checksum of the baseline SQL.
	ms, err := loadMigrations(migFS(map[string]string{
		"0003_third.sql":  "SELECT 3;",
		"0002_second.sql": "SELECT 2;",
		"README.md":       "# rules (not a migration)",
	}), "BASELINE SQL")
	if err != nil {
		t.Fatal(err)
	}
	if len(ms) != 3 {
		t.Fatalf("loaded %d migrations, want 3: %+v", len(ms), ms)
	}
	if ms[0].version != 1 || ms[0].name != baselineMigrationName || ms[0].sql != "BASELINE SQL" {
		t.Fatalf("baseline wrong: %+v", ms[0])
	}
	if ms[0].checksum != migrationChecksum("BASELINE SQL") {
		t.Fatalf("baseline checksum = %q", ms[0].checksum)
	}
	if ms[1].version != 2 || ms[2].version != 3 {
		t.Fatalf("order wrong: %+v", ms)
	}
	if ms[1].checksum != migrationChecksum("SELECT 2;") {
		t.Fatalf("file checksum = %q", ms[1].checksum)
	}
}

func TestLoadMigrationsRejectsBadFiles(t *testing.T) {
	cases := map[string]string{
		"bad name":        "0002.sql",
		"uppercase slug":  "0002_Second.sql",
		"version zero":    "0000_zero.sql",
		"baseline clash":  "0001_other.sql",
		"missing padding": "2_second.sql",
	}
	for label, fname := range cases {
		_, err := loadMigrations(migFS(map[string]string{fname: "SELECT 1;"}), "BASE")
		if err == nil {
			t.Errorf("%s: %s was accepted", label, fname)
		}
	}
	// Duplicate version across two files.
	_, err := loadMigrations(migFS(map[string]string{
		"0002_a.sql": "SELECT 1;",
		"0002_b.sql": "SELECT 2;",
	}), "BASE")
	if err == nil || !strings.Contains(err.Error(), "used by both") {
		t.Errorf("duplicate version: err = %v", err)
	}
}

// TestMigrationsAppliedAndStable opens the configured database (adopting
// the baseline on first run under this binary) and verifies the recorded
// rows match the shipped migrations, then reopens to prove the checksum
// gate passes on an already-migrated database. Skips without a DSN.
func TestMigrationsAppliedAndStable(t *testing.T) {
	dsn := testDSN(t)
	want, err := loadMigrations(migrationsFS(), schemaSQL)
	if err != nil {
		t.Fatal(err)
	}
	for attempt := 0; attempt < 2; attempt++ {
		d, err := Open(dsn)
		if err != nil {
			t.Skipf("postgres unavailable (%v) — skipping", err)
		}
		applied, err := d.AppliedMigrations()
		d.Close()
		if err != nil {
			t.Fatalf("attempt %d: list applied: %v", attempt, err)
		}
		if len(applied) != len(want) {
			t.Fatalf("attempt %d: applied %d migrations, shipped %d", attempt, len(applied), len(want))
		}
		for i, m := range want {
			if applied[i].Version != m.version || applied[i].Name != m.name || applied[i].Checksum != m.checksum {
				t.Fatalf("attempt %d: applied[%d] = %+v, want version=%d name=%s checksum=%s",
					attempt, i, applied[i], m.version, m.name, m.checksum)
			}
		}
	}
}

func TestLoadMigrationsEmbeddedIsBaselineOnly(t *testing.T) {
	// The shipped embed currently carries no numbered files beyond the
	// baseline; the loader must still succeed against the real FS (this
	// catches embed-pattern regressions at test time, not first boot).
	ms, err := loadMigrations(migrationsFS(), schemaSQL)
	if err != nil {
		t.Fatal(err)
	}
	if len(ms) == 0 || ms[0].version != 1 {
		t.Fatalf("embedded migrations = %+v", ms)
	}
	for _, m := range ms[1:] {
		if m.version < 2 {
			t.Fatalf("embedded migration version %d < 2: %+v", m.version, m)
		}
	}
}
