package backup

import (
	"archive/zip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestCreateAndVerifyRoundtrip(t *testing.T) {
	dir := t.TempDir()
	dump := filepath.Join(dir, "dump.sql")
	writeFile(t, dump, "-- test dump\nCREATE TABLE t (id int);\n")
	data := filepath.Join(dir, "data.tar.gz")
	writeFile(t, data, "fake-tar-bytes")
	zipPath := filepath.Join(dir, NameForTimestamp(time.Date(2026, 12, 13, 10, 30, 0, 0, time.UTC)))
	created := time.Date(2026, 12, 13, 10, 30, 0, 0, time.UTC)
	m, err := Create(zipPath, dump, data, "pg_dump (PostgreSQL) 16.4", created)
	if err != nil {
		t.Fatal(err)
	}
	if !m.HasDump() || !m.HasData() {
		t.Fatalf("manifest flags wrong: %+v", m)
	}
	if _, err := Verify(zipPath); err != nil {
		t.Fatalf("verify good archive: %v", err)
	}
	// Extract returns the exact dump bytes.
	out := filepath.Join(dir, "extracted.sql")
	if err := ExtractEntry(zipPath, EntryDump, out); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(out)
	if string(b) != "-- test dump\nCREATE TABLE t (id int);\n" {
		t.Fatalf("extracted dump mismatch: %q", b)
	}
	// No .tmp left behind.
	if _, err := os.Stat(zipPath + ".tmp"); !os.IsNotExist(err) {
		t.Fatalf("temp file leaked: err=%v", err)
	}
	// Listing sees it.
	infos, err := List(dir)
	if err != nil || len(infos) != 1 || !infos[0].Valid || !infos[0].HasData {
		t.Fatalf("list: %v %+v", err, infos)
	}
}

func TestVerifyDetectsTampering(t *testing.T) {
	dir := t.TempDir()
	dump := filepath.Join(dir, "dump.sql")
	writeFile(t, dump, "original")
	zipPath := filepath.Join(dir, NameForTimestamp(time.Now()))
	if _, err := Create(zipPath, dump, "", "pg_dump (PostgreSQL) 16.4", time.Now()); err != nil {
		t.Fatal(err)
	}
	// Rewrite the zip with a tampered dump but the original manifest.
	r, err := zip.OpenReader(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	var manifestJSON []byte
	for _, f := range r.File {
		if f.Name == EntryManifest {
			rc, _ := f.Open()
			buf := make([]byte, 1<<20)
			n, _ := rc.Read(buf)
			manifestJSON = buf[:n]
			rc.Close()
		}
	}
	r.Close()
	zw, _ := os.Create(zipPath)
	arch := zip.NewWriter(zw)
	w, _ := arch.Create(EntryDump)
	w.Write([]byte("tampered!"))
	mw, _ := arch.Create(EntryManifest)
	mw.Write(manifestJSON)
	arch.Close()
	zw.Close()

	if _, err := Verify(zipPath); err == nil {
		t.Fatal("verify must fail on tampered dump")
	}
	// List still surfaces the file, flagged invalid (never hides backups).
	infos, err := List(dir)
	if err != nil || len(infos) != 1 || infos[0].Valid {
		t.Fatalf("list tampered: err=%v infos=%+v", err, infos)
	}
}

func TestValidBackupName(t *testing.T) {
	good := []string{"artex-backup-20261213T103000Z.zip"}
	for _, n := range good {
		if !ValidBackupName(n) {
			t.Errorf("valid name %q rejected", n)
		}
	}
	bad := []string{
		"", "../artex-backup-20261213T103000Z.zip", "sub/artex-backup-20261213T103000Z.zip",
		"artex-backup-20261213T103000Z.sql", "artex-backup-x.zip", "artex-backup-20261213.zip",
		"ARVEX-backup-20261213T103000Z.zip", "artex-backup-20261213T103000Z.zip.tmp",
	}
	for _, n := range bad {
		if ValidBackupName(n) {
			t.Errorf("invalid name %q accepted", n)
		}
	}
}

func TestCreateRejectsBadName(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "d.sql"), "x")
	if _, err := Create(filepath.Join(dir, "evil.zip"), filepath.Join(dir, "d.sql"), "", "", time.Now()); err == nil {
		t.Fatal("create with invalid name must fail")
	}
}

func TestDSNEnv(t *testing.T) {
	env, err := DSNEnv("postgres://artex:s3cret@db.internal:5433/artexdb?sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(env, "\n")
	for _, want := range []string{"PGHOST=db.internal", "PGPORT=5433", "PGUSER=artex", "PGPASSWORD=s3cret", "PGDATABASE=artexdb", "PGSSLMODE=disable"} {
		if !strings.Contains(joined, want) {
			t.Errorf("env missing %q (got %q)", want, joined)
		}
	}
	if _, err := DSNEnv("mysql://x"); err == nil {
		t.Fatal("non-postgres scheme must fail")
	}
}

func TestPruneKeep(t *testing.T) {
	dir := t.TempDir()
	base := time.Date(2026, 12, 13, 0, 0, 0, 0, time.UTC)
	for i := 0; i < 5; i++ {
		p := filepath.Join(dir, NameForTimestamp(base.Add(time.Duration(i)*time.Hour)))
		writeFile(t, p, "x")
	}
	removed, err := PruneKeep(dir, 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(removed) != 3 {
		t.Fatalf("removed=%v want 3", removed)
	}
	infos, _ := List(dir)
	if len(infos) != 2 {
		t.Fatalf("remaining=%d want 2", len(infos))
	}
}
