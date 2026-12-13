package server

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/backup"
)

func backupTestServer(t *testing.T, dir string) (*Server, http.Handler, string) {
	t.Helper()
	s := &Server{m: &Manager{dir: dir}, jwtKey: []byte(strings.Repeat("b", 32))}
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	return s, s.Handler(), tok
}

func TestBackupListEmptyAndNameValidation(t *testing.T) {
	_, h, tok := backupTestServer(t, t.TempDir())
	do := func(method, path, token string, body any) (int, map[string]any) {
		var r *http.Request
		if body != nil {
			b, _ := json.Marshal(body)
			r = httptest.NewRequest(method, path, bytes.NewReader(b))
		} else {
			r = httptest.NewRequest(method, path, nil)
		}
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}

	// Unauthenticated list is rejected by requireAuth.
	if code, _ := do("GET", "/api/backup", "", nil); code != 401 {
		t.Fatalf("no-token list code=%d want 401", code)
	}
	code, out := do("GET", "/api/backup", tok, nil)
	if code != 200 {
		t.Fatalf("list code=%d body=%v", code, out)
	}
	if list, _ := out["backups"].([]any); len(list) != 0 {
		t.Fatalf("empty list expected, got %v", out)
	}
	// Traversal / malformed names are 400 before any step-up or fs access.
	for _, name := range []string{"../evil.zip", "evil.zip", "artex-backup-2026.zip"} {
		code, _ := do("POST", "/api/backup/restore", tok, map[string]any{"name": name, "password": "x"})
		if code != 400 {
			t.Fatalf("restore name %q code=%d want 400", name, code)
		}
	}
	if code, _ := do("DELETE", "/api/backup/evil.zip", tok, map[string]any{"password": "x"}); code != 400 {
		t.Fatalf("delete bad name code=%d want 400", code)
	}
	// Well-formed but missing archive: step-up needs a DB, so without one
	// this is 503 (pg guard) — never a silent success.
	code, _ = do("POST", "/api/backup/restore", tok, map[string]any{
		"name": "artex-backup-20261213T000000Z.zip", "password": "x",
	})
	if code != 503 && code != 400 {
		t.Fatalf("restore missing code=%d want 503/400", code)
	}
}

func TestBackupCreateFailsCleanlyWithoutPgDump(t *testing.T) {
	t.Setenv("ARTEX_PG_DUMP_BIN", filepath.Join(t.TempDir(), "no-such-pg_dump"))
	dir := t.TempDir()
	s := &Server{m: &Manager{dir: dir, pgDSN: "postgres://u:p@127.0.0.1:1/db"}, jwtKey: []byte(strings.Repeat("b", 32))}
	h := s.Handler()
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("POST", "/api/backup", strings.NewReader(`{}`))
	r.Header.Set("Authorization", "Bearer "+tok)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	if rec.Code != 500 {
		t.Fatalf("create without pg_dump code=%d body=%s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "pg_dump") {
		t.Fatalf("error should name pg_dump: %s", rec.Body.String())
	}
}

func TestTarDataDirRoundtripAndExclusions(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "tasks", "1"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "backups"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "tasks", "1", "out.txt"), []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "backups", "artex-backup-old.zip"), []byte("zip"), 0o644); err != nil {
		t.Fatal(err)
	}
	archivePath := filepath.Join(t.TempDir(), "data.tar.gz")
	if err := tarDataDir(archivePath, dir); err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(t.TempDir(), "restored")
	if err := extractTarGz(archivePath, dest); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(dest, "tasks", "1", "out.txt"))
	if err != nil || string(b) != "hello" {
		t.Fatalf("roundtrip content=%q err=%v", b, err)
	}
	if _, err := os.Stat(filepath.Join(dest, "backups")); !os.IsNotExist(err) {
		t.Fatalf("backups/ must be excluded from data archive (err=%v)", err)
	}
}

func TestExtractTarGzRejectsTraversal(t *testing.T) {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	body := []byte("evil")
	hdr := &tar.Header{Name: "../evil.txt", Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg}
	if err := tw.WriteHeader(hdr); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(body); err != nil {
		t.Fatal(err)
	}
	tw.Close()
	gz.Close()
	archivePath := filepath.Join(t.TempDir(), "evil.tar.gz")
	if err := os.WriteFile(archivePath, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(t.TempDir(), "restored")
	if err := extractTarGz(archivePath, dest); err == nil {
		t.Fatal("traversal entry must be rejected")
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(dest), "evil.txt")); !os.IsNotExist(err) {
		t.Fatalf("escaped file materialized (err=%v)", err)
	}
}

func TestApplyPendingRestoreNoop(t *testing.T) {
	dir := t.TempDir()
	applyPendingRestore(dir, "postgres://unused")
	if _, err := os.Stat(filepath.Join(dir, "restore", "status.json")); !os.IsNotExist(err) {
		t.Fatalf("no pending restore must not write status (err=%v)", err)
	}
}

func TestStageRestoreWithTamperedArchive(t *testing.T) {
	// Full staging needs a DB for step-up; instead prove the boot-path
	// verifier behaviour: a tampered archive staged in backups/ must make
	// applyPendingRestore record failure and consume the marker without
	// touching anything else.
	dir := t.TempDir()
	bdir := backupsDir(dir)
	if err := os.MkdirAll(bdir, 0o755); err != nil {
		t.Fatal(err)
	}
	work := t.TempDir()
	dump := filepath.Join(work, "dump.sql")
	if err := os.WriteFile(dump, []byte("CREATE TABLE x (id int);"), 0o644); err != nil {
		t.Fatal(err)
	}
	name := backup.NameForTimestamp(time.Date(2026, 12, 13, 1, 2, 3, 0, time.UTC))
	manifest, err := backup.Create(filepath.Join(bdir, name), dump, "", "pg_dump (PostgreSQL) 16", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	// Tamper: rewrite dump.sql on disk inside the zip is impractical here;
	// instead corrupt the zip bytes so Verify fails.
	zipPath := filepath.Join(bdir, name)
	raw, _ := os.ReadFile(zipPath)
	raw[len(raw)/2] ^= 0xff
	if err := os.WriteFile(zipPath, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	rdir := restoreDir(dir)
	if err := os.MkdirAll(rdir, 0o755); err != nil {
		t.Fatal(err)
	}
	pend := pendingRestore{Name: name, SHA256: manifest.Files[backup.EntryDump].SHA256, StagedAt: time.Now(), Actor: "ARTEX"}
	if err := writeJSONFile(filepath.Join(rdir, "pending.json"), pend); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	_ = ctx
	applyPendingRestore(dir, "postgres://unused:unused@127.0.0.1:1/unused")
	st, err := readRestoreStatus(dir)
	if err != nil || st == nil || st.OK || st.Error == "" {
		t.Fatalf("expected recorded failure, got %+v err=%v", st, err)
	}
	if _, err := os.Stat(filepath.Join(rdir, "pending.json")); !os.IsNotExist(err) {
		t.Fatalf("marker must be consumed after failure (err=%v)", err)
	}
	if _, err := os.Stat(filepath.Join(rdir, "pending.failed.json")); err != nil {
		t.Fatalf("failed marker expected: %v", err)
	}
}
