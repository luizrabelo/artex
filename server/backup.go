package server

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/Autumn-27/artex/backup"
	pgdb "github.com/Autumn-27/artex/db"
)

// One-click backup & transactional restore (POST /api/backup,
// POST /api/backup/restore, GET /api/backup, DELETE /api/backup/{name}).
//
// Create: pg_dump (plain SQL, --clean --if-exists) + optional data-dir
// tarball, packed with a SHA-256 manifest by the backup package, rotated
// to the newest N with prune-on-create.
//
// Restore is staged, not applied live: the archive is fully verified
// (manifest digests recomputed) and its dump extracted under
// <data>/restore/, and a pending marker is written. On the next boot —
// before the database is opened or migrations run — the dump is applied
// with psql in ONE transaction (-1, ON_ERROR_STOP): a bad dump rolls
// back and the current database survives untouched, with the failure
// recorded in <data>/restore/status.json. The data tarball, when present,
// is extracted to a sibling restored-data-<ts>/ directory (never over the
// live data dir). Downloads are deliberately not offered: archives stay
// on the host filesystem.

const (
	backupKeep        = 14
	backupWorkTimeout = 10 * time.Minute
)

func backupsDir(dataDir string) string { return filepath.Join(dataDir, "backups") }
func restoreDir(dataDir string) string { return filepath.Join(dataDir, "restore") }

type pendingRestore struct {
	Name      string    `json:"name"`
	SHA256    string    `json:"sha256"`
	StagedAt  time.Time `json:"staged_at"`
	Actor     string    `json:"actor"`
}

type restoreStatus struct {
	Name      string    `json:"name,omitempty"`
	OK        bool      `json:"ok"`
	Error     string    `json:"error,omitempty"`
	AppliedAt time.Time `json:"applied_at"`
}

func (s *Server) backupDSN() (string, error) {
	if s.m != nil && s.m.pgDSN != "" {
		return s.m.pgDSN, nil
	}
	dsn, _, err := pgdb.DSN()
	return dsn, err
}

func pgDumpBin() string {
	if v := os.Getenv("ARTEX_PG_DUMP_BIN"); v != "" {
		return v
	}
	return "pg_dump"
}

func psqlBin() string {
	if v := os.Getenv("ARTEX_PSQL_BIN"); v != "" {
		return v
	}
	return "psql"
}

func pgDumpVersion(ctx context.Context) string {
	out, err := exec.CommandContext(ctx, pgDumpBin(), "--version").Output()
	if err != nil {
		return ""
	}
	line := strings.TrimSpace(string(out))
	if i := strings.IndexByte(line, '\n'); i >= 0 {
		line = strings.TrimSpace(line[:i])
	}
	return line
}

// runPgDump dumps the configured database to destPath (plain SQL with
// DROP IF EXISTS prologue so the dump can be applied over a live schema
// inside a single transaction).
func runPgDump(ctx context.Context, dsn, destPath string) error {
	bin, err := exec.LookPath(pgDumpBin())
	if err != nil {
		return fmt.Errorf("postgresql client tools not found (pg_dump): install postgresql-client or set ARTEX_PG_DUMP_BIN")
	}
	env, err := backup.DSNEnv(dsn)
	if err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, bin, "--clean", "--if-exists", "--no-owner", "--no-privileges", "-f", destPath)
	cmd.Env = append(os.Environ(), env...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("pg_dump failed: %v: %s", err, tailLines(string(out), 5))
	}
	return nil
}

// applyDump applies a plain-SQL dump inside one transaction: any error
// rolls the whole restore back, preserving the current database.
func applyDump(ctx context.Context, dsn, dumpPath string) error {
	bin, err := exec.LookPath(psqlBin())
	if err != nil {
		return fmt.Errorf("postgresql client tools not found (psql): install postgresql-client or set ARTEX_PSQL_BIN")
	}
	env, err := backup.DSNEnv(dsn)
	if err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, bin, "-v", "ON_ERROR_STOP=1", "-1", "-q", "-f", dumpPath)
	cmd.Env = append(os.Environ(), env...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("psql restore failed (rolled back): %v: %s", err, tailLines(string(out), 8))
	}
	return nil
}

func tailLines(s string, n int) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, " | ")
}

// tarDataDir archives dataDir (excluding backup/restore staging areas) to
// destPath as tar.gz. Unreadable entries abort the archive rather than
// silently shipping a partial one.
func tarDataDir(destPath, dataDir string) error {
	out, err := os.Create(destPath)
	if err != nil {
		return err
	}
	defer out.Close()
	gz := gzip.NewWriter(out)
	defer gz.Close()
	tw := tar.NewWriter(gz)
	defer tw.Close()

	skipTop := map[string]bool{"backups": true, "restore": true}
	err = filepath.WalkDir(dataDir, func(path string, de os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(dataDir, path)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		parts := strings.Split(rel, string(filepath.Separator))
		if skipTop[parts[0]] || strings.HasPrefix(parts[0], "restored-data-") {
			if de.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if de.Type().IsRegular() && (de.Type()&os.ModeSocket) != 0 {
			return nil
		}
		info, err := de.Info()
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() && !de.IsDir() {
			return nil // fifos/devices/sockets: not backup material
		}
		hdr, err := tar.FileInfoHeader(info, "")
		if err != nil {
			return err
		}
		hdr.Name = filepath.ToSlash(rel)
		if de.IsDir() {
			hdr.Name += "/"
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		if !de.IsDir() {
			f, err := os.Open(path)
			if err != nil {
				return err
			}
			_, copyErr := io.Copy(tw, f)
			f.Close()
			return copyErr
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("archive data dir: %w", err)
	}
	return nil
}

// extractTarGz unpacks a tar.gz into destDir, refusing any entry that
// would escape it.
func extractTarGz(archivePath, destDir string) error {
	f, err := os.Open(archivePath)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	root := filepath.Clean(destDir)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		target := filepath.Join(root, filepath.FromSlash(hdr.Name))
		if target != root && !strings.HasPrefix(target, root+string(filepath.Separator)) {
			return fmt.Errorf("tar entry %q escapes destination", hdr.Name)
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0o755); err != nil {
				return err
			}
		case tar.TypeReg, tar.TypeRegA:
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return err
			}
			out, err := os.OpenFile(target, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
			if err != nil {
				return err
			}
			_, copyErr := io.Copy(out, tr)
			closeErr := out.Close()
			if copyErr != nil {
				return copyErr
			}
			if closeErr != nil {
				return closeErr
			}
		default:
			// links/devices: skip silently (never materialize them)
		}
	}
	return nil
}

// POST /api/backup — create a backup now. Body (optional):
// {"with_data": true} also archives the data directory.
func (s *Server) createBackup(w http.ResponseWriter, r *http.Request) {
	if s.m == nil || s.m.dir == "" {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	var req struct {
		WithData bool `json:"with_data"`
	}
	_ = decode(r, &req) // body optional
	dsn, err := s.backupDSN()
	if err != nil {
		writeErr(w, 500, "Failed to resolve database configuration: "+err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), backupWorkTimeout)
	defer cancel()

	bdir := backupsDir(s.m.dir)
	if err := os.MkdirAll(bdir, 0o755); err != nil {
		writeErr(w, 500, "Failed to create backup directory: "+err.Error())
		return
	}
	now := time.Now().UTC()
	name := backup.NameForTimestamp(now)
	zipPath := filepath.Join(bdir, name)
	if _, err := os.Stat(zipPath); err == nil {
		writeErr(w, 409, "A backup with this timestamp already exists; retry in a second")
		return
	}
	work, err := os.MkdirTemp(bdir, ".work-")
	if err != nil {
		writeErr(w, 500, "Failed to create work directory: "+err.Error())
		return
	}
	defer os.RemoveAll(work)

	dumpPath := filepath.Join(work, backup.EntryDump)
	if err := runPgDump(ctx, dsn, dumpPath); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	dataTar := ""
	if req.WithData {
		dataTar = filepath.Join(work, backup.EntryData)
		if err := tarDataDir(dataTar, s.m.dir); err != nil {
			writeErr(w, 500, "Failed to archive data directory: "+err.Error())
			return
		}
	}
	manifest, err := backup.Create(zipPath, dumpPath, dataTar, pgDumpVersion(ctx), now)
	if err != nil {
		writeErr(w, 500, "Failed to write backup archive: "+err.Error())
		return
	}
	removed, pruneErr := backup.PruneKeep(bdir, backupKeep)
	if pruneErr != nil {
		log.Printf("[backup] rotation prune: %v", pruneErr)
	}
	st, _ := os.Stat(zipPath)
	info := backup.Info{Name: name, Valid: true}
	if st != nil {
		info.Size = st.Size()
	}
	info.CreatedAt = manifest.CreatedAt
	info.HasData = manifest.HasData()
	writeJSON(w, 201, map[string]any{"backup": info, "pruned": removed})
}

// GET /api/backup — list backups plus restore staging state.
func (s *Server) listBackups(w http.ResponseWriter, r *http.Request) {
	if s.m == nil || s.m.dir == "" {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	infos, err := backup.List(backupsDir(s.m.dir))
	if err != nil {
		writeErr(w, 500, "Failed to list backups: "+err.Error())
		return
	}
	resp := map[string]any{"backups": infos}
	if pend, err := readPendingRestore(s.m.dir); err == nil && pend != nil {
		resp["pending_restore"] = pend
	}
	if st, err := readRestoreStatus(s.m.dir); err == nil && st != nil {
		resp["last_restore"] = st
	}
	writeJSON(w, 200, resp)
}

// POST /api/backup/restore — validate an archive and stage it for the
// next boot. Body: {"name": "...", "password": "..."} (step-up).
func (s *Server) stageRestore(w http.ResponseWriter, r *http.Request) {
	if s.m == nil || s.m.dir == "" {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	var req struct {
		Name     string `json:"name"`
		Password string `json:"password"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "Invalid request format")
		return
	}
	if !backup.ValidBackupName(req.Name) {
		writeErr(w, 400, "Invalid backup name")
		return
	}
	if !s.requirePasswordStepUp(w, r, "backup/restore", req.Password) {
		return
	}
	zipPath := filepath.Join(backupsDir(s.m.dir), req.Name)
	manifest, err := backup.Verify(zipPath)
	if err != nil {
		writeErr(w, 400, "Backup failed validation: "+err.Error())
		return
	}
	if _, err := exec.LookPath(psqlBin()); err != nil {
		writeErr(w, 500, "Cannot stage restore: postgresql client tools not found (psql): install postgresql-client or set ARTEX_PSQL_BIN")
		return
	}
	rdir := restoreDir(s.m.dir)
	if err := os.MkdirAll(rdir, 0o755); err != nil {
		writeErr(w, 500, "Failed to create restore staging directory: "+err.Error())
		return
	}
	// Stage payloads now; boot re-verifies from the zip regardless.
	if err := backup.ExtractEntry(zipPath, backup.EntryDump, filepath.Join(rdir, backup.EntryDump)); err != nil {
		writeErr(w, 500, "Failed to stage dump: "+err.Error())
		return
	}
	if manifest.HasData() {
		if err := backup.ExtractEntry(zipPath, backup.EntryData, filepath.Join(rdir, backup.EntryData)); err != nil {
			writeErr(w, 500, "Failed to stage data archive: "+err.Error())
			return
		}
	}
	pend := &pendingRestore{
		Name:     req.Name,
		SHA256:   manifest.Files[backup.EntryDump].SHA256,
		StagedAt: time.Now().UTC(),
		Actor:    s.verificationActor(r),
	}
	if err := writeJSONFile(filepath.Join(rdir, "pending.json"), pend); err != nil {
		writeErr(w, 500, "Failed to write restore marker: "+err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"ok": true, "pending_restart": true, "name": req.Name,
		"message": "Restore staged and validated. Restart the server to apply it; the current database stays intact until the restore succeeds.",
	})
}

// DELETE /api/backup/{name} — remove one archive. Body: {"password": "..."}.
func (s *Server) deleteBackup(w http.ResponseWriter, r *http.Request) {
	if s.m == nil || s.m.dir == "" {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	name := r.PathValue("name")
	if !backup.ValidBackupName(name) {
		writeErr(w, 400, "Invalid backup name")
		return
	}
	var req struct {
		Password string `json:"password"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "Invalid request format")
		return
	}
	if !s.requirePasswordStepUp(w, r, "backup/delete", req.Password) {
		return
	}
	if pend, _ := readPendingRestore(s.m.dir); pend != nil && pend.Name == name {
		writeErr(w, 400, "Backup is staged for restore at next boot; restart (or it will be consumed) before deleting")
		return
	}
	if err := os.Remove(filepath.Join(backupsDir(s.m.dir), name)); err != nil {
		if os.IsNotExist(err) {
			writeErr(w, 404, "Backup not found")
			return
		}
		writeErr(w, 500, "Failed to delete backup: "+err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func readPendingRestore(dataDir string) (*pendingRestore, error) {
	data, err := os.ReadFile(filepath.Join(restoreDir(dataDir), "pending.json"))
	if err != nil {
		return nil, err
	}
	var p pendingRestore
	if err := json.Unmarshal(data, &p); err != nil {
		return nil, err
	}
	return &p, nil
}

func readRestoreStatus(dataDir string) (*restoreStatus, error) {
	data, err := os.ReadFile(filepath.Join(restoreDir(dataDir), "status.json"))
	if err != nil {
		return nil, err
	}
	var st restoreStatus
	if err := json.Unmarshal(data, &st); err != nil {
		return nil, err
	}
	return &st, nil
}

func writeRestoreStatus(dataDir string, st *restoreStatus) {
	_ = os.MkdirAll(restoreDir(dataDir), 0o755)
	_ = writeJSONFile(filepath.Join(restoreDir(dataDir), "status.json"), st)
}

func writeJSONFile(path string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o644)
}

// applyPendingRestore runs at boot, before the database is opened: when a
// restore was staged via the API it re-verifies the archive from disk,
// applies the dump in a single transaction, and unpacks any data archive
// to a sibling directory. Any failure preserves the current database,
// records status.json, and lets boot continue; the pending marker is
// consumed either way so a bad archive cannot wedge every restart.
func applyPendingRestore(dataDir, dsn string) {
	rdir := restoreDir(dataDir)
	pend, err := readPendingRestore(dataDir)
	if err != nil || pend == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), backupWorkTimeout)
	defer cancel()
	fail := func(err error) {
		log.Printf("[backup] STAGED RESTORE FAILED for %s: %v (database preserved; see %s)", pend.Name, err, filepath.Join(rdir, "status.json"))
		writeRestoreStatus(dataDir, &restoreStatus{Name: pend.Name, OK: false, Error: err.Error(), AppliedAt: time.Now().UTC()})
		_ = os.Rename(filepath.Join(rdir, "pending.json"), filepath.Join(rdir, "pending.failed.json"))
	}
	zipPath := filepath.Join(backupsDir(dataDir), pend.Name)
	manifest, err := backup.Verify(zipPath)
	if err != nil {
		fail(fmt.Errorf("verify archive: %w", err))
		return
	}
	if got := manifest.Files[backup.EntryDump].SHA256; got != pend.SHA256 {
		fail(fmt.Errorf("dump digest changed since staging (%s != %s)", got, pend.SHA256))
		return
	}
	if err := os.MkdirAll(rdir, 0o755); err != nil {
		fail(err)
		return
	}
	dumpPath := filepath.Join(rdir, backup.EntryDump)
	if err := backup.ExtractEntry(zipPath, backup.EntryDump, dumpPath); err != nil {
		fail(fmt.Errorf("extract dump: %w", err))
		return
	}
	if err := applyDump(ctx, dsn, dumpPath); err != nil {
		fail(err)
		return
	}
	// Database swapped. Unpack the data archive (if any) beside the live
	// data dir for manual reconciliation — never over running workspaces.
	if manifest.HasData() {
		dataTar := filepath.Join(rdir, backup.EntryData)
		dest := filepath.Join(dataDir, "restored-data-"+time.Now().UTC().Format("20060102T150405Z"))
		if err := backup.ExtractEntry(zipPath, backup.EntryData, dataTar); err != nil {
			log.Printf("[backup] restore applied, but staging data archive failed: %v", err)
		} else if err := extractTarGz(dataTar, dest); err != nil {
			log.Printf("[backup] restore applied, but unpacking data archive to %s failed: %v", dest, err)
		} else {
			log.Printf("[backup] data archive unpacked to %s", dest)
		}
		_ = os.Remove(dataTar)
	}
	_ = os.Remove(dumpPath)
	_ = os.Remove(filepath.Join(rdir, "pending.json"))
	_ = os.Remove(filepath.Join(rdir, "pending.failed.json"))
	writeRestoreStatus(dataDir, &restoreStatus{Name: pend.Name, OK: true, AppliedAt: time.Now().UTC()})
	log.Printf("[backup] staged restore of %s applied", pend.Name)
}
