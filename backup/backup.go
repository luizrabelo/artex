// Package backup implements the on-disk backup archive format and its
// validation: a zip holding a plain-SQL pg_dump (with --clean --if-exists
// so it can be applied over a live database inside one transaction), an
// optional data-directory tarball, and a manifest pinning every file by
// SHA-256. Restore validates the manifest before anything touches the
// database; the apply itself is transactional, so a failed restore leaves
// the current database intact.
package backup

import (
	"archive/zip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// FormatVersion is the manifest format written by this build.
const FormatVersion = 1

// Entry names inside the archive.
const (
	EntryManifest = "manifest.json"
	EntryDump     = "dump.sql"
	EntryData     = "data.tar.gz"
)

// BackupNamePattern is the only accepted backup file name shape. Restore
// and delete take the name from the request, so anything else (path
// separators, traversal, odd extensions) is rejected before touching disk.
var BackupNamePattern = regexp.MustCompile(`^artex-backup-\d{8}T\d{6}Z\.zip$`)

// ValidBackupName reports whether name is a well-formed backup file name.
func ValidBackupName(name string) bool {
	return BackupNamePattern.MatchString(name)
}

// NameForTimestamp renders the canonical backup file name for a moment.
func NameForTimestamp(t time.Time) string {
	return "artex-backup-" + t.UTC().Format("20060102T150405Z") + ".zip"
}

// FileEntry pins one archive member by digest and size.
type FileEntry struct {
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

// Manifest describes one backup archive.
type Manifest struct {
	Format        int                 `json:"format"`
	CreatedAt     time.Time           `json:"created_at"`
	DumperVersion string              `json:"dumper_version,omitempty"` // pg_dump --version first line
	Files         map[string]FileEntry `json:"files"`
}

// HasDump reports whether the archive carries a database dump.
func (m *Manifest) HasDump() bool {
	_, ok := m.Files[EntryDump]
	return ok
}

// HasData reports whether the archive carries the data-directory tarball.
func (m *Manifest) HasData() bool {
	_, ok := m.Files[EntryData]
	return ok
}

func sha256File(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

// Create writes a backup zip at zipPath containing dumpPath (required),
// dataTarPath (optional; "" skips), and a manifest computed from the
// actual file bytes. The archive is written to a temp sibling first and
// renamed into place only on success, so a crash mid-create never leaves
// a half-written backup under a valid name.
func Create(zipPath, dumpPath, dataTarPath, dumperVersion string, createdAt time.Time) (*Manifest, error) {
	if !ValidBackupName(filepath.Base(zipPath)) {
		return nil, fmt.Errorf("backup: invalid backup name %q", filepath.Base(zipPath))
	}
	m := &Manifest{
		Format:        FormatVersion,
		CreatedAt:     createdAt,
		DumperVersion: dumperVersion,
		Files:         map[string]FileEntry{},
	}
	type member struct{ entry, path string }
	members := []member{{EntryDump, dumpPath}}
	if dataTarPath != "" {
		members = append(members, member{EntryData, dataTarPath})
	}
	for _, mb := range members {
		sum, size, err := sha256File(mb.path)
		if err != nil {
			return nil, fmt.Errorf("backup: hash %s: %w", mb.entry, err)
		}
		m.Files[mb.entry] = FileEntry{SHA256: sum, Size: size}
	}

	manifestJSON, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return nil, err
	}
	tmpPath := zipPath + ".tmp"
	zw, err := os.Create(tmpPath)
	if err != nil {
		return nil, err
	}
	defer func() {
		zw.Close()
		if err != nil {
			os.Remove(tmpPath)
		}
	}()
	arch := zip.NewWriter(zw)
	writeMember := func(entry, path string) error {
		w, err := arch.Create(entry)
		if err != nil {
			return err
		}
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		defer f.Close()
		_, err = io.Copy(w, f)
		return err
	}
	for _, mb := range members {
		if err := writeMember(mb.entry, mb.path); err != nil {
			arch.Close()
			return nil, err
		}
	}
	mw, err := arch.Create(EntryManifest)
	if err != nil {
		arch.Close()
		return nil, err
	}
	if _, err := mw.Write(manifestJSON); err != nil {
		arch.Close()
		return nil, err
	}
	if err := arch.Close(); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	if err := os.Rename(tmpPath, zipPath); err != nil {
		os.Remove(tmpPath)
		return nil, err
	}
	return m, nil
}

// ReadManifest loads and minimally validates the manifest inside a backup
// zip without extracting payloads.
func ReadManifest(zipPath string) (*Manifest, error) {
	r, err := zip.OpenReader(zipPath)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	var mf *zip.File
	for _, f := range r.File {
		if f.Name == EntryManifest {
			mf = f
			break
		}
	}
	if mf == nil {
		return nil, fmt.Errorf("backup: %s missing %s", filepath.Base(zipPath), EntryManifest)
	}
	rc, err := mf.Open()
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	data, err := io.ReadAll(io.LimitReader(rc, 1<<20))
	if err != nil {
		return nil, err
	}
	var m Manifest
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, fmt.Errorf("backup: bad manifest: %w", err)
	}
	if m.Format != FormatVersion {
		return nil, fmt.Errorf("backup: unsupported format %d (want %d)", m.Format, FormatVersion)
	}
	if !m.HasDump() {
		return nil, fmt.Errorf("backup: manifest lists no %s entry", EntryDump)
	}
	return &m, nil
}

// Verify checks that every member the manifest pins is present in the zip
// with the recorded size and SHA-256.
func Verify(zipPath string) (*Manifest, error) {
	m, err := ReadManifest(zipPath)
	if err != nil {
		return nil, err
	}
	r, err := zip.OpenReader(zipPath)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	present := map[string]*zip.File{}
	for _, f := range r.File {
		present[f.Name] = f
	}
	for entry, want := range m.Files {
		f, ok := present[entry]
		if !ok {
			return nil, fmt.Errorf("backup: %s missing entry %s", filepath.Base(zipPath), entry)
		}
		if int64(f.UncompressedSize64) != want.Size {
			return nil, fmt.Errorf("backup: %s entry %s size %d, manifest says %d", filepath.Base(zipPath), entry, f.UncompressedSize64, want.Size)
		}
		rc, err := f.Open()
		if err != nil {
			return nil, err
		}
		h := sha256.New()
		_, copyErr := io.Copy(h, rc)
		rc.Close()
		if copyErr != nil {
			return nil, copyErr
		}
		if got := hex.EncodeToString(h.Sum(nil)); got != want.SHA256 {
			return nil, fmt.Errorf("backup: %s entry %s sha256 mismatch (got %s, want %s)", filepath.Base(zipPath), entry, got, want.SHA256)
		}
	}
	return m, nil
}

// checkMemberSizes compares zip central-directory sizes against the
// manifest without decompressing payloads.
func checkMemberSizes(zipPath string, m *Manifest) error {
	r, err := zip.OpenReader(zipPath)
	if err != nil {
		return err
	}
	defer r.Close()
	present := map[string]uint64{}
	for _, f := range r.File {
		present[f.Name] = f.UncompressedSize64
	}
	for entry, want := range m.Files {
		size, ok := present[entry]
		if !ok {
			return fmt.Errorf("backup: %s missing entry %s", filepath.Base(zipPath), entry)
		}
		if int64(size) != want.Size {
			return fmt.Errorf("backup: %s entry %s size %d, manifest says %d", filepath.Base(zipPath), entry, size, want.Size)
		}
	}
	return nil
}

// ExtractEntry streams one archive member to destPath (created/truncated).
// The member name is a manifest key, never caller input, so no traversal
// is possible through it.
func ExtractEntry(zipPath, entry, destPath string) error {
	r, err := zip.OpenReader(zipPath)
	if err != nil {
		return err
	}
	defer r.Close()
	for _, f := range r.File {
		if f.Name != entry {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return err
		}
		defer rc.Close()
		out, err := os.Create(destPath)
		if err != nil {
			return err
		}
		_, copyErr := io.Copy(out, rc)
		closeErr := out.Close()
		if copyErr != nil {
			return copyErr
		}
		return closeErr
	}
	return fmt.Errorf("backup: entry %q not found", entry)
}

// Info summarizes one backup file for listings.
type Info struct {
	Name      string    `json:"name"`
	Size      int64     `json:"size"`
	CreatedAt time.Time `json:"created_at,omitempty"`
	HasData   bool      `json:"has_data"`
	Valid     bool      `json:"valid"`
	Error     string    `json:"error,omitempty"`
}

// List scans dir for backup archives and summarizes each. Files whose
// manifest cannot be read are listed with Valid=false and the reason —
// listing never fails wholesale because one backup is corrupt.
func List(dir string) ([]Info, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return []Info{}, nil
		}
		return nil, err
	}
	out := []Info{}
	for _, e := range entries {
		if e.IsDir() || !ValidBackupName(e.Name()) {
			continue
		}
		info := Info{Name: e.Name(), Valid: true}
		if st, err := e.Info(); err == nil {
			info.Size = st.Size()
			info.CreatedAt = st.ModTime()
		}
		m, err := ReadManifest(filepath.Join(dir, e.Name()))
		if err != nil {
			info.Valid = false
			info.Error = err.Error()
		} else {
			info.CreatedAt = m.CreatedAt
			info.HasData = m.HasData()
			// Cheap structural check (no decompression): member sizes must
			// match the manifest. Full SHA-256 verification happens at
			// restore-staging and boot-apply time (Verify).
			if err := checkMemberSizes(filepath.Join(dir, e.Name()), m); err != nil {
				info.Valid = false
				info.Error = err.Error()
			}
		}
		out = append(out, info)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// PruneKeep removes all but the keep newest backups in dir (by name,
// which embeds a sortable UTC timestamp). Returns removed names.
func PruneKeep(dir string, keep int) ([]string, error) {
	infos, err := List(dir)
	if err != nil {
		return nil, err
	}
	if keep < 0 {
		keep = 0
	}
	var removed []string
	for i := 0; i+keep < len(infos); i++ {
		name := infos[i].Name
		if err := os.Remove(filepath.Join(dir, name)); err != nil {
			return removed, fmt.Errorf("backup: prune %s: %w", name, err)
		}
		removed = append(removed, name)
	}
	return removed, nil
}

// DSNEnv converts a postgres:// DSN into libpq environment variables so
// pg_dump/psql never receive the password on the command line (visible in
// the process list). Query params are honored for the common keys
// (sslmode); anything else falls back to libpq defaults.
func DSNEnv(dsn string) ([]string, error) {
	u, err := url.Parse(dsn)
	if err != nil {
		return nil, fmt.Errorf("backup: parse DSN: %w", err)
	}
	if u.Scheme != "postgres" && u.Scheme != "postgresql" {
		return nil, fmt.Errorf("backup: unsupported DSN scheme %q", u.Scheme)
	}
	env := []string{}
	set := func(k, v string) {
		if v != "" {
			env = append(env, k+"="+v)
		}
	}
	set("PGHOST", u.Hostname())
	if port := u.Port(); port != "" {
		set("PGPORT", port)
	}
	if u.User != nil {
		set("PGUSER", u.User.Username())
		if pw, ok := u.User.Password(); ok {
			set("PGPASSWORD", pw)
		}
	}
	set("PGDATABASE", strings.TrimPrefix(u.Path, "/"))
	if sslmode := u.Query().Get("sslmode"); sslmode != "" {
		set("PGSSLMODE", sslmode)
	}
	return env, nil
}
