// Package config loads runtime configuration from a JSON file, with environment
// variables taking precedence. Currently it carries the PostgreSQL connection.
package config

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Database is the PostgreSQL connection config. Either set DSN directly, or set
// the component fields and a DSN is assembled from them.
type Database struct {
	DSN      string `json:"dsn"`
	Host     string `json:"host"`
	Port     int    `json:"port"`
	User     string `json:"user"`
	Password string `json:"password"`
	DBName   string `json:"dbname"`
	SSLMode  string `json:"sslmode"`
}

// Config is the on-disk config file shape.
type Config struct {
	Database Database `json:"database"`
	SkillDir string   `json:"skill_dir"`
}

// BaseDir is the directory that anchors all runtime artifacts (config.json and
// the data/ store). It is the directory the running binary lives in, so a
// distributed executable keeps its files next to itself on any OS (Windows,
// Linux, …) regardless of the working directory it is launched from.
//
// When launched via `go run`, the binary is throwaway: it sits either in a temp
// build dir (cache miss → fresh link) OR straight inside the Go build cache
// (cache hit → run from $GOCACHE/.../...-d). We detect both and fall back to the
// current working directory so dev artifacts (data/, transcripts) and config
// resolve against the project dir, not the throwaway binary's location.
func BaseDir() string {
	// cwdAbs keeps the result absolute (and loggable) even on the `go run`
	// fallback path instead of a bare ".".
	cwdAbs := func() string {
		if wd, err := os.Getwd(); err == nil {
			return wd
		}
		return "."
	}
	exe, err := os.Executable()
	if err != nil {
		return cwdAbs()
	}
	dir := filepath.Dir(exe)
	if isGoRunDir(dir) {
		return cwdAbs() // throwaway `go run` binary → use CWD
	}
	return dir
}

// isGoRunDir reports whether dir is where `go run` parked its executable: under
// the system temp dir (cache miss), or anywhere inside a Go build cache
// (…/go-build/…, the cache-hit case — NOT under os.TempDir(), which is why the
// old temp-only check failed intermittently). In both cases the binary is
// throwaway, so config/data must resolve against the CWD.
func isGoRunDir(dir string) bool {
	if tmp := os.TempDir(); tmp != "" {
		if rel, err := filepath.Rel(tmp, dir); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return true
		}
	}
	for _, seg := range strings.Split(filepath.ToSlash(dir), "/") {
		if seg == "go-build" {
			return true
		}
	}
	return false
}

// Path returns the config file path. Resolution order:
//  1. env ARTEX_CONFIG (explicit override)
//  2. config.json in BaseDir (next to the distributed executable / install
//     dir — an installed binary must not silently pick up a stray config.json
//     from whatever directory it happens to be launched in)
//  3. ./config.json in the current working directory (fallback; for `go run`
//     BaseDir already resolves to the CWD, so this changes nothing in dev)
//
// The first existing file wins. If none exist, the BaseDir path is returned so
// the "not found" message points at the installation directory.
func Path() string {
	if v := strings.TrimSpace(os.Getenv("ARTEX_CONFIG")); v != "" {
		return v
	}
	base := filepath.Join(BaseDir(), "config.json")
	candidates := []string{base}
	if cwd, err := os.Getwd(); err == nil {
		if cwdPath := filepath.Join(cwd, "config.json"); cwdPath != base {
			candidates = append(candidates, cwdPath)
		}
	}
	for _, c := range candidates {
		if _, err := os.Stat(c); err == nil {
			return c
		}
	}
	return base
}

// Load reads and parses the config file. A missing/unreadable file yields a zero
// Config (so callers fall back to defaults) rather than an error.
func Load() Config {
	var c Config
	b, err := os.ReadFile(Path())
	if err != nil {
		return c
	}
	_ = json.Unmarshal(b, &c)
	return c
}

// SkillDir returns the skill root directory with precedence:
//
//	env ARTEX_SKILL_DIR  >  config file (skill_dir)  >  BaseDir()/skills
//
// The directory is created if it does not exist.
func SkillDir() string {
	var d string
	if v := strings.TrimSpace(os.Getenv("ARTEX_SKILL_DIR")); v != "" {
		d = v
	} else if v := strings.TrimSpace(Load().SkillDir); v != "" {
		d = v
		if !filepath.IsAbs(d) {
			// A relative skill_dir from the config file anchors to the
			// install dir (BaseDir), not to the launch CWD.
			d = filepath.Join(BaseDir(), d)
		}
	} else {
		d = filepath.Join(BaseDir(), "skills")
	}
	_ = os.MkdirAll(d, 0o755)
	return d
}

// PostgresDSN resolves the connection string with precedence:
//
//	env ARTEX_PG_DSN  >  config file (database.dsn, or assembled from fields)
//
// There is NO built-in fallback: when neither source supplies a database config,
// it returns an error naming the config path it inspected, so startup fails loudly
// instead of silently connecting to a wrong default. source describes where the
// DSN came from (for startup logging).
func PostgresDSN() (dsn, source string, err error) {
	if v := strings.TrimSpace(os.Getenv("ARTEX_PG_DSN")); v != "" {
		return v, "environment variable ARTEX_PG_DSN", nil
	}
	db := Load().Database
	if d := strings.TrimSpace(db.DSN); d != "" {
		return d, "config file " + Path() + " (database.dsn)", nil
	}
	if db.Host != "" || db.DBName != "" || db.User != "" {
		return db.buildDSN(), "config file " + Path() + " (database field)", nil
	}
	return "", "", fmt.Errorf("database configuration not found: ARTEX_PG_DSN is unset and config file %s does not provide database settings (dsn or host/user/dbname). Create the config file or set the environment variable and try again", Path())
}

func (d Database) buildDSN() string {
	host := d.Host
	if host == "" {
		host = "127.0.0.1"
	}
	port := d.Port
	if port == 0 {
		port = 5432
	}
	ssl := d.SSLMode
	if ssl == "" {
		ssl = "disable"
	}
	u := url.URL{
		Scheme: "postgres",
		Host:   host + ":" + strconv.Itoa(port),
		Path:   "/" + d.DBName,
	}
	if d.User != "" {
		if d.Password != "" {
			u.User = url.UserPassword(d.User, d.Password)
		} else {
			u.User = url.User(d.User)
		}
	}
	u.RawQuery = url.Values{"sslmode": {ssl}}.Encode()
	return u.String()
}

// String is a redacted view of the resolved DSN (password masked) for logging.
// It never returns the raw DSN: on parse error a conservative textual mask is
// applied instead, so a malformed DSN cannot leak its secret via logs/errors.
func Redact(dsn string) string {
	u, err := url.Parse(dsn)
	if err != nil {
		return redactDSNTextual(dsn)
	}
	if u.User != nil {
		if _, hasPw := u.User.Password(); hasPw {
			u.User = url.UserPassword(u.User.Username(), "****")
		}
	}
	return redactDSNTextual(u.String())
}

// redactDSNTextual masks credentials without parsing the DSN: it removes the
// password from a scheme://user:pass@host authority and from any
// password=<value> parameter, independent of whether the DSN is well-formed.
func redactDSNTextual(dsn string) string {
	out := dsn
	lower := strings.ToLower(out)
	if i := strings.Index(lower, "password="); i >= 0 {
		start := i + len("password=")
		end := start
		for end < len(out) && out[end] != ' ' && out[end] != '&' && out[end] != ';' && out[end] != '\'' {
			end++
		}
		out = out[:start] + "****" + out[end:]
	}
	if i := strings.Index(out, "://"); i >= 0 {
		rest := out[i+3:]
		authority := rest
		if end := strings.IndexAny(rest, "/?#"); end >= 0 {
			authority = rest[:end]
		}
		if at := strings.Index(authority, "@"); at >= 0 {
			if colon := strings.Index(authority[:at], ":"); colon >= 0 {
				out = out[:i+3] + authority[:colon+1] + "****" + authority[at:] + rest[len(authority):]
			}
		}
	}
	return out
}
