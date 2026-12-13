// Package config loads runtime configuration from a JSON file, with environment
// variables taking precedence. Currently it carries the PostgreSQL connection.
package config

import (
	"encoding/json"
	"fmt"
	"net"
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
		source = "environment variable ARTEX_PG_DSN"
		if err := validatePostgresDSN(v, source); err != nil {
			return "", "", err
		}
		return v, source, nil
	}
	db := Load().Database
	if d := strings.TrimSpace(db.DSN); d != "" {
		source = "config file " + Path() + " (database.dsn)"
		if err := validatePostgresDSN(d, source); err != nil {
			return "", "", err
		}
		return d, source, nil
	}
	if db.Host != "" || db.DBName != "" || db.User != "" {
		dsn = db.buildDSN()
		source = "config file " + Path() + " (database field)"
		if err := validatePostgresDSN(dsn, source); err != nil {
			return "", "", err
		}
		return dsn, source, nil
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
	ssl := strings.TrimSpace(d.SSLMode)
	if ssl == "" {
		// Secure by default: plaintext is only the loopback/dev default. A
		// remote host must opt into TLS explicitly (or acknowledge a trusted
		// private network with ARTEX_PG_ALLOW_PLAINTEXT=1, which
		// validatePostgresDSN enforces for explicit plaintext modes).
		if isLocalPostgresTarget([]string{host}) {
			ssl = "disable"
		} else {
			ssl = "require"
		}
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

// validatePostgresDSN fails closed when a non-loopback PostgreSQL target would
// be contacted without a TLS mode that requires encryption. It understands
// both pgx URL DSNs and libpq keyword/value DSNs. The only escape hatch is the
// explicit operator acknowledgement ARTEX_PG_ALLOW_PLAINTEXT=1, intended for a
// trusted private network (for example the unpublished PostgreSQL service on
// the Docker Compose network); it is never inferred from the DSN itself.
//
// Error messages deliberately contain neither the DSN nor its password.
func validatePostgresDSN(dsn, source string) error {
	hosts, sslmode, err := postgresDSNTLSInfo(dsn)
	if err != nil {
		return fmt.Errorf("invalid PostgreSQL DSN from %s: %w", source, err)
	}
	if isLocalPostgresTarget(hosts) {
		return nil
	}
	switch strings.ToLower(strings.TrimSpace(sslmode)) {
	case "require", "verify-ca", "verify-full":
		return nil
	}
	if strings.TrimSpace(os.Getenv("ARTEX_PG_ALLOW_PLAINTEXT")) == "1" {
		return nil
	}
	effective := strings.TrimSpace(sslmode)
	if effective == "" {
		effective = "unset (driver default may fall back to plaintext)"
	}
	return fmt.Errorf("insecure PostgreSQL TLS configuration from %s: the target host is not loopback and sslmode is %q. Set sslmode=require or sslmode=verify-full, or set ARTEX_PG_ALLOW_PLAINTEXT=1 only when the database is reachable exclusively over a trusted private network", source, effective)
}

func postgresDSNTLSInfo(dsn string) (hosts []string, sslmode string, err error) {
	dsn = strings.TrimSpace(dsn)
	if strings.Contains(dsn, "://") {
		u, parseErr := url.Parse(dsn)
		if parseErr != nil {
			return nil, "", fmt.Errorf("could not parse connection URL")
		}
		if scheme := strings.ToLower(u.Scheme); scheme != "postgres" && scheme != "postgresql" {
			return nil, "", fmt.Errorf("unsupported URL scheme %q", u.Scheme)
		}
		q := u.Query()
		host := u.Hostname()
		if q.Has("host") {
			host = q.Get("host")
		}
		return splitPostgresHosts(host), q.Get("sslmode"), nil
	}
	params, parseErr := parsePostgresKeywordDSN(dsn)
	if parseErr != nil {
		return nil, "", parseErr
	}
	return splitPostgresHosts(params["host"]), params["sslmode"], nil
}

func parsePostgresKeywordDSN(dsn string) (map[string]string, error) {
	params := make(map[string]string)
	i := 0
	for i < len(dsn) {
		for i < len(dsn) && (dsn[i] == ' ' || dsn[i] == '\t' || dsn[i] == '\n' || dsn[i] == '\r') {
			i++
		}
		if i >= len(dsn) {
			break
		}
		keyStart := i
		for i < len(dsn) && dsn[i] != '=' && dsn[i] != ' ' && dsn[i] != '\t' {
			i++
		}
		if i == keyStart {
			return nil, fmt.Errorf("malformed keyword/value DSN")
		}
		key := strings.ToLower(dsn[keyStart:i])
		for i < len(dsn) && (dsn[i] == ' ' || dsn[i] == '\t') {
			i++
		}
		if i >= len(dsn) || dsn[i] != '=' {
			return nil, fmt.Errorf("malformed keyword/value DSN")
		}
		i++
		for i < len(dsn) && (dsn[i] == ' ' || dsn[i] == '\t') {
			i++
		}
		var value strings.Builder
		if i < len(dsn) && dsn[i] == '\'' {
			i++
			closed := false
			for i < len(dsn) {
				if dsn[i] == '\\' && i+1 < len(dsn) {
					value.WriteByte(dsn[i+1])
					i += 2
					continue
				}
				if dsn[i] == '\'' {
					closed = true
					i++
					break
				}
				value.WriteByte(dsn[i])
				i++
			}
			if !closed {
				return nil, fmt.Errorf("unterminated quoted value in keyword/value DSN")
			}
		} else {
			for i < len(dsn) && dsn[i] != ' ' && dsn[i] != '\t' && dsn[i] != '\n' && dsn[i] != '\r' {
				if dsn[i] == '\\' && i+1 < len(dsn) {
					value.WriteByte(dsn[i+1])
					i += 2
					continue
				}
				value.WriteByte(dsn[i])
				i++
			}
		}
		params[key] = value.String()
	}
	if len(params) == 0 {
		return nil, fmt.Errorf("empty keyword/value DSN")
	}
	return params, nil
}

func splitPostgresHosts(host string) []string {
	if strings.TrimSpace(host) == "" {
		return nil
	}
	parts := strings.Split(host, ",")
	hosts := make([]string, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if len(part) >= 2 && part[0] == '[' && part[len(part)-1] == ']' {
			part = part[1 : len(part)-1]
		}
		if part != "" {
			hosts = append(hosts, part)
		}
	}
	return hosts
}

func isLocalPostgresTarget(hosts []string) bool {
	for _, host := range hosts {
		if !isLocalPostgresHost(host) {
			return false
		}
	}
	return true
}

func isLocalPostgresHost(host string) bool {
	host = strings.TrimSpace(host)
	if host == "" || strings.HasPrefix(host, "/") {
		// No TCP host (driver default) or an absolute Unix-socket directory.
		return true
	}
	lower := strings.ToLower(host)
	if lower == "localhost" || strings.HasSuffix(lower, ".localhost") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

// sensitiveDSNKeys are query/fragment/keyword parameter names whose values
// are credential-bearing and must never survive redaction.
var sensitiveDSNKeys = map[string]bool{
	"password": true, "passwd": true, "pgpassword": true, "pass": true, "pwd": true,
	"access_token": true, "refresh_token": true, "id_token": true, "token": true,
	"auth": true, "api_key": true, "apikey": true, "x-api-key": true,
	"secret": true, "client_secret": true,
}

func maskSensitiveValues(q url.Values) {
	for k := range q {
		if sensitiveDSNKeys[strings.ToLower(k)] {
			q[k] = []string{"****"}
		}
	}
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
		} else if u.User.Username() != "" {
			// Token-only userinfo (postgres://<token>@host/db): a bare
			// "username" may itself be a credential, so mask it whole.
			// A plain username-only DSN is masked as well — fail closed.
			u.User = url.User("****")
		}
	}
	if u.RawQuery != "" {
		q := u.Query()
		maskSensitiveValues(q)
		u.RawQuery = q.Encode()
	}
	if u.Fragment != "" && strings.Contains(u.Fragment, "=") {
		if f, ferr := url.ParseQuery(u.Fragment); ferr == nil {
			maskSensitiveValues(f)
			u.Fragment = f.Encode()
		}
	}
	return redactDSNTextual(u.String())
}

// redactDSNTextual masks credentials without parsing the DSN: it removes the
// password (or token-only userinfo) from a scheme://user@host authority and
// the value of any sensitive <key>=<value> parameter, independent of
// whether the DSN is well-formed.
func redactDSNTextual(dsn string) string {
	out := dsn
	// Sensitive key=value parameters (URL query and keyword DSN forms),
	// matched case-insensitively in a single left-to-right scan.
	{
		lower := strings.ToLower(out)
		var b strings.Builder
		pos := 0
		for pos < len(out) {
			nextIdx, nextKeyLen := -1, 0
			for key := range sensitiveDSNKeys {
				if rel := strings.Index(lower[pos:], key+"="); rel >= 0 {
					if nextIdx < 0 || pos+rel < nextIdx {
						nextIdx, nextKeyLen = pos+rel, len(key)+1
					}
				}
			}
			if nextIdx < 0 {
				b.WriteString(out[pos:])
				break
			}
			start := nextIdx + nextKeyLen
			end := start
			for end < len(out) && out[end] != ' ' && out[end] != '&' && out[end] != ';' && out[end] != '\'' && out[end] != '#' {
				end++
			}
			b.WriteString(out[pos:start])
			b.WriteString("****")
			pos = end
		}
		out = b.String()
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
			} else if at > 0 && authority[:at] != "****" {
				out = out[:i+3] + "****" + authority[at:] + rest[len(authority):]
			}
		}
	}
	return out
}
