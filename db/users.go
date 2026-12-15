package db

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// User account model (migration 0004). The server used to hold a single
// password hash in settings (auth.password_hash) for the fixed ARTEX
// account; users/sessions give it real accounts and per-token revocable
// sessions keyed by JWT jti.

type User struct {
	ID           int64     `json:"id"`
	Username     string    `json:"username"`
	PasswordHash string    `json:"-"`
	Enabled      bool      `json:"enabled"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

type Session struct {
	JTI       string     `json:"jti"`
	UserID    int64      `json:"user_id"`
	Username  string     `json:"username"`
	CreatedAt time.Time  `json:"created_at"`
	ExpiresAt time.Time  `json:"expires_at"`
	RevokedAt *time.Time `json:"revoked_at,omitempty"`
	UserAgent string     `json:"user_agent,omitempty"`
	IP        string     `json:"ip,omitempty"`
	// Current is set by listing handlers (not a column): true when this row
	// is the caller's own session.
	Current bool `json:"current,omitempty"`
}

// ErrUserExists reports a username uniqueness conflict.
var ErrUserExists = errors.New("user already exists")

func isNoRows(err error) bool { return errors.Is(err, sql.ErrNoRows) }

// ValidateUsernameShape enforces the account-name rules shared by create
// and lookup paths: 1-64 chars, no whitespace or control characters (the
// username rides in the JWT sub claim and in audit columns).
func ValidateUsernameShape(username string) error {
	if username == "" || len(username) > 64 {
		return errors.New("username must be 1-64 characters")
	}
	for _, r := range username {
		if r <= ' ' || r == 0x7f {
			return errors.New("username must not contain whitespace or control characters")
		}
	}
	return nil
}

func scanUser(scannable interface{ Scan(...any) error }) (*User, error) {
	u := &User{}
	if err := scannable.Scan(&u.ID, &u.Username, &u.PasswordHash, &u.Enabled, &u.CreatedAt, &u.UpdatedAt); err != nil {
		return nil, err
	}
	return u, nil
}

const userColumns = `id, username, password_hash, enabled, created_at, updated_at`

// GetUserByUsername returns the user or (nil, nil) when absent.
func (d *DB) GetUserByUsername(username string) (*User, error) {
	u, err := scanUser(d.QueryRow(
		`SELECT `+userColumns+` FROM users WHERE username = $1`, username))
	if err != nil {
		if isNoRows(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("get user %q: %w", username, err)
	}
	return u, nil
}

// GetUserByID returns the user or (nil, nil) when absent.
func (d *DB) GetUserByID(id int64) (*User, error) {
	u, err := scanUser(d.QueryRow(
		`SELECT `+userColumns+` FROM users WHERE id = $1`, id))
	if err != nil {
		if isNoRows(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("get user %d: %w", id, err)
	}
	return u, nil
}

// CreateUser inserts a new enabled user. created=false (with a nil error)
// when the username is already taken.
func (d *DB) CreateUser(username, passwordHash string) (u *User, created bool, err error) {
	if err := ValidateUsernameShape(username); err != nil {
		return nil, false, err
	}
	if strings.TrimSpace(passwordHash) == "" {
		return nil, false, errors.New("password hash must not be empty")
	}
	u, err = scanUser(d.QueryRow(
		`INSERT INTO users (username, password_hash) VALUES ($1, $2)
		 ON CONFLICT (username) DO NOTHING
		 RETURNING `+userColumns,
		username, passwordHash))
	if err != nil {
		if isNoRows(err) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("create user %q: %w", username, err)
	}
	return u, true, nil
}

// SetUserPasswordHash replaces a user's bcrypt hash.
func (d *DB) SetUserPasswordHash(userID int64, passwordHash string) error {
	if strings.TrimSpace(passwordHash) == "" {
		return errors.New("password hash must not be empty")
	}
	if _, err := d.Exec(
		`UPDATE users SET password_hash = $2, updated_at = now() WHERE id = $1`,
		userID, passwordHash); err != nil {
		return fmt.Errorf("set password hash for user %d: %w", userID, err)
	}
	return nil
}

// SetUserEnabled flips the enabled flag.
func (d *DB) SetUserEnabled(userID int64, enabled bool) error {
	if _, err := d.Exec(
		`UPDATE users SET enabled = $2, updated_at = now() WHERE id = $1`,
		userID, enabled); err != nil {
		return fmt.Errorf("set enabled for user %d: %w", userID, err)
	}
	return nil
}

// CountUsers returns the number of accounts.
func (d *DB) CountUsers() (int, error) {
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM users`).Scan(&n); err != nil {
		return 0, fmt.Errorf("count users: %w", err)
	}
	return n, nil
}

// ListUsers returns all accounts ordered by id (PasswordHash is never
// serialized to JSON).
func (d *DB) ListUsers() ([]*User, error) {
	rows, err := d.Query(
		`SELECT ` + userColumns + ` FROM users ORDER BY id`)
	if err != nil {
		return nil, fmt.Errorf("list users: %w", err)
	}
	defer rows.Close()
	out := []*User{}
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, fmt.Errorf("list users: %w", err)
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// CreateSession records an issued token (jti from the JWT claims).
func (d *DB) CreateSession(s *Session) error {
	if s == nil || strings.TrimSpace(s.JTI) == "" {
		return errors.New("session jti must not be empty")
	}
	if _, err := d.Exec(
		`INSERT INTO sessions (jti, user_id, username, expires_at, user_agent, ip)
		 VALUES ($1, $2, $3, $4, $5, $6)
		 ON CONFLICT (jti) DO NOTHING`,
		s.JTI, s.UserID, s.Username, s.ExpiresAt, s.UserAgent, s.IP); err != nil {
		return fmt.Errorf("create session: %w", err)
	}
	return nil
}

const sessionColumns = `jti, user_id, username, created_at, expires_at, revoked_at, user_agent, ip`

func scanSession(scannable interface{ Scan(...any) error }) (*Session, error) {
	s := &Session{}
	if err := scannable.Scan(&s.JTI, &s.UserID, &s.Username, &s.CreatedAt, &s.ExpiresAt, &s.RevokedAt, &s.UserAgent, &s.IP); err != nil {
		return nil, err
	}
	return s, nil
}

// GetSession returns the session row by jti or (nil, nil) when absent.
func (d *DB) GetSession(jti string) (*Session, error) {
	s, err := scanSession(d.QueryRow(
		`SELECT `+sessionColumns+` FROM sessions WHERE jti = $1`, jti))
	if err != nil {
		if isNoRows(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("get session: %w", err)
	}
	return s, nil
}

// RevokeSession marks one session revoked (idempotent).
func (d *DB) RevokeSession(jti string) error {
	if _, err := d.Exec(
		`UPDATE sessions SET revoked_at = now() WHERE jti = $1 AND revoked_at IS NULL`, jti); err != nil {
		return fmt.Errorf("revoke session: %w", err)
	}
	return nil
}

// RevokeAllUserSessions revokes every live session of a user except
// exceptJTI (pass "" to revoke all). Called on password change and on
// account disable.
func (d *DB) RevokeAllUserSessions(userID int64, exceptJTI string) error {
	if _, err := d.Exec(
		`UPDATE sessions SET revoked_at = now()
		  WHERE user_id = $1 AND revoked_at IS NULL AND jti <> $2`,
		userID, exceptJTI); err != nil {
		return fmt.Errorf("revoke user sessions: %w", err)
	}
	return nil
}

// ListUserSessions returns live (unrevoked, unexpired) sessions of a user,
// newest first.
func (d *DB) ListUserSessions(userID int64) ([]*Session, error) {
	rows, err := d.Query(
		`SELECT `+sessionColumns+`
		   FROM sessions
		  WHERE user_id = $1 AND revoked_at IS NULL AND expires_at > now()
		  ORDER BY created_at DESC`, userID)
	if err != nil {
		return nil, fmt.Errorf("list user sessions: %w", err)
	}
	defer rows.Close()
	out := []*Session{}
	for rows.Next() {
		s, err := scanSession(rows)
		if err != nil {
			return nil, fmt.Errorf("list user sessions: %w", err)
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// UserHasAnySession reports whether the username has any session rows at
// all. The auth middleware uses it to distinguish "token predates session
// tracking" (zero rows → legacy denylist grace) from "session revoked or
// deleted" (rows exist, this jti missing → reject).
func (d *DB) UserHasAnySession(username string) (bool, error) {
	var exists bool
	if err := d.QueryRow(
		`SELECT EXISTS(SELECT 1 FROM sessions WHERE username = $1)`, username).Scan(&exists); err != nil {
		return false, fmt.Errorf("user has sessions: %w", err)
	}
	return exists, nil
}

// DeleteUserByUsername removes the account row. Session rows referencing it
// must be removed first (DeleteUserSessions) unless the FK cascades. Tests
// exercising real init/login flows against a shared package database use it
// to restore the no-account state other tests rely on (legacy password
// fallback, first-init assumptions).
func (d *DB) DeleteUserByUsername(username string) error {
	if _, err := d.Exec(`DELETE FROM users WHERE username = $1`, username); err != nil {
		return fmt.Errorf("delete user: %w", err)
	}
	return nil
}

// DeleteUserSessions removes every session row of a user. Unlike revocation
// (rows stay for audit), deletion also clears UserHasAnySession — tests that
// exercise real init/login flows against a shared package database use it to
// restore the no-sessions state legacy-token tests rely on.
func (d *DB) DeleteUserSessions(userID int64) error {
	if _, err := d.Exec(`DELETE FROM sessions WHERE user_id = $1`, userID); err != nil {
		return fmt.Errorf("delete user sessions: %w", err)
	}
	return nil
}

// DeleteExpiredSessions prunes rows past expiry (revoked rows too once
// expired). Returns rows removed; run opportunistically at login.
func (d *DB) DeleteExpiredSessions(before time.Time) (int64, error) {
	res, err := d.Exec(`DELETE FROM sessions WHERE expires_at < $1`, before)
	if err != nil {
		return 0, fmt.Errorf("delete expired sessions: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, nil
	}
	return n, nil
}

// legacyAuthHashSetting mirrors the server package's authPassKey constant
// ("auth.password_hash"); kept as a literal here to avoid an import cycle
// (db is lower-level than server).
const legacyAuthHashSetting = "auth.password_hash"

// migrateLegacyAuthUser folds the pre-users single-password setting into
// the users table: when no account exists yet and the legacy hash is
// present, the fixed ARTEX account is created with that hash. Idempotent
// (no-op once any user exists) and safe under concurrent boots via the
// ON CONFLICT guard. Called at the top of seedBuiltins; the settings
// row is left in place (inert once users exist, and kept in sync by
// password changes).
func (d *DB) migrateLegacyAuthUser() error {
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM users`).Scan(&n); err != nil {
		return fmt.Errorf("count users (legacy auth migration): %w", err)
	}
	if n > 0 {
		return nil
	}
	var hash string
	err := d.QueryRow(
		`SELECT value FROM settings WHERE key = $1`, legacyAuthHashSetting).Scan(&hash)
	if err != nil {
		if isNoRows(err) {
			return nil
		}
		return fmt.Errorf("read legacy auth hash: %w", err)
	}
	if strings.TrimSpace(hash) == "" {
		return nil
	}
	if _, err := d.Exec(
		`INSERT INTO users (username, password_hash) VALUES ('ARTEX', $1)
		 ON CONFLICT (username) DO NOTHING`, hash); err != nil {
		return fmt.Errorf("migrate legacy auth user: %w", err)
	}
	return nil
}
