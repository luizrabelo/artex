package server

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/bcrypt"
)

const (
	jwtKeyFilename = "jwt.key"
	authPassKey    = "auth.password_hash"
	jwtTTL         = 24 * time.Hour
	keyChars       = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

	// Match the setup page's minimum-length validation; frontend-only checks can be
	// bypassed by calling the API directly. The maximum is bcrypt's hard limit:
	// GenerateFromPassword returns ErrPasswordTooLong above 72 bytes, so reject early
	// rather than showing a vague password-hashing error.
	minPasswordRunes = 12
	maxPasswordBytes = 72

	// Tokens are bound to this service and this console: validation pins the
	// issuer and audience so a JWT minted for another purpose (even with a
	// leaked key copy) does not authenticate here.
	jwtIssuer   = "artex"
	jwtAudience = "artex-console"
)

// errDataSourceUnavailable is the shared response for failed password-related reads.
// Handlers must not treat "unreadable" as "unset": authInit once allowed an
// unauthenticated request to overwrite the admin password during database errors.
const errDataSourceUnavailable = "Data source is temporarily unavailable; please try again later."

// validatePassword returns an empty string when valid, otherwise a user-facing English reason.
func validatePassword(pw string) string {
	if utf8.RuneCountInString(pw) < minPasswordRunes {
		return fmt.Sprintf("Password must be at least %d characters long", minPasswordRunes)
	}
	if len(pw) > maxPasswordBytes {
		return fmt.Sprintf("Password cannot exceed %d bytes", maxPasswordBytes)
	}
	return ""
}

// generateJWTKey returns a fresh 32-character random signing key.
func generateJWTKey() ([]byte, error) {
	buf := make([]byte, 32)
	for i := range buf {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(keyChars))))
		if err != nil {
			return nil, fmt.Errorf("generate jwt key: %w", err)
		}
		buf[i] = keyChars[n.Int64()]
	}
	return buf, nil
}

// loadOrCreateJWTKey reads the 32-byte signing key from keyDir/jwt.key. keyDir is
// the project base dir (next to the executable), NOT the browsable workspace root
// (dataDir) — the signing key must never be listable/downloadable via the file
// manager. Legacy installs kept it at dataDir/jwt.key; if present there and not yet
// at the new location, it is migrated (key preserved, so sessions stay valid) and
// the old file removed so it disappears from the workspace. On first run a random
// key is generated and persisted.
func loadOrCreateJWTKey(keyDir, dataDir string) ([]byte, error) {
	path := filepath.Join(keyDir, jwtKeyFilename)
	// one-time migration out of the old in-workspace location.
	if legacy := filepath.Join(dataDir, jwtKeyFilename); legacy != path {
		if _, err := os.Stat(path); os.IsNotExist(err) {
			if data, rerr := os.ReadFile(legacy); rerr == nil {
				if werr := os.WriteFile(path, data, 0o600); werr == nil {
					_ = os.Remove(legacy)
					log.Printf("[auth] migrated JWT key from %s to %s (moved out of browsable workspace)", legacy, path)
				}
			}
		}
	}
	if data, err := os.ReadFile(path); err == nil && len(strings.TrimSpace(string(data))) >= 32 {
		return []byte(strings.TrimSpace(string(data))), nil
	}
	buf, err := generateJWTKey()
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, buf, 0600); err != nil {
		return nil, fmt.Errorf("write jwt key: %w", err)
	}
	log.Printf("[auth] wrote new JWT key to %s", path)
	return buf, nil
}

const revokedTokenSettingPrefix = "auth.revoked_tokens."

// signJWT issues a 24-hour HS256 token for the fixed ARTEX account. Each
// token carries a random jti so logout can revoke that one session
// server-side without disturbing the operator's other sessions.
func signJWT(key []byte) (string, error) {
	return signJWTForUser(key, "ARTEX")
}

// signJWTForUser issues a 24-hour HS256 token with Subject=username.
func signJWTForUser(key []byte, username string) (string, error) {
	var jti [16]byte
	if _, err := rand.Read(jti[:]); err != nil {
		return "", fmt.Errorf("generate token id: %w", err)
	}
	now := time.Now()
	return jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.RegisteredClaims{
		ID:        hex.EncodeToString(jti[:]),
		Subject:   username,
		Issuer:    jwtIssuer,
		Audience:  jwt.ClaimStrings{jwtAudience},
		ExpiresAt: jwt.NewNumericDate(now.Add(jwtTTL)),
		IssuedAt:  jwt.NewNumericDate(now),
	}).SignedString(key)
}

func parseJWT(tokenStr string, key []byte) (*jwt.RegisteredClaims, error) {
	var claims jwt.RegisteredClaims
	// Pin HS256 exactly (not merely the HMAC family: HS384/HS512 tokens are
	// rejected) and require our issuer/audience. Tokens issued before this
	// validation existed carry no iss/aud and stop verifying on upgrade;
	// with a 24h TTL the operator simply signs in again.
	t, err := jwt.ParseWithClaims(tokenStr, &claims, func(t *jwt.Token) (any, error) {
		if t.Method == nil || t.Method.Alg() != jwt.SigningMethodHS256.Alg() {
			return nil, fmt.Errorf("unexpected signing method")
		}
		return key, nil
	}, jwt.WithValidMethods([]string{jwt.SigningMethodHS256.Alg()}),
		jwt.WithIssuer(jwtIssuer), jwt.WithAudience(jwtAudience))
	if err != nil {
		return nil, err
	}
	if !t.Valid {
		return nil, fmt.Errorf("invalid token")
	}
	return &claims, nil
}

// verifyJWT returns true when tokenStr is a valid, non-expired HS256 token.
// Callers that hold a Server should use parseJWT + isRevokedToken so logout
// revocations are honored; this helper remains for stateless checks/tests.
func verifyJWT(tokenStr string, key []byte) bool {
	_, err := parseJWT(tokenStr, key)
	return err == nil
}

// tokenRevocationKey identifies one session for the denylist. New tokens use
// their jti; legacy tokens issued before jti existed fall back to a SHA-256
// fingerprint of the whole token so an active pre-upgrade session can still be
// logged out definitively.
func tokenRevocationKey(token string, claims *jwt.RegisteredClaims) string {
	if claims != nil && strings.TrimSpace(claims.ID) != "" {
		return "jti:" + strings.TrimSpace(claims.ID)
	}
	sum := sha256.Sum256([]byte(token))
	return "token:" + hex.EncodeToString(sum[:])
}

func revokedTokenSettingKey(revocationKey string) string {
	return revokedTokenSettingPrefix + revocationKey
}

func (s *Server) isRevokedToken(token string, claims *jwt.RegisteredClaims) (bool, error) {
	key := tokenRevocationKey(token, claims)
	now := time.Now()

	s.revokedMu.Lock()
	if s.revokedTokens == nil {
		s.revokedTokens = map[string]time.Time{}
	}
	if expiresAt, ok := s.revokedTokens[key]; ok {
		if expiresAt.After(now) {
			s.revokedMu.Unlock()
			return true, nil
		}
		delete(s.revokedTokens, key)
	}
	s.revokedMu.Unlock()

	if s.m == nil || s.m.pg == nil {
		return false, nil
	}
	settingKey := revokedTokenSettingKey(key)
	value, ok, err := s.m.pg.GetSetting(settingKey)
	if err != nil {
		return false, err
	}
	if !ok {
		return false, nil
	}
	expiresUnix, err := strconv.ParseInt(strings.TrimSpace(value), 10, 64)
	if err != nil || expiresUnix <= now.Unix() {
		// Expired (or corrupt) rows are inert because the JWT's own exp has
		// passed / validation failed upstream; delete best-effort.
		_ = s.m.pg.DeleteSetting(settingKey)
		return false, nil
	}

	expiresAt := time.Unix(expiresUnix, 0)
	s.revokedMu.Lock()
	if s.revokedTokens == nil {
		s.revokedTokens = map[string]time.Time{}
	}
	s.revokedTokens[key] = expiresAt
	s.revokedMu.Unlock()
	return true, nil
}

func (s *Server) revokeToken(token string, claims *jwt.RegisteredClaims) error {
	key := tokenRevocationKey(token, claims)
	expiresAt := time.Now().Add(jwtTTL)
	if claims != nil && claims.ExpiresAt != nil {
		expiresAt = claims.ExpiresAt.Time
	}
	if !expiresAt.After(time.Now()) {
		return nil
	}

	// Cache first: this process rejects the session immediately even if the
	// durable write below is the part that fails.
	s.revokedMu.Lock()
	if s.revokedTokens == nil {
		s.revokedTokens = map[string]time.Time{}
	}
	for k, exp := range s.revokedTokens {
		if !exp.After(time.Now()) {
			delete(s.revokedTokens, k)
		}
	}
	s.revokedTokens[key] = expiresAt
	s.revokedMu.Unlock()

	if s.m == nil || s.m.pg == nil {
		return nil
	}
	if err := s.m.pg.SetSetting(revokedTokenSettingKey(key), strconv.FormatInt(expiresAt.Unix(), 10)); err != nil {
		return err
	}
	// Best-effort garbage collection so expired denylist rows do not grow the
	// settings table without bound.
	_, _ = s.m.pg.DeleteExpiredSettingsByPrefix(revokedTokenSettingPrefix, time.Now().Unix())
	return nil
}

// requestIsSecure reports whether the browser-facing hop is HTTPS, either
// directly or via the reverse-proxy protocol headers used in the documented
// HTTPS-only deployment. It only controls the cookie Secure attribute.
func requestIsSecure(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	if proto := strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Proto"), ",")[0]); strings.EqualFold(proto, "https") {
		return true
	}
	return strings.Contains(strings.ToLower(r.Header.Get("Forwarded")), "proto=https")
}

func setAuthCookie(w http.ResponseWriter, r *http.Request, token string) {
	http.SetCookie(w, &http.Cookie{
		Name:     "artex_token",
		Value:    token,
		Path:     "/",
		MaxAge:   int(jwtTTL.Seconds()),
		HttpOnly: true,
		Secure:   requestIsSecure(r),
		SameSite: http.SameSiteLaxMode,
	})
}

func clearAuthCookie(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name:     "artex_token",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   requestIsSecure(r),
		SameSite: http.SameSiteLaxMode,
	})
}

// extractToken reads the JWT from the Authorization: Bearer header or the
// artex_token cookie. The ?token= query fallback exists only because native
// EventSource cannot set headers (and cannot send cookies cross-origin in
// dev), so it is accepted solely on the explicit GET SSE routes below — never
// as a general-purpose credential transport in URLs for the rest of the API.
func extractToken(r *http.Request) string {
	if h := r.Header.Get("Authorization"); strings.HasPrefix(h, "Bearer ") {
		return strings.TrimPrefix(h, "Bearer ")
	}
	if c, err := r.Cookie("artex_token"); err == nil && c.Value != "" {
		return c.Value
	}
	if r.Method == http.MethodGet && isSSETokenPath(r.URL.Path) {
		return r.URL.Query().Get("token")
	}
	return ""
}

// isSSETokenPath is the allowlist of GET Server-Sent Events routes that may
// receive the JWT as ?token=. Keep it in sync with the /stream and /events
// handlers registered in server.go and side_questions.go.
func isSSETokenPath(p string) bool {
	switch p {
	case "/api/logs/stream", "/api/update/stream", "/api/exploration/activity/stream":
		return true
	}
	const prefix, suffix = "/api/side-questions/", "/events"
	if strings.HasPrefix(p, prefix) && strings.HasSuffix(p, suffix) {
		id := strings.TrimSuffix(strings.TrimPrefix(p, prefix), suffix)
		return id != "" && !strings.Contains(id, "/")
	}
	return false
}

// dummyBcryptHash is a throwaway bcrypt hash compared against on
// unknown/disabled-account logins so response timing does not reveal
// whether an account exists. Computed lazily (once) to keep package init
// fast in tests that never log in.
var dummyBcryptHash = sync.OnceValue(func() []byte {
	h, _ := bcrypt.GenerateFromPassword([]byte("dummy-password-for-timing-equalization"), bcrypt.DefaultCost)
	return h
})

// sessionValid reports whether a parsed token may authenticate right now.
//
// Post-upgrade tokens carry a sessions row keyed by jti: the row must
// exist, be unrevoked and unexpired, and belong to an enabled user — this
// is what makes logout / password-change / disable actually revoke.
// Pre-upgrade tokens have no row; while the account has NO session rows
// at all they fall back to the legacy persisted denylist (bounded by the
// 24h TTL anyway). The first real login creates a row, after which
// row-less tokens for that account are rejected outright.
func (s *Server) sessionValid(token string, claims *jwt.RegisteredClaims) (bool, error) {
	if s.m == nil || s.m.pg == nil {
		revoked, err := s.isRevokedToken(token, claims)
		return !revoked, err
	}
	pg := s.m.pg
	if claims != nil && strings.TrimSpace(claims.ID) != "" {
		sess, err := pg.GetSession(claims.ID)
		if err != nil {
			return false, err
		}
		if sess != nil {
			if sess.RevokedAt != nil || time.Now().After(sess.ExpiresAt) {
				return false, nil
			}
			user, err := pg.GetUserByUsername(claims.Subject)
			if err != nil {
				return false, err
			}
			if user == nil || !user.Enabled {
				return false, nil
			}
			return true, nil
		}
		any, err := pg.UserHasAnySession(claims.Subject)
		if err != nil {
			return false, err
		}
		if any {
			return false, nil
		}
	}
	revoked, err := s.isRevokedToken(token, claims)
	return !revoked, err
}

// issueSession signs a token for user, persists its session row (jti-keyed,
// revocable), sets the auth cookie, and returns the token. Callers have
// already verified credentials and hold a non-nil pg (via s.pg).
func (s *Server) issueSession(w http.ResponseWriter, r *http.Request, user *db.User) (string, error) {
	tok, err := signJWTForUser(s.jwtKey, user.Username)
	if err != nil {
		return "", err
	}
	if s.m != nil && s.m.pg != nil {
		claims, err := parseJWT(tok, s.jwtKey)
		if err != nil {
			return "", err
		}
		var exp time.Time
		if claims.ExpiresAt != nil {
			exp = claims.ExpiresAt.Time
		}
		if err := s.m.pg.CreateSession(&db.Session{
			JTI:       claims.ID,
			UserID:    user.ID,
			Username:  user.Username,
			ExpiresAt: exp,
			UserAgent: r.UserAgent(),
			IP:        loginClientIP(r),
		}); err != nil {
			return "", err
		}
	}
	setAuthCookie(w, r, tok)
	return tok, nil
}

// resolveAccountHash returns the bcrypt hash authenticate against for
// username: the users-table row when present, else the legacy settings
// hash (pre-migration deployments and direct-Server test doubles). The
// returned user is nil on the legacy path; hash is "" when neither exists.
func (s *Server) resolveAccountHash(pg *db.DB, username string) (string, *db.User, error) {
	user, err := pg.GetUserByUsername(username)
	if err != nil {
		return "", nil, err
	}
	if user != nil {
		return user.PasswordHash, user, nil
	}
	v, ok, err := pg.GetSetting(authPassKey)
	if err != nil {
		return "", nil, err
	}
	if !ok {
		return "", nil, nil
	}
	return v, nil, nil
}

// requireSessionUser validates the caller's session (the /api/auth/*
// routes are exempt from requireAuth, so handlers validate here) and
// returns the authenticated enabled user plus claims. Every failure path
// has already written the response.
func (s *Server) requireSessionUser(w http.ResponseWriter, r *http.Request) (*db.User, *jwt.RegisteredClaims, bool) {
	pg := s.pg(w)
	if pg == nil {
		return nil, nil, false
	}
	tok := extractToken(r)
	claims, err := parseJWT(tok, s.jwtKey)
	if err != nil {
		writeErr(w, 401, "Unauthorized")
		return nil, nil, false
	}
	valid, err := s.sessionValid(tok, claims)
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return nil, nil, false
	}
	if !valid {
		writeErr(w, 401, "Unauthorized")
		return nil, nil, false
	}
	user, err := pg.GetUserByUsername(claims.Subject)
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return nil, nil, false
	}
	if user == nil || !user.Enabled {
		writeErr(w, 401, "Unauthorized")
		return nil, nil, false
	}
	return user, claims, true
}

// requireAuth wraps h with JWT validation.
// /api/auth/* and /api/health are exempt.
func (s *Server) requireAuth(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		if strings.HasPrefix(p, "/api/auth/") || p == "/api/health" {
			h.ServeHTTP(w, r)
			return
		}
		tok := extractToken(r)
		if tok == "" {
			writeErr(w, 401, "Unauthorized")
			return
		}
		claims, err := parseJWT(tok, s.jwtKey)
		if err != nil {
			// Clear a stale HttpOnly cookie here: JavaScript cannot delete it,
			// and leaving it behind makes the Next proxy bounce /login back to
			// the app forever.
			clearAuthCookie(w, r)
			writeErr(w, 401, "Token is invalid or expired")
			return
		}
		valid, err := s.sessionValid(tok, claims)
		if err != nil {
			writeErr(w, 503, errDataSourceUnavailable)
			return
		}
		if !valid {
			clearAuthCookie(w, r)
			writeErr(w, 401, "Token is invalid or expired")
			return
		}
		h.ServeHTTP(w, r)
	})
}

// GET /api/auth/status — reports whether the admin password has been
// initialised and whether the caller already holds a valid (non-revoked)
// session. The authenticated flag lets the browser guard the app without
// reading the HttpOnly session cookie from JavaScript.
// A read failure must return 503, not initialized:false: the frontend sends users
// to /setup when initialized is false (login/page.tsx), and disguising a database
// failure as HTTP 200 would encourage overwriting an existing password.
func (s *Server) authStatus(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	count, err := pg.CountUsers()
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	legacyHash, _, err := pg.GetSetting(authPassKey)
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	authenticated := false
	if tok := extractToken(r); tok != "" {
		if claims, err := parseJWT(tok, s.jwtKey); err == nil {
			valid, err := s.sessionValid(tok, claims)
			if err != nil {
				writeErr(w, 503, errDataSourceUnavailable)
				return
			}
			authenticated = valid
		}
	}
	writeJSON(w, 200, map[string]any{"initialized": count > 0 || legacyHash != "", "authenticated": authenticated})
}

// POST /api/auth/init — sets the password for the first time; rejected if already set.
func (s *Server) authInit(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	count, err := pg.CountUsers()
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	if count > 0 {
		writeErr(w, 403, "Password has already been set")
		return
	}
	existing, _, err := pg.GetSetting(authPassKey)
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	if existing != "" {
		writeErr(w, 403, "Password has already been set")
		return
	}
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decode(r, &req); err != nil || req.Password == "" {
		writeErr(w, 400, "Password cannot be empty")
		return
	}
	// The initial account is the fixed single-operator ARTEX account (see
	// CreateUser below). Reject an explicitly different username instead of
	// silently discarding it: callers that send one must find out the account
	// they will actually sign in with is always ARTEX (the web UI never sends
	// a username and shows ARTEX read-only at login).
	if req.Username != "" && req.Username != "ARTEX" {
		writeErr(w, 400, "The initial account is fixed as ARTEX; omit username or use ARTEX")
		return
	}
	if msg := validatePassword(req.Password); msg != "" {
		writeErr(w, 400, msg)
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcrypt.DefaultCost)
	if err != nil {
		writeErr(w, 500, "Failed to hash password")
		return
	}
	// CreateUser is INSERT ... ON CONFLICT DO NOTHING on the username
	// unique constraint: the checks above are only a fast-failure path and
	// the constraint guarantees first-time initialization even when two
	// setups race through the bcrypt hash. The fixed ARTEX account is the
	// initial user; further accounts are added via POST /api/auth/users.
	user, created, err := pg.CreateUser("ARTEX", string(hash))
	if err != nil {
		writeErr(w, 500, "Failed to save: "+err.Error())
		return
	}
	if !created {
		writeErr(w, 403, "Password has already been set")
		return
	}
	tok, err := s.issueSession(w, r, user)
	if err != nil {
		log.Printf("[auth] session issue failed: %v", err)
		writeErr(w, 500, "Failed to generate token")
		return
	}
	writeJSON(w, 200, map[string]any{"token": tok})
}

// POST /api/auth/logout — revokes the presented session server-side until the
// token's own expiry (persisted denylist + in-memory cache), then clears the
// auth cookie. Repeating logout with an already-revoked token is idempotent:
// it still clears the cookie and succeeds, so a flaky network or a second
// tab cannot trap the operator in a half-logged-out state.
func (s *Server) authLogout(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil {
		return
	}
	token := extractToken(r)
	claims, err := parseJWT(token, s.jwtKey)
	if err != nil {
		clearAuthCookie(w, r)
		writeErr(w, 401, "Unauthorized")
		return
	}
	// Session-row revocation for post-upgrade tokens; pre-upgrade tokens
	// (no row) fall through to the legacy persisted denylist below.
	if s.m != nil && s.m.pg != nil && strings.TrimSpace(claims.ID) != "" {
		sess, err := s.m.pg.GetSession(claims.ID)
		if err != nil {
			writeErr(w, 503, errDataSourceUnavailable)
			return
		}
		if sess != nil {
			if err := s.m.pg.RevokeSession(claims.ID); err != nil {
				log.Printf("[auth] logout session revocation failed: %v", err)
				clearAuthCookie(w, r)
				writeErr(w, 500, "Logout failed on the server; the session could not be revoked")
				return
			}
			clearAuthCookie(w, r)
			writeJSON(w, 200, map[string]any{"ok": true})
			return
		}
	}
	revoked, err := s.isRevokedToken(token, claims)
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	if !revoked {
		if err := s.revokeToken(token, claims); err != nil {
			log.Printf("[auth] logout revocation persist failed: %v", err)
			clearAuthCookie(w, r)
			writeErr(w, 500, "Logout failed on the server; the session was revoked only in this process")
			return
		}
	}
	clearAuthCookie(w, r)
	writeJSON(w, 200, map[string]any{"ok": true})
}

// POST /api/auth/change-password — changes the admin password. Requires a valid
// token (this route is under /api/auth/* which requireAuth exempts, so the token
// is validated here) AND the current password.
func (s *Server) authChangePassword(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	token := extractToken(r)
	claims, err := parseJWT(token, s.jwtKey)
	if err != nil {
		writeErr(w, 401, "Unauthorized")
		return
	}
	var req struct {
		OldPassword string `json:"old_password"`
		NewPassword string `json:"new_password"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "Invalid request format")
		return
	}
	if req.NewPassword == "" {
		writeErr(w, 400, "New password cannot be empty")
		return
	}
	if msg := validatePassword(req.NewPassword); msg != "" {
		writeErr(w, 400, msg)
		return
	}
	// The current-password check is a password oracle just like login: apply
	// the same per-IP budget before touching the stored hash or bcrypt, plus a
	// second bucket keyed by a hash of the presented token so rotating source
	// IPs cannot reset the budget for one stolen/valid session.
	clientIP := loginClientIP(r)
	throttleKeys := []string{clientIP, passwordConfirmationThrottleKey(token)}
	if wait := loginThrottle.retryAfterAny(throttleKeys...); wait > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(int(wait.Seconds())+1))
		writeErr(w, 429, "Too many failed password confirmation attempts; try again later")
		return
	}
	valid, err := s.sessionValid(token, claims)
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	if !valid {
		writeErr(w, 401, "Unauthorized")
		return
	}
	hash, user, err := s.resolveAccountHash(pg, claims.Subject)
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	if hash == "" {
		writeErr(w, 403, "Password has not been initialized; set a password first")
		return
	}
	if err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(req.OldPassword)); err != nil {
		loginThrottle.recordFailureKeys(throttleKeys...)
		writeErr(w, 401, "Current password is incorrect")
		return
	}
	loginThrottle.recordSuccessKeys(throttleKeys...)
	newHash, err := bcrypt.GenerateFromPassword([]byte(req.NewPassword), bcrypt.DefaultCost)
	if err != nil {
		writeErr(w, 500, "Failed to hash password")
		return
	}
	if user != nil {
		if err := pg.SetUserPasswordHash(user.ID, string(newHash)); err != nil {
			writeErr(w, 500, "Failed to save: "+err.Error())
			return
		}
		// Keep the legacy setting in sync so a stale hash can never be
		// resurrected into an account by the boot-time migration.
		_ = pg.SetSetting(authPassKey, string(newHash))
		// Revoke every OTHER session (audit A2): tokens minted before this
		// change — including a stolen one — stop working; the session that
		// proved the old password stays valid.
		if err := pg.RevokeAllUserSessions(user.ID, claims.ID); err != nil {
			log.Printf("[auth] session revocation after password change failed: %v", err)
			writeErr(w, 500, "Password changed, but session revocation failed; sign in again on other devices to force re-authentication")
			return
		}
		setAuthCookie(w, r, token)
		writeJSON(w, 200, map[string]any{"ok": true, "token": token})
		return
	}
	// Legacy path (password still only in settings): persist, denylist the
	// presented token, and issue its replacement.
	if err := pg.SetSetting(authPassKey, string(newHash)); err != nil {
		writeErr(w, 500, "Failed to save: "+err.Error())
		return
	}
	if err := s.revokeToken(token, claims); err != nil {
		log.Printf("[auth] token revocation after password change failed: %v", err)
		writeErr(w, 500, "Password changed, but session revocation failed; restart the server to revoke existing sessions")
		return
	}
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		writeErr(w, 500, "Failed to generate token")
		return
	}
	setAuthCookie(w, r, tok)
	writeJSON(w, 200, map[string]any{"ok": true, "token": tok})
}

// Login throttling (audit finding A1). The username is fixed and known, so
// without a brake an attacker can guess passwords online at bcrypt speed.
// After a few free failures per source IP, further attempts are delayed with
// exponential backoff (429 + Retry-After) before any password comparison.
// State is in-memory and per-process: a restart clears it, which is fine —
// backoff is a speed bump, not a lockout promise. X-Forwarded-For is
// deliberately ignored (trusting it would let attackers rotate fake IPs);
// behind a reverse proxy all clients share the proxy's bucket.
const (
	loginFreeFailures = 5
	loginBaseBackoff  = time.Second
	loginMaxBackoff   = 60 * time.Second
)

type loginAttemptState struct {
	failures     int
	blockedUntil time.Time
}

type loginThrottler struct {
	mu   sync.Mutex
	byIP map[string]*loginAttemptState
}

var loginThrottle = &loginThrottler{byIP: map[string]*loginAttemptState{}}

func (t *loginThrottler) retryAfter(ip string) time.Duration {
	t.mu.Lock()
	defer t.mu.Unlock()
	st := t.byIP[ip]
	if st == nil {
		return 0
	}
	return time.Until(st.blockedUntil)
}

func (t *loginThrottler) recordFailure(ip string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	st := t.byIP[ip]
	if st == nil {
		st = &loginAttemptState{}
		t.byIP[ip] = st
	}
	st.failures++
	if st.failures >= loginFreeFailures {
		shift := st.failures - loginFreeFailures
		if shift > 6 {
			shift = 6
		}
		d := loginBaseBackoff << shift
		if d > loginMaxBackoff {
			d = loginMaxBackoff
		}
		st.blockedUntil = time.Now().Add(d)
	}
	if len(t.byIP) > 4096 { // opportunistic sweep of expired entries
		now := time.Now()
		for k, v := range t.byIP {
			if v.blockedUntil.Before(now) {
				delete(t.byIP, k)
			}
		}
	}
}

func (t *loginThrottler) recordSuccess(ip string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.byIP, ip)
}

func (t *loginThrottler) retryAfterAny(keys ...string) time.Duration {
	var wait time.Duration
	for _, key := range keys {
		if d := t.retryAfter(key); d > wait {
			wait = d
		}
	}
	return wait
}

func (t *loginThrottler) recordFailureKeys(keys ...string) {
	for _, key := range keys {
		t.recordFailure(key)
	}
}

func (t *loginThrottler) recordSuccessKeys(keys ...string) {
	for _, key := range keys {
		t.recordSuccess(key)
	}
}

// passwordConfirmationThrottleKey derives a stable, non-reversible bucket for a
// verified bearer token without retaining the token itself as a map key.
func passwordConfirmationThrottleKey(token string) string {
	return stepUpThrottleKey("change-password", token)
}

// stepUpThrottleKey derives the per-operation token bucket for password step-up
// checks. The scope namespaces buckets so failed update confirmations cannot
// throttle change-password (and vice-versa); the token itself is never retained.
func stepUpThrottleKey(scope, token string) string {
	sum := sha256.Sum256([]byte(token))
	return scope + ":" + hex.EncodeToString(sum[:])
}

// requirePasswordStepUp re-authenticates the caller by CURRENT password — the
// step-up the single-operator session token cannot provide on its own. Every
// valid session reaches these handlers; this makes the credential behind the
// session prove itself again before an irreversible operation (binary
// replacement/rollback today; stored-key base_url changes in a later fix).
//
// The check mirrors change-password: the shared login throttler with a source
// IP bucket plus a per-operation token bucket, consulted BEFORE the stored
// hash or bcrypt runs. A wrong password records failures on both buckets
// (401); success clears them. Fail-closed: no initialized password → 403
// (there is nothing to step up with); DB unavailable → 503. Returns true only
// on a correct password; every failure path has already written the response.
func (s *Server) requirePasswordStepUp(w http.ResponseWriter, r *http.Request, scope, password string) bool {
	pg := s.pg(w)
	if pg == nil {
		return false
	}
	token := extractToken(r)
	clientIP := loginClientIP(r)
	throttleKeys := []string{clientIP, stepUpThrottleKey(scope, token)}
	if wait := loginThrottle.retryAfterAny(throttleKeys...); wait > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(int(wait.Seconds())+1))
		writeErr(w, 429, "Too many failed password confirmation attempts; try again later")
		return false
	}
	// Authenticate against the CALLER's account (token subject), falling
	// back to the fixed ARTEX legacy hash when the token carries no
	// resolvable subject — preserving the pre-users behavior exactly.
	username := "ARTEX"
	if claims, err := parseJWT(token, s.jwtKey); err == nil && claims.Subject != "" {
		username = claims.Subject
	}
	hash, _, err := s.resolveAccountHash(pg, username)
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return false
	}
	if hash == "" {
		writeErr(w, 403, "Password has not been initialized; set a password first")
		return false
	}
	if err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)); err != nil {
		loginThrottle.recordFailureKeys(throttleKeys...)
		writeErr(w, 401, "Current password is incorrect")
		return false
	}
	loginThrottle.recordSuccessKeys(throttleKeys...)
	return true
}

// loginClientIP extracts the source IP from RemoteAddr (never X-Forwarded-For).
func loginClientIP(r *http.Request) string {
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil && host != "" {
		return host
	}
	return r.RemoteAddr
}

// POST /api/auth/login — validates username/password and returns a JWT.
func (s *Server) authLogin(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "Invalid request format")
		return
	}
	clientIP := loginClientIP(r)
	if wait := loginThrottle.retryAfter(clientIP); wait > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(int(wait.Seconds())+1))
		writeErr(w, 429, "Too many failed login attempts; try again later")
		return
	}
	user, err := pg.GetUserByUsername(req.Username)
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	if user == nil || !user.Enabled {
		// Legacy fixed-account fallback: deployments whose password still
		// lives only in settings (boot seeding normally folds it into the
		// ARTEX user; this keeps direct-Server setups working unchanged).
		if user == nil && req.Username == "ARTEX" {
			lh, ok, lerr := pg.GetSetting(authPassKey)
			if lerr != nil {
				writeErr(w, 503, errDataSourceUnavailable)
				return
			}
			if !ok || lh == "" {
				writeErr(w, 403, "Password has not been initialized; set a password first")
				return
			}
			if err := bcrypt.CompareHashAndPassword([]byte(lh), []byte(req.Password)); err != nil {
				loginThrottle.recordFailure(clientIP)
				writeErr(w, 401, "Username or password is incorrect")
				return
			}
			loginThrottle.recordSuccess(clientIP)
			tok, err := signJWT(s.jwtKey)
			if err != nil {
				writeErr(w, 500, "Failed to generate token")
				return
			}
			setAuthCookie(w, r, tok)
			writeJSON(w, 200, map[string]any{"token": tok})
			return
		}
		// Unknown or disabled account: burn one bcrypt comparison so the
		// timing does not reveal whether the account exists. A disabled
		// account never falls back to the legacy hash above.
		_ = bcrypt.CompareHashAndPassword(dummyBcryptHash(), []byte(req.Password))
		loginThrottle.recordFailure(clientIP)
		writeErr(w, 401, "Username or password is incorrect")
		return
	}
	if err := bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte(req.Password)); err != nil {
		loginThrottle.recordFailure(clientIP)
		writeErr(w, 401, "Username or password is incorrect")
		return
	}
	loginThrottle.recordSuccess(clientIP)
	// Opportunistic pruning of expired session rows.
	if _, err := pg.DeleteExpiredSessions(time.Now().Add(-jwtTTL)); err != nil {
		log.Printf("[auth] expired session cleanup: %v", err)
	}
	tok, err := s.issueSession(w, r, user)
	if err != nil {
		log.Printf("[auth] session issue failed: %v", err)
		writeErr(w, 500, "Failed to generate token")
		return
	}
	writeJSON(w, 200, map[string]any{"token": tok})
}
