package server

import (
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/golang-jwt/jwt/v5"
)

// GetSetting distinguishes "key not found" from "read failed" only through error;
// value is an empty string in both cases. If password handlers treat an error as
// "not set yet", a database outage can expose initialization: authInit may let an
// unauthenticated request overwrite the admin password, while authStatus may send
// the frontend to /setup to do exactly that.
//
// These tests close the handler's connection pool to simulate read failures and
// assert that both handlers fail closed.
func TestAuthStatusFailsClosedWhenDataSourceUnavailable(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()
	// Close the pool so later GetSetting calls return an error rather than sql.ErrNoRows.
	if err := m.pg.Close(); err != nil {
		t.Fatal(err)
	}

	s := &Server{m: m}
	w := httptest.NewRecorder()
	s.authStatus(w, httptest.NewRequest("GET", "/api/auth/status", nil))

	if w.Code != 503 {
		t.Fatalf("status=%d want 503 (treating a read failure as uninitialized could send users to /setup to overwrite the password); body=%s", w.Code, w.Body.String())
	}
	var payload struct {
		Initialized *bool `json:"initialized"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &payload); err == nil && payload.Initialized != nil {
		t.Fatalf("must not return initialized after a read failure; got %v", *payload.Initialized)
	}
}

func TestAuthInitFailsClosedWhenDataSourceUnavailable(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()
	if err := m.pg.Close(); err != nil {
		t.Fatal(err)
	}

	s := &Server{m: m}
	w := httptest.NewRecorder()
	body := strings.NewReader(`{"password":"correct horse battery"}`)
	s.authInit(w, httptest.NewRequest("POST", "/api/auth/init", body))

	if w.Code != 503 {
		t.Fatalf("status=%d want 503 (allowing initialization after a read failure could let an unauthenticated request overwrite the password); body=%s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), "token") {
		t.Fatalf("must not issue a token after a read failure: %s", w.Body.String())
	}
}

// The initial account is fixed as ARTEX: a divergent username on init must be
// rejected explicitly (400, no account created) instead of being silently
// discarded while the caller believes they chose their sign-in name. The
// fixed name then signs in normally; the rejected name never exists.
func TestAuthInitRejectsDivergentUsername(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()

	s := &Server{m: m, jwtKey: []byte(strings.Repeat("k", 32))}
	init := func(body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		s.authInit(w, httptest.NewRequest("POST", "/api/auth/init", strings.NewReader(body)))
		return w
	}

	w := init(`{"username":"operator","password":"correct horse battery"}`)
	if w.Code != 400 {
		t.Fatalf("divergent username: status=%d want 400; body=%s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), "token") {
		t.Fatalf("must not issue a token for a divergent username: %s", w.Body.String())
	}
	if count, err := m.pg.CountUsers(); err != nil || count != 0 {
		t.Fatalf("divergent username must not create an account: count=%d err=%v", count, err)
	}

	if w := init(`{"username":"ARTEX","password":"correct horse battery"}`); w.Code != 200 {
		t.Fatalf("init as ARTEX: status=%d want 200; body=%s", w.Code, w.Body.String())
	}
	// The successful init/login below persist a real ARTEX account with
	// session rows. Later tests in this package share this database and rely
	// on its absence: session-aware auth rejects legacy (pre-session) tokens
	// for users that have session rows (TestCoreTaskLifecyclePG), and step-up
	// resolves the account hash over the legacy settings fallback whenever
	// the ARTEX row exists (TestMCPServerPG). Remove both again to leave the
	// shared database as found.
	user, err := m.pg.GetUserByUsername("ARTEX")
	if err != nil || user == nil {
		t.Fatalf("init must create the ARTEX account: user=%v err=%v", user, err)
	}
	defer func() {
		if err := m.pg.DeleteUserSessions(user.ID); err != nil {
			t.Errorf("cleanup sessions: %v", err)
		}
		if err := m.pg.DeleteUserByUsername("ARTEX"); err != nil {
			t.Errorf("cleanup user: %v", err)
		}
	}()

	login := func(body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		s.authLogin(w, httptest.NewRequest("POST", "/api/auth/login", strings.NewReader(body)))
		return w
	}
	if w := login(`{"username":"operator","password":"correct horse battery"}`); w.Code != 401 {
		t.Fatalf("login as divergent name: status=%d want 401; body=%s", w.Code, w.Body.String())
	}
	if w := login(`{"username":"ARTEX","password":"correct horse battery"}`); w.Code != 200 {
		t.Fatalf("login as ARTEX: status=%d want 200; body=%s", w.Code, w.Body.String())
	}
}

func TestExtractTokenQueryOnlyOnSSEGETRoutes(t *testing.T) {
	cases := []struct {
		name       string
		method     string
		target     string
		authHeader string
		cookie     string
		want       string
	}{
		{name: "bearer works on a mutating route", method: http.MethodPost, target: "http://example.test/api/tasks?token=query-token", authHeader: "Bearer header-token", want: "header-token"},
		{name: "cookie works on a mutating route", method: http.MethodPost, target: "http://example.test/api/tasks?token=query-token", cookie: "query-cookie", want: "query-cookie"},
		{name: "query token rejected outside SSE", method: http.MethodGet, target: "http://example.test/api/tasks?token=query-token", want: ""},
		{name: "query token rejected on a non-SSE suffix", method: http.MethodGet, target: "http://example.test/api/tasks/123/events?token=query-token", want: ""},
		{name: "query token rejected for non-GET SSE path", method: http.MethodPost, target: "http://example.test/api/logs/stream?token=query-token", want: ""},
		{name: "logs stream", method: http.MethodGet, target: "http://example.test/api/logs/stream?since=0&token=query-token", want: "query-token"},
		{name: "update stream", method: http.MethodGet, target: "http://example.test/api/update/stream?token=query-token", want: "query-token"},
		{name: "activity stream", method: http.MethodGet, target: "http://example.test/api/exploration/activity/stream?task=t1&token=query-token", want: "query-token"},
		{name: "side-question events", method: http.MethodGet, target: "http://example.test/api/side-questions/req-1/events?token=query-token", want: "query-token"},
		{name: "side-question events requires one id segment", method: http.MethodGet, target: "http://example.test/api/side-questions/a/b/events?token=query-token", want: ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(tc.method, tc.target, nil)
			if tc.authHeader != "" {
				r.Header.Set("Authorization", tc.authHeader)
			}
			if tc.cookie != "" {
				r.AddCookie(&http.Cookie{Name: "artex_token", Value: tc.cookie})
			}
			if got := extractToken(r); got != tc.want {
				t.Fatalf("extractToken() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestRequireAuthRejectsQueryTokenOutsideSSE(t *testing.T) {
	key := []byte(strings.Repeat("k", 32))
	token, err := signJWT(key)
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{jwtKey: key}
	handler := s.requireAuth(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/api/tasks?token="+token, nil))
	if recorder.Code != http.StatusUnauthorized {
		t.Fatalf("non-SSE GET with ?token= status=%d, want 401; body=%s", recorder.Code, recorder.Body.String())
	}

	recorder = httptest.NewRecorder()
	handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/api/logs/stream?token="+token, nil))
	if recorder.Code != http.StatusOK {
		t.Fatalf("SSE GET with ?token= status=%d, want 200; body=%s", recorder.Code, recorder.Body.String())
	}
}

func TestSignJWTIncludesUniqueJTI(t *testing.T) {
	key := []byte(strings.Repeat("k", 32))
	tok1, err := signJWT(key)
	if err != nil {
		t.Fatal(err)
	}
	tok2, err := signJWT(key)
	if err != nil {
		t.Fatal(err)
	}
	if tok1 == tok2 {
		t.Fatal("two issued tokens must differ by jti")
	}
	c1, err := parseJWT(tok1, key)
	if err != nil {
		t.Fatal(err)
	}
	c2, err := parseJWT(tok2, key)
	if err != nil {
		t.Fatal(err)
	}
	if c1.ID == "" || c2.ID == "" || c1.ID == c2.ID {
		t.Fatalf("issued jtis must be present and unique, got %q and %q", c1.ID, c2.ID)
	}
	if got := tokenRevocationKey(tok1, c1); got != "jti:"+c1.ID {
		t.Fatalf("revocation key=%q, want jti key", got)
	}
}

func TestRequireAuthRejectsRevokedTokenAndLegacyFallback(t *testing.T) {
	key := []byte(strings.Repeat("r", 32))
	s := &Server{m: &Manager{}, jwtKey: key}
	handler := s.requireAuth(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	token, err := signJWT(key)
	if err != nil {
		t.Fatal(err)
	}
	claims, err := parseJWT(token, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.revokeToken(token, claims); err != nil {
		t.Fatal(err)
	}
	recorder := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/api/tasks", nil)
	r.Header.Set("Authorization", "Bearer "+token)
	handler.ServeHTTP(recorder, r)
	if recorder.Code != http.StatusUnauthorized {
		t.Fatalf("revoked token status=%d, want 401; body=%s", recorder.Code, recorder.Body.String())
	}

	// A different session remains usable.
	token2, err := signJWT(key)
	if err != nil {
		t.Fatal(err)
	}
	recorder = httptest.NewRecorder()
	r = httptest.NewRequest(http.MethodGet, "/api/tasks", nil)
	r.Header.Set("Authorization", "Bearer "+token2)
	handler.ServeHTTP(recorder, r)
	if recorder.Code != http.StatusOK {
		t.Fatalf("fresh token status=%d, want 200; body=%s", recorder.Code, recorder.Body.String())
	}

	// Legacy pre-jti tokens can still be revoked via the token fingerprint.
	legacy, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.RegisteredClaims{
		Subject:   "ARTEX",
		Issuer:    jwtIssuer,
		Audience:  jwt.ClaimStrings{jwtAudience},
		ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
		IssuedAt:  jwt.NewNumericDate(time.Now()),
	}).SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	legacyClaims, err := parseJWT(legacy, key)
	if err != nil {
		t.Fatal(err)
	}
	legacyKey := tokenRevocationKey(legacy, legacyClaims)
	if !strings.HasPrefix(legacyKey, "token:") || strings.Contains(legacyKey, legacy) {
		t.Fatalf("legacy revocation key must be a fingerprint, got %q", legacyKey)
	}
	if err := s.revokeToken(legacy, legacyClaims); err != nil {
		t.Fatal(err)
	}
	recorder = httptest.NewRecorder()
	r = httptest.NewRequest(http.MethodGet, "/api/tasks", nil)
	r.Header.Set("Authorization", "Bearer "+legacy)
	handler.ServeHTTP(recorder, r)
	if recorder.Code != http.StatusUnauthorized {
		t.Fatalf("revoked legacy token status=%d, want 401; body=%s", recorder.Code, recorder.Body.String())
	}
}

func TestAuthLogoutRevokesTokenServerSide(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()

	s := &Server{m: m, jwtKey: []byte(strings.Repeat("k", 32))}
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	claims, err := parseJWT(token, s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	settingKey := revokedTokenSettingKey(tokenRevocationKey(token, claims))
	defer func() { _ = m.pg.DeleteSetting(settingKey) }()

	r := httptest.NewRequest(http.MethodPost, "/api/auth/logout", nil)
	r.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	s.authLogout(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("logout status=%d, want 200; body=%s", w.Code, w.Body.String())
	}
	if cookie := w.Header().Get("Set-Cookie"); !strings.Contains(cookie, "artex_token=") || !strings.Contains(cookie, "Max-Age=0") {
		t.Fatalf("logout must clear the auth cookie, Set-Cookie=%q", cookie)
	}
	if _, ok, err := m.pg.GetSetting(settingKey); err != nil || !ok {
		t.Fatalf("revocation was not persisted: ok=%v err=%v", ok, err)
	}

	// A second logout with the same token is idempotent.
	w = httptest.NewRecorder()
	r = httptest.NewRequest(http.MethodPost, "/api/auth/logout", nil)
	r.Header.Set("Authorization", "Bearer "+token)
	s.authLogout(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("second logout status=%d, want 200; body=%s", w.Code, w.Body.String())
	}

	// And the revoked credential no longer passes requireAuth.
	recorder := httptest.NewRecorder()
	r = httptest.NewRequest(http.MethodGet, "/api/tasks", nil)
	r.Header.Set("Authorization", "Bearer "+token)
	s.requireAuth(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})).ServeHTTP(recorder, r)
	if recorder.Code != http.StatusUnauthorized {
		t.Fatalf("revoked token after logout status=%d, want 401; body=%s", recorder.Code, recorder.Body.String())
	}
}

func TestSetAuthCookieAttributesAndTTL(t *testing.T) {
	key := []byte(strings.Repeat("k", 32))
	token, err := signJWT(key)
	if err != nil {
		t.Fatal(err)
	}
	claims, err := parseJWT(token, key)
	if err != nil {
		t.Fatal(err)
	}
	ttl := claims.ExpiresAt.Time.Sub(claims.IssuedAt.Time)
	if ttl < 23*time.Hour || ttl > 24*time.Hour {
		t.Fatalf("session TTL=%v, want ~24h", ttl)
	}

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/api/auth/login", nil)
	setAuthCookie(w, r, token)
	cookie := w.Header().Get("Set-Cookie")
	for _, want := range []string{"artex_token=" + token, "Path=/", "Max-Age=86400", "HttpOnly", "SameSite=Lax"} {
		if !strings.Contains(cookie, want) {
			t.Fatalf("cookie missing %q: %q", want, cookie)
		}
	}
	if strings.Contains(cookie, " Secure") {
		t.Fatalf("plain HTTP request must not require Secure cookie: %q", cookie)
	}

	// HTTPS directly or via reverse-proxy protocol header marks it Secure.
	for name, mutate := range map[string]func(*http.Request){
		"tls":              func(r *http.Request) { r.TLS = &tls.ConnectionState{} },
		"forwarded-proto":  func(r *http.Request) { r.Header.Set("X-Forwarded-Proto", "https") },
		"forwarded-header": func(r *http.Request) { r.Header.Set("Forwarded", "for=203.0.113.1;proto=https") },
	} {
		t.Run(name, func(t *testing.T) {
			w := httptest.NewRecorder()
			r := httptest.NewRequest(http.MethodPost, "/api/auth/login", nil)
			mutate(r)
			setAuthCookie(w, r, token)
			if cookie := w.Header().Get("Set-Cookie"); !strings.Contains(cookie, " Secure") {
				t.Fatalf("expected Secure cookie, got %q", cookie)
			}
		})
	}
}

func TestRequireAuthClearsStaleCookieOnInvalidToken(t *testing.T) {
	s := &Server{m: &Manager{}, jwtKey: []byte(strings.Repeat("k", 32))}
	handler := s.requireAuth(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	r := httptest.NewRequest(http.MethodGet, "/api/tasks", nil)
	r.Header.Set("Authorization", "Bearer not-a-real-token")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("status=%d, want 401", w.Code)
	}
	if cookie := w.Header().Get("Set-Cookie"); !strings.Contains(cookie, "artex_token=") || !strings.Contains(cookie, "Max-Age=0") {
		t.Fatalf("401 must clear the stale HttpOnly cookie, Set-Cookie=%q", cookie)
	}
}

func TestAuthLogoutInvalidTokenClearsCookie(t *testing.T) {
	s := &Server{m: &Manager{pg: &db.DB{}}, jwtKey: []byte(strings.Repeat("k", 32))}
	w := httptest.NewRecorder()
	s.authLogout(w, httptest.NewRequest(http.MethodPost, "/api/auth/logout", nil))
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("status=%d, want 401; body=%s", w.Code, w.Body.String())
	}
	if cookie := w.Header().Get("Set-Cookie"); !strings.Contains(cookie, "artex_token=") || !strings.Contains(cookie, "Max-Age=0") {
		t.Fatalf("invalid logout must clear the cookie, Set-Cookie=%q", cookie)
	}
}

func TestValidatePassword(t *testing.T) {
	for _, tc := range []struct {
		name, pw string
		wantErr  bool
	}{
		{"empty", "", true},
		{"seven characters", "1234567", true},
		{"eleven characters", "12345678901", true},
		{"twelve characters", "123456789012", false},
		{"twelve multibyte characters counted as runes", strings.Repeat("é", 12), false},
		{"three multibyte characters exceed 8 bytes but have only 3 runes", "ééé", true},
		{"72 bytes", strings.Repeat("a", 72), false},
		{"73 bytes exceed bcrypt limit", strings.Repeat("a", 73), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := validatePassword(tc.pw); (got != "") != tc.wantErr {
				t.Fatalf("validatePassword(%q)=%q, wantErr=%v", tc.pw, got, tc.wantErr)
			}
		})
	}
}

func TestJWTRequiresIssuerAudienceAndHS256(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	good, err := signJWT(key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parseJWT(good, key); err != nil {
		t.Fatalf("signed token should verify: %v", err)
	}
	claims := func() jwt.RegisteredClaims {
		return jwt.RegisteredClaims{
			Subject:   "ARTEX",
			Issuer:    jwtIssuer,
			Audience:  jwt.ClaimStrings{jwtAudience},
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
			IssuedAt:  jwt.NewNumericDate(time.Now()),
		}
	}
	// HS384 is in the HMAC family but not the pinned algorithm.
	hs384, err := jwt.NewWithClaims(jwt.SigningMethodHS384, claims()).SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parseJWT(hs384, key); err == nil {
		t.Fatal("HS384 token must be rejected")
	}
	// Missing issuer/audience (pre-upgrade token shape) is rejected.
	noIss := claims()
	noIss.Issuer = ""
	noIss.Audience = nil
	legacy, err := jwt.NewWithClaims(jwt.SigningMethodHS256, noIss).SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parseJWT(legacy, key); err == nil {
		t.Fatal("token without issuer/audience must be rejected")
	}
	// Wrong audience is rejected.
	wrongAud := claims()
	wrongAud.Audience = jwt.ClaimStrings{"someone-else"}
	other, err := jwt.NewWithClaims(jwt.SigningMethodHS256, wrongAud).SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parseJWT(other, key); err == nil {
		t.Fatal("token with a foreign audience must be rejected")
	}
}

func TestHealthHidesVersionFromAnonymousCallers(t *testing.T) {
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef")}
	// Anonymous liveness probe: no version disclosed.
	w := httptest.NewRecorder()
	s.health(w, httptest.NewRequest("GET", "/api/health", nil))
	if strings.Contains(w.Body.String(), `"version"`) {
		t.Fatalf("anonymous health response leaked the build version: %s", w.Body.String())
	}
	// Authenticated caller (session cookie rides along same-origin): version shown.
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("GET", "/api/health", nil)
	r.AddCookie(&http.Cookie{Name: "artex_token", Value: tok})
	w = httptest.NewRecorder()
	s.health(w, r)
	if !strings.Contains(w.Body.String(), `"version"`) {
		t.Fatalf("authenticated health response should include the version: %s", w.Body.String())
	}
}
