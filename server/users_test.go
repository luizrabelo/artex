package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"golang.org/x/crypto/bcrypt"
)

func TestSignJWTForUserSubject(t *testing.T) {
	key := []byte("01234567890123456789012345678901")
	tok, err := signJWTForUser(key, "alice")
	if err != nil {
		t.Fatal(err)
	}
	claims, err := parseJWT(tok, key)
	if err != nil {
		t.Fatal(err)
	}
	if claims.Subject != "alice" {
		t.Fatalf("subject=%q, want alice", claims.Subject)
	}
	if claims.ID == "" {
		t.Fatal("jti must be set (sessions are keyed by it)")
	}
	def, err := signJWT(key)
	if err != nil {
		t.Fatal(err)
	}
	dc, err := parseJWT(def, key)
	if err != nil {
		t.Fatal(err)
	}
	if dc.Subject != "ARTEX" {
		t.Fatalf("default subject=%q, want ARTEX", dc.Subject)
	}
}

// TestUsersSessionsLifecyclePG covers the users/sessions model end to end:
// login issues a revocable session row, row-less tokens are rejected once
// the account has rows (and graced before), logout/disable/change-password
// revocation semantics, and step-up gating on admin mutations. Uses its
// own account so shared test databases stay deterministic.
func TestUsersSessionsLifecyclePG(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()
	td := t.TempDir()
	s := New(context.Background(), m, td, td, td)
	h := s.Handler()
	pg := m.pg

	const username = "b7alice"
	const password = "alice-password-123"
	const newPassword = "alice-new-password-456"
	if _, err := pg.Exec(`DELETE FROM users WHERE username = $1`, username); err != nil {
		t.Skipf("cleanup users: %v", err)
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		t.Fatal(err)
	}
	alice, created, err := pg.CreateUser(username, string(hash))
	if err != nil || !created {
		t.Fatalf("create user: created=%v err=%v", created, err)
	}

	do := func(method, path, token string, body any) (int, map[string]any) {
		var r *http.Request
		if body != nil {
			b, _ := json.Marshal(body)
			r = httptest.NewRequest(method, path, bytes.NewReader(b))
		} else {
			r = httptest.NewRequest(method, path, nil)
		}
		// Distinct source IP so this test's login-throttle bucket is not
		// drained by failures recorded by earlier tests in the package.
		r.RemoteAddr = "198.51.100.77:4321"
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}
	login := func(user, pw string) (int, string) {
		code, out := do("POST", "/api/auth/login", "", map[string]any{"username": user, "password": pw})
		tok, _ := out["token"].(string)
		return code, tok
	}

	// Login issues a session row keyed by the token jti.
	code, tok1 := login(username, password)
	if code != 200 || tok1 == "" {
		t.Fatalf("login: code=%d token=%q", code, tok1)
	}
	claims1, err := parseJWT(tok1, s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	sess, err := pg.GetSession(claims1.ID)
	if err != nil || sess == nil {
		t.Fatalf("session row missing after login: sess=%v err=%v", sess, err)
	}
	if sess.Username != username || sess.UserID != alice.ID {
		t.Fatalf("session row mismatch: %+v", sess)
	}

	// Wrong password and unknown user both fail generically.
	if code, _ := login(username, "wrong-password-000"); code != 401 {
		t.Fatalf("wrong password login code=%d, want 401", code)
	}
	if code, _ := login("b7nosuchuser", password); code != 401 {
		t.Fatalf("unknown user login code=%d, want 401", code)
	}

	// A second login = second live session; listing flags the current one.
	code, tok2 := login(username, password)
	if code != 200 || tok2 == "" || tok2 == tok1 {
		t.Fatalf("second login: code=%d", code)
	}
	code, out := do("GET", "/api/auth/sessions", tok1, nil)
	if code != 200 {
		t.Fatalf("list sessions code=%d body=%v", code, out)
	}
	list, _ := out["sessions"].([]any)
	if len(list) != 2 {
		t.Fatalf("sessions=%d, want 2 (%v)", len(list), out)
	}
	current := 0
	for _, item := range list {
		if m2, ok := item.(map[string]any); ok && m2["current"] == true {
			current++
			if m2["jti"] != claims1.ID {
				t.Fatalf("current session should be tok1's jti, got %v", m2["jti"])
			}
		}
	}
	if current != 1 {
		t.Fatalf("current-flagged sessions=%d, want exactly 1", current)
	}

	// Row-less token (no session row) is rejected now that the account has
	// rows — strict per-jti enforcement.
	bareTok, err := signJWTForUser(s.jwtKey, username)
	if err != nil {
		t.Fatal(err)
	}
	if code, _ := do("GET", "/api/auth/users", bareTok, nil); code != 401 {
		t.Fatalf("bare token with existing rows code=%d, want 401", code)
	}

	// Change-password revokes OTHER sessions but keeps the current one.
	code, out = do("POST", "/api/auth/change-password", tok1, map[string]any{
		"old_password": password, "new_password": newPassword,
	})
	if code != 200 {
		t.Fatalf("change-password code=%d body=%v", code, out)
	}
	if out["token"] != tok1 {
		t.Fatal("change-password should keep the current token")
	}
	if code, _ := do("GET", "/api/auth/users", tok1, nil); code != 200 {
		t.Fatalf("current session after change-password code=%d, want 200", code)
	}
	if code, _ := do("GET", "/api/auth/users", tok2, nil); code != 401 {
		t.Fatalf("other session after change-password code=%d, want 401", code)
	}
	// Old password no longer logs in; new one does.
	if code, _ := login(username, password); code != 401 {
		t.Fatalf("old password login code=%d, want 401", code)
	}
	code, tok3 := login(username, newPassword)
	if code != 200 {
		t.Fatalf("new password login code=%d, want 200", code)
	}

	// Revoking another own session requires step-up; wrong step-up fails.
	code, _ = do("DELETE", "/api/auth/sessions/"+claims1.ID, tok3, map[string]any{"password": "not-the-password"})
	if code != 401 {
		t.Fatalf("revoke with wrong step-up code=%d, want 401", code)
	}
	code, _ = do("DELETE", "/api/auth/sessions/"+claims1.ID, tok3, map[string]any{"password": newPassword})
	if code != 200 {
		t.Fatalf("revoke with step-up code=%d, want 200", code)
	}
	if code, _ := do("GET", "/api/auth/users", tok1, nil); code != 401 {
		t.Fatalf("revoked session tok1 code=%d, want 401", code)
	}

	// Creating a user requires step-up with the caller's password.
	code, _ = do("POST", "/api/auth/users", tok3, map[string]any{
		"username": "b7bob", "password": "bob-password-12345", "stepup_password": "nope-nope-nope",
	})
	if code != 401 {
		t.Fatalf("create user wrong step-up code=%d, want 401", code)
	}
	code, out = do("POST", "/api/auth/users", tok3, map[string]any{
		"username": "b7bob", "password": "bob-password-12345", "stepup_password": newPassword,
	})
	if code != 201 {
		t.Fatalf("create user code=%d body=%v", code, out)
	}
	code, out = do("POST", "/api/auth/users", tok3, map[string]any{
		"username": "b7bob", "password": "bob-password-12345", "stepup_password": newPassword,
	})
	if code != 409 {
		t.Fatalf("duplicate create code=%d, want 409 (body=%v)", code, out)
	}
	if _, err := pg.Exec(`DELETE FROM users WHERE username = 'b7bob'`); err != nil {
		t.Fatalf("cleanup bob: %v", err)
	}

	// Logout revokes the presented session.
	code, _ = do("POST", "/api/auth/logout", tok3, nil)
	if code != 200 {
		t.Fatalf("logout code=%d, want 200", code)
	}
	if code, _ := do("GET", "/api/auth/users", tok3, nil); code != 401 {
		t.Fatalf("post-logout token code=%d, want 401", code)
	}

	// Grace window: with zero session rows the denylist path accepts a
	// bare (pre-upgrade-style) token for the enabled user.
	if _, err := pg.Exec(`DELETE FROM sessions WHERE username = $1`, username); err != nil {
		t.Fatal(err)
	}
	code, _ = do("GET", "/api/auth/users", bareTok, nil)
	if code != 200 {
		t.Fatalf("legacy grace bare token code=%d, want 200", code)
	}

	// Disabling revokes all sessions and blocks login; self-disable refused.
	_, tok4 := login(username, newPassword)
	enablePath := "/api/auth/users/" + itoa(alice.ID) + "/enabled"
	code, _ = do("POST", enablePath, tok4, map[string]any{"enabled": false, "stepup_password": newPassword})
	if code != 400 {
		t.Fatalf("self-disable code=%d, want 400", code)
	}
	// Another enabled user disables alice.
	bobHash, _ := bcrypt.GenerateFromPassword([]byte("bob-password-12345"), bcrypt.DefaultCost)
	bob, _, err := pg.CreateUser("b7bob", string(bobHash))
	if err != nil {
		t.Fatal(err)
	}
	_, bobTok := login("b7bob", "bob-password-12345")
	code, _ = do("POST", enablePath, bobTok, map[string]any{"enabled": false, "stepup_password": "bob-password-12345"})
	if code != 200 {
		t.Fatalf("disable alice code=%d, want 200", code)
	}
	if code, _ := do("GET", "/api/auth/users", tok4, nil); code != 401 {
		t.Fatalf("disabled user's session code=%d, want 401", code)
	}
	if code, _ := login(username, newPassword); code != 401 {
		t.Fatalf("disabled login code=%d, want 401", code)
	}
	// Re-enable restores login.
	code, _ = do("POST", "/api/auth/users/"+itoa(bob.ID)+"/enabled", bobTok, map[string]any{"enabled": true, "stepup_password": "bob-password-12345"})
	if code != 200 {
		t.Fatalf("bob touch-enabled code=%d, want 200", code)
	}
	code, _ = do("POST", enablePath, bobTok, map[string]any{"enabled": true, "stepup_password": "bob-password-12345"})
	if code != 200 {
		t.Fatalf("re-enable alice code=%d, want 200", code)
	}
	if code, _ := login(username, newPassword); code != 200 {
		t.Fatalf("re-enabled login code=%d, want 200", code)
	}
	if _, err := pg.Exec(`DELETE FROM users WHERE username IN ($1, 'b7bob')`, username); err != nil {
		t.Fatalf("final cleanup: %v", err)
	}
}

func itoa(v int64) string { return strconv.FormatInt(v, 10) }
