package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"
)

const stepUpTestIP = "203.0.113.77:1234"
const stepUpTestPassword = "correct horse battery"

// stepUpTestUser is the dedicated account the step-up fixtures authenticate
// as. Step-up resolves the CALLER's account hash first (users/sessions), so
// seeding only the legacy auth.password_hash setting made these tests depend
// on whatever password other tests sharing the DB gave the ARTEX account.
const stepUpTestUser = "stepup-op"

func cleanupStepUpThrottle() {
	loginThrottle.recordSuccessKeys("203.0.113.77", stepUpThrottleKey("update", ""))
}

func newStepUpRequest(path, body string) *http.Request {
	req := httptest.NewRequest("POST", path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = stepUpTestIP
	return req
}

// newStepUpAuthedRequest is newStepUpRequest carrying a token for the
// dedicated step-up account, so requirePasswordStepUp authenticates against
// that account (its token subject) instead of the shared ARTEX account.
func newStepUpAuthedRequest(t *testing.T, s *Server, path, body string) *http.Request {
	t.Helper()
	token, err := signJWTForUser(s.jwtKey, stepUpTestUser)
	if err != nil {
		t.Fatal(err)
	}
	req := newStepUpRequest(path, body)
	req.Header.Set("Authorization", "Bearer "+token)
	return req
}

// The per-operation token bucket must be deterministic, scoped, and must
// never retain the bearer token itself.
func TestStepUpThrottleKeyScopesAndHidesToken(t *testing.T) {
	a := stepUpThrottleKey("update", "header.payload.signature")
	if a != stepUpThrottleKey("update", "header.payload.signature") {
		t.Fatal("same scope+token must derive the same bucket")
	}
	if a == stepUpThrottleKey("change-password", "header.payload.signature") {
		t.Fatal("different scopes must derive different buckets")
	}
	if a == stepUpThrottleKey("update", "header.other.signature") {
		t.Fatal("different tokens must derive different buckets")
	}
	if strings.Contains(a, "header.payload.signature") {
		t.Fatalf("throttle key leaked the bearer token: %q", a)
	}
	// Backwards compatibility: the change-password bucket keeps its shape.
	if got := passwordConfirmationThrottleKey("tok"); got != stepUpThrottleKey("change-password", "tok") {
		t.Fatalf("passwordConfirmationThrottleKey drifted: %q", got)
	}
}

// The step-up body is mandatory: the old bodyless authenticated POST (the
// leaked-token payload) is refused before the database, the network, or any
// binary is touched. With a password but no database the handlers fail
// closed (503) instead of proceeding.
func TestUpdateHandlersRequirePasswordBody(t *testing.T) {
	s := &Server{m: &Manager{}} // pg == nil

	for _, tc := range []struct {
		name string
		call func(w *httptest.ResponseRecorder, r *http.Request)
		path string
	}{
		{"apply", func(w *httptest.ResponseRecorder, r *http.Request) { s.updateApply(w, r) }, "/api/update/apply"},
		{"rollback", func(w *httptest.ResponseRecorder, r *http.Request) { s.updateRollback(w, r) }, "/api/update/rollback"},
	} {
		// Empty body (the original leaked-token payload) → 400.
		w := httptest.NewRecorder()
		tc.call(w, newStepUpRequest(tc.path, ""))
		if w.Code != 400 {
			t.Errorf("%s: empty body = %d, want 400; body=%s", tc.name, w.Code, w.Body.String())
		}
		// JSON without the password → 400.
		w = httptest.NewRecorder()
		tc.call(w, newStepUpRequest(tc.path, `{}`))
		if w.Code != 400 {
			t.Errorf("%s: empty object = %d, want 400; body=%s", tc.name, w.Code, w.Body.String())
		}
		// Password present but the data source is down → fail closed (503),
		// never a silent pass into Stage/Rollback.
		w = httptest.NewRecorder()
		tc.call(w, newStepUpRequest(tc.path, `{"password":"`+stepUpTestPassword+`","confirm_version":"v0.0.0","confirm_version":"v9"}`))
		if w.Code != 503 {
			t.Errorf("%s: password without DB = %d, want 503; body=%s", tc.name, w.Code, w.Body.String())
		}
	}
}

// seedStepUpPassword creates the dedicated step-up account holding the known
// test password and returns a cleanup that removes it again. The account
// (not the legacy setting) is what requirePasswordStepUp verifies against
// for a token carrying that account as subject.
func seedStepUpPassword(t *testing.T, s *Server) func() {
	t.Helper()
	hash, err := bcrypt.GenerateFromPassword([]byte(stepUpTestPassword), bcrypt.DefaultCost)
	if err != nil {
		t.Fatal(err)
	}
	pg := s.m.pg
	if _, err := pg.Exec(`DELETE FROM users WHERE username=$1`, stepUpTestUser); err != nil {
		t.Fatal(err)
	}
	if _, _, err := pg.CreateUser(stepUpTestUser, string(hash)); err != nil {
		t.Fatal(err)
	}
	return func() {
		_ = pg.DeleteSetting(authPassKey)
		_, _ = pg.Exec(`DELETE FROM users WHERE username=$1`, stepUpTestUser)
	}
}

func newStepUpServer(t *testing.T) *Server {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { m.Close() })
	return &Server{m: m, jwtKey: []byte("stepup-test-jwt-key")}
}

func TestUpdateRollbackStepUpRejectsWrongPassword(t *testing.T) {
	s := newStepUpServer(t)
	cleanup := seedStepUpPassword(t, s)
	defer cleanup()
	defer cleanupStepUpThrottle()

	w := httptest.NewRecorder()
	s.updateRollback(w, newStepUpAuthedRequest(t, s, "/api/update/rollback", `{"password":"wrong guess","confirm_version":"v0.0.0"}`))
	if w.Code != 401 {
		t.Fatalf("wrong password = %d, want 401; body=%s", w.Code, w.Body.String())
	}
}

func TestUpdateRollbackStepUpRequiresConfirmation(t *testing.T) {
	s := newStepUpServer(t)
	cleanup := seedStepUpPassword(t, s)
	defer cleanup()
	defer cleanupStepUpThrottle()

	// Correct password but no confirmation token → refused before any rename.
	w := httptest.NewRecorder()
	s.updateRollback(w, newStepUpAuthedRequest(t, s, "/api/update/rollback", `{"password":"`+stepUpTestPassword+`"}`))
	if w.Code != 400 {
		t.Fatalf("missing confirmation = %d, want 400; body=%s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	s.updateRollback(w, newStepUpAuthedRequest(t, s, "/api/update/rollback", `{"password":"`+stepUpTestPassword+`","confirm_version":"v9.9.9"}`))
	if w.Code != 400 {
		t.Fatalf("wrong confirmation = %d, want 400; body=%s", w.Code, w.Body.String())
	}
}

func TestUpdateStepUpWithoutInitializedPassword(t *testing.T) {
	s := newStepUpServer(t)
	defer cleanupStepUpThrottle()
	// Deterministic starting point regardless of other tests sharing the DB:
	// no initialized password means there is nothing to step up with (403).
	// The caller's dedicated account must not exist either, or step-up would
	// resolve its hash instead of reporting uninitialized.
	if _, err := s.m.pg.Exec(`DELETE FROM users WHERE username=$1`, stepUpTestUser); err != nil {
		t.Fatal(err)
	}
	if err := s.m.pg.DeleteSetting(authPassKey); err != nil {
		t.Fatal(err)
	}

	w := httptest.NewRecorder()
	s.updateRollback(w, newStepUpAuthedRequest(t, s, "/api/update/rollback", `{"password":"anything at all","confirm_version":"v0.0.0"}`))
	if w.Code != 403 {
		t.Fatalf("uninitialized password = %d, want 403; body=%s", w.Code, w.Body.String())
	}
}

// After the free-failure budget is spent, even the CORRECT password is
// refused with 429: a leaked token must not become a bcrypt-speed guessing
// oracle for the operator password.
func TestUpdateStepUpThrottlesAfterFailures(t *testing.T) {
	s := newStepUpServer(t)
	cleanup := seedStepUpPassword(t, s)
	defer cleanup()
	defer cleanupStepUpThrottle()

	for i := 0; i < loginFreeFailures; i++ {
		w := httptest.NewRecorder()
		s.updateRollback(w, newStepUpAuthedRequest(t, s, "/api/update/rollback", `{"password":"wrong","confirm_version":"v0.0.0"}`))
		if w.Code != 401 {
			t.Fatalf("failure %d = %d, want 401; body=%s", i+1, w.Code, w.Body.String())
		}
	}
	w := httptest.NewRecorder()
	s.updateRollback(w, newStepUpAuthedRequest(t, s, "/api/update/rollback", `{"password":"`+stepUpTestPassword+`","confirm_version":"v0.0.0"}`))
	if w.Code != 429 {
		t.Fatalf("throttled attempt with correct password = %d, want 429; body=%s", w.Code, w.Body.String())
	}
	if w.Header().Get("Retry-After") == "" {
		t.Fatal("429 must carry Retry-After")
	}
}
