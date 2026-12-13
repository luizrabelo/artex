package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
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

func TestValidatePassword(t *testing.T) {
	for _, tc := range []struct {
		name, pw string
		wantErr  bool
	}{
		{"empty", "", true},
		{"seven characters", "1234567", true},
		{"eight characters", "12345678", false},
		{"eight multibyte characters counted as runes", strings.Repeat("é", 8), false},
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
