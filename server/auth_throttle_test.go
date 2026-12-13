package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestLoginThrottlerBackoffAndReset(t *testing.T) {
	th := &loginThrottler{byIP: map[string]*loginAttemptState{}}
	ip := "203.0.113.7"

	for i := 0; i < loginFreeFailures; i++ {
		th.recordFailure(ip)
	}
	// The failure that reaches the free limit arms the first backoff (1s).
	if wait := th.retryAfter(ip); wait <= 0 || wait > loginBaseBackoff {
		t.Fatalf("expected first backoff within %v, got %v", loginBaseBackoff, wait)
	}

	// Further failures grow the backoff but never past the cap.
	for i := 0; i < 10; i++ {
		th.recordFailure(ip)
	}
	if wait := th.retryAfter(ip); wait > loginMaxBackoff {
		t.Fatalf("backoff %v exceeds cap %v", wait, loginMaxBackoff)
	}

	// Success clears all state for that IP.
	th.recordSuccess(ip)
	if wait := th.retryAfter(ip); wait != 0 {
		t.Fatalf("expected cleared state after success, got %v", wait)
	}

	// Other IPs are unaffected.
	th.recordFailure(ip)
	if wait := th.retryAfter("198.51.100.9"); wait != 0 {
		t.Fatalf("unrelated IP should not be throttled, got %v", wait)
	}
}

func TestPasswordConfirmationThrottleKeys(t *testing.T) {
	th := &loginThrottler{byIP: map[string]*loginAttemptState{}}
	ip := "203.0.113.44"
	tokenKey := passwordConfirmationThrottleKey("header.payload.signature")
	otherTokenKey := passwordConfirmationThrottleKey("header.other.signature")

	if tokenKey == otherTokenKey {
		t.Fatal("different tokens must not share a confirmation bucket")
	}
	if strings.Contains(tokenKey, "header.payload.signature") {
		t.Fatalf("throttle key leaked the bearer token: %q", tokenKey)
	}

	for i := 0; i < loginFreeFailures; i++ {
		th.recordFailureKeys(ip, tokenKey)
	}
	if wait := th.retryAfter(ip); wait <= 0 {
		t.Fatalf("IP bucket was not throttled, wait=%v", wait)
	}
	if wait := th.retryAfter(tokenKey); wait <= 0 {
		t.Fatalf("token bucket was not throttled, wait=%v", wait)
	}
	if wait := th.retryAfterAny("198.51.100.9", otherTokenKey); wait != 0 {
		t.Fatalf("unrelated IP/token should not be throttled, wait=%v", wait)
	}

	th.recordSuccessKeys(ip, tokenKey)
	if wait := th.retryAfterAny(ip, tokenKey); wait != 0 {
		t.Fatalf("successful confirmation should clear both buckets, wait=%v", wait)
	}
}

func TestAuthChangePasswordThrottledBeforePasswordCheck(t *testing.T) {
	previous := loginThrottle
	loginThrottle = &loginThrottler{byIP: map[string]*loginAttemptState{}}
	defer func() { loginThrottle = previous }()

	key := []byte(strings.Repeat("k", 32))
	token, err := signJWT(key)
	if err != nil {
		t.Fatal(err)
	}
	ip := "203.0.113.99"
	tokenKey := passwordConfirmationThrottleKey(token)
	for i := 0; i < loginFreeFailures; i++ {
		loginThrottle.recordFailureKeys(ip, tokenKey)
	}

	// A non-nil but empty DB handle is sufficient here: the throttle check must
	// return 429 before GetSetting/CompareHashAndPassword can touch it.
	s := &Server{m: &Manager{pg: &db.DB{}}, jwtKey: key}
	body := strings.NewReader(`{"old_password":"wrong-password","new_password":"new-password-123"}`)
	r := httptest.NewRequest(http.MethodPost, "/api/auth/change-password", body)
	r.RemoteAddr = ip + ":54321"
	r.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()

	s.authChangePassword(w, r)

	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("status=%d want 429; body=%s", w.Code, w.Body.String())
	}
	if w.Header().Get("Retry-After") == "" {
		t.Fatal("429 response must include Retry-After")
	}
	if !strings.Contains(w.Body.String(), "Too many failed password confirmation attempts") {
		t.Fatalf("unexpected body: %s", w.Body.String())
	}
}

func TestLoginClientIP(t *testing.T) {
	r := httptest.NewRequest(http.MethodPost, "/api/auth/login", nil)

	r.RemoteAddr = "203.0.113.7:54321"
	if got := loginClientIP(r); got != "203.0.113.7" {
		t.Fatalf("loginClientIP = %q, want 203.0.113.7", got)
	}

	r.RemoteAddr = "[2001:db8::1]:443"
	if got := loginClientIP(r); got != "2001:db8::1" {
		t.Fatalf("loginClientIP = %q, want 2001:db8::1", got)
	}

	// X-Forwarded-For must never be trusted for throttling identity.
	r.Header.Set("X-Forwarded-For", "198.51.100.1")
	r.RemoteAddr = "203.0.113.7:54321"
	if got := loginClientIP(r); got != "203.0.113.7" {
		t.Fatalf("loginClientIP with spoofed XFF = %q, want RemoteAddr host", got)
	}
}
