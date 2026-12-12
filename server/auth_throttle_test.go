package server

import (
	"net/http"
	"net/http/httptest"
	"testing"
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
