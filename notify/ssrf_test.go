package notify

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
)

// This file covers two related security measures:
//   1. Delivery URLs must not use the server to reach private networks/cloud metadata (SSRF).
//   2. URL-validation errors must not expose credentials in the address.
//
// Test setup: many package tests use httptest receivers on 127.0.0.1, which the guard
// blocks by default. TestMain therefore enables AllowLocalTargetsEnv, while each SSRF
// test below explicitly clears it to verify the **default-deny** behavior.

func TestMain(m *testing.M) {
	// Allow regular tests to connect to local mock receivers; SSRF tests temporarily clear this.
	_ = os.Setenv(AllowLocalTargetsEnv, "1")
	os.Exit(m.Run())
}

// TestDialGuardRejectsLoopbackByDefault is the core SSRF assertion: by default, delivery
// to loopback addresses must be rejected at the **connection layer**.
func TestDialGuardRejectsLoopbackByDefault(t *testing.T) {
	var hit bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hit = true
		_, _ = io.WriteString(w, `{"errcode":0}`)
	}))
	defer srv.Close()

	t.Setenv(AllowLocalTargetsEnv, "") // Disable the opt-in to restore default behavior.
	_, err := (dingTalkChannel{}).Send(context.Background(),
		map[string]any{"webhook": srv.URL + "/robot/send"}, Message{Items: []Item{{Severity: "high"}}})
	if err == nil {
		t.Fatal("loopback delivery should be denied by default")
	}
	if hit {
		t.Fatal("request reached the local service; the guard did not work")
	}
	// The error should tell users how to allow this (a local SMTP relay is a valid setup).
	if !strings.Contains(err.Error(), AllowLocalTargetsEnv) {
		t.Errorf("rejection should explain how to explicitly allow it: %v", err)
	}
}

// TestDialGuardAllowsLoopbackWhenOptedIn is the inverse: explicitly enabling local
// targets must work, or valid local Postfix/private relay deployments would be blocked.
func TestDialGuardAllowsLoopbackWhenOptedIn(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"errcode":0,"errmsg":"ok"}`)
	}))
	defer srv.Close()

	t.Setenv(AllowLocalTargetsEnv, "1")
	if _, err := (dingTalkChannel{}).Send(context.Background(),
		map[string]any{"webhook": srv.URL + "/robot/send"}, Message{Items: []Item{{Severity: "high"}}}); err != nil {
		t.Fatalf("delivery should work after explicitly allowing local targets: %v", err)
	}
}

func TestIsBlockedDialIP(t *testing.T) {
	blocked := []string{
		"127.0.0.1", "127.1.2.3", "::1",
		"169.254.169.254", // Cloud metadata endpoint; the main reason this function exists.
		"169.254.1.1", "fe80::1",
		"0.0.0.0", "::",
		"224.0.0.1", "ff02::1",
		"::ffff:127.0.0.1",                                  // Unmap IPv4-mapped addresses before checking to prevent bypasses.
		"10.0.0.5", "172.16.3.4", "192.168.1.10", "fd00::1", // RFC1918/ULA private networks.
		"",
	}
	for _, s := range blocked {
		if !isBlockedDialIP(net.ParseIP(s)) {
			t.Errorf("%s should be rejected", s)
		}
	}
	// Public addresses stay allowed. Private networks are now denied by
	// default (see the blocked list above); self-hosted relays on private
	// networks require the explicit ARTEX_NOTIFY_ALLOW_LOCAL=1 opt-in, which
	// bypasses this check at validation/dial time rather than here.
	allowed := []string{"8.8.8.8", "2606:4700::1111"}
	for _, s := range allowed {
		if isBlockedDialIP(net.ParseIP(s)) {
			t.Errorf("%s should be allowed (public delivery target)", s)
		}
	}
}

// TestValidateHTTPURLRejectsLiteralPrivateTargets covers early validation feedback:
// literal private IPs should be rejected on save, not after the first delivery fails.
func TestValidateHTTPURLRejectsLiteralPrivateTargets(t *testing.T) {
	t.Setenv(AllowLocalTargetsEnv, "")
	for _, raw := range []string{
		"http://127.0.0.1:8080/hook",
		"http://169.254.169.254/latest/meta-data/",
		"http://[::1]:8080/hook",
		"http://10.0.0.9/hook",
		"http://192.168.1.10/hook",
		"http://[fd00::1]/hook",
	} {
		if err := validateHTTPURL(raw); err == nil {
			t.Errorf("%s should be rejected during config validation", raw)
		}
	}
	// Public addresses still pass. Hostnames are left to dial time, where
	// blockInternalDial enforces the same ranges against the resolved IP.
	for _, raw := range []string{"https://oapi.dingtalk.com/robot/send"} {
		if err := validateHTTPURL(raw); err != nil {
			t.Errorf("%s should pass validation: %v", raw, err)
		}
	}
}

// TestValidateHTTPURLErrorNeverLeaksCredentials covers a branch missed in the previous review.
//
// When url.Parse **fails**, it returns *url.Error, whose Error() includes the full
// original URL. The previous change redacted errors from http.Client.Do but missed
// this branch; the permanent-failure tests then added for file://, gopher://, and
// ftp:// actually parse successfully and exercise the scheme branch, so passing those
// tests did not prove this path safe.
func TestValidateHTTPURLErrorNeverLeaksCredentials(t *testing.T) {
	cases := []string{
		"http://127.0.0.1/%zz?access_token=" + leakProbeToken,         // Invalid percent escape.
		"https://a.example.com:port/x?access_token=" + leakProbeToken, // Nonnumeric port.
		"http://[::1?access_token=" + leakProbeToken,                  // Unmatched bracket.
	}
	for _, raw := range cases {
		// First confirm this input **actually** causes url.Parse to fail. Without this,
		// the test could unknowingly exercise a different branch (the previous false assurance).
		if _, err := url.Parse(raw); err == nil {
			t.Errorf("%q should fail parsing; otherwise this test does not cover the target branch", raw)
			continue
		}
		err := validateHTTPURL(raw)
		if err == nil {
			t.Errorf("%q should fail validation", raw)
			continue
		}
		assertNoSecret(t, err.Error(), leakProbeToken)
	}
	// Confirm the channel-level wrapper does not expose the address either.
	t.Setenv(AllowLocalTargetsEnv, "")
	err := (dingTalkChannel{}).Validate(map[string]any{"webhook": cases[0]})
	if err == nil {
		t.Fatal("invalid address should fail validation")
	}
	assertNoSecret(t, err.Error(), leakProbeToken)
}

// TestEmailDialGuardRejectsLoopbackByDefault verifies the SMTP channel's dial guard.
//
// The email channel once used a bare net.Dialer, the only gap in SSRF protection:
// setting host to 169.254.169.254 or 127.0.0.1 connected directly. If smtp.NewClient's
// handshake failed, the peer's response was included in the error and echoed in
// delivery history via last_error, recreating the semi-blind read primitive already
// blocked in other channels. Timing differences between "connection refused" and
// timeout could also probe ports.
//
// TestMain enables AllowLocalTargetsEnv globally because many tests use local mock
// receivers. This test must clear it explicitly; otherwise it would pass whether or
// not the guard exists, which is why the gap went unnoticed.
func TestEmailDialGuardRejectsLoopbackByDefault(t *testing.T) {
	f := newFakeSMTP(t)
	cfg := emailCfg(t, f, nil)

	t.Setenv(AllowLocalTargetsEnv, "") // Disable the opt-in to restore default behavior.
	_, err := (emailChannel{}).Send(context.Background(), cfg, singleMsg())
	if err == nil {
		t.Fatal("email delivery to loopback should be denied by default")
	}
	// The connection must not be established: the guard blocks it in the Control hook,
	// so EHLO is never sent.
	if f.sawCommand("EHLO") || f.sawCommand("HELO") {
		t.Fatal("SMTP session was established; the guard did not work")
	}
	// The error should explain how to allow this (a local Postfix relay is a valid setup).
	if !strings.Contains(err.Error(), AllowLocalTargetsEnv) {
		t.Errorf("rejection should explain how to explicitly allow it: %v", err)
	}
}

// TestEmailDialGuardAllowsLoopbackWhenOptedIn is the paired inverse: explicitly
// enabling local targets must allow delivery. Private-network/self-hosted SMTP relays
// and local relays are common deployments, so the guard must not block them wholesale.
func TestEmailDialGuardAllowsLoopbackWhenOptedIn(t *testing.T) {
	f := newFakeSMTP(t)
	cfg := emailCfg(t, f, nil)

	t.Setenv(AllowLocalTargetsEnv, "1")
	if _, err := (emailChannel{}).Send(context.Background(), cfg, singleMsg()); err != nil {
		t.Fatalf("local SMTP delivery should work after explicitly allowing it: %v", err)
	}
	if !f.sawCommand("EHLO") {
		t.Fatal("EHLO was not observed; the session was not established")
	}
}

// TestBlockInternalDialDirect exercises the exported Control hook the way
// the server's custom HTTP tools use it: resolved-IP judgment at dial time,
// no network involved.
func TestBlockInternalDialDirect(t *testing.T) {
	t.Setenv(AllowLocalTargetsEnv, "")
	for _, addr := range []string{"127.0.0.1:80", "169.254.169.254:80", "10.0.0.9:443", "[::1]:8080"} {
		if err := BlockInternalDial("tcp", addr, nil); err == nil {
			t.Errorf("%s should be blocked by default", addr)
		}
	}
	if err := BlockInternalDial("tcp", "8.8.8.8:443", nil); err != nil {
		t.Errorf("public address should pass: %v", err)
	}
	t.Setenv(AllowLocalTargetsEnv, "1")
	if err := BlockInternalDial("tcp", "127.0.0.1:80", nil); err != nil {
		t.Errorf("operator opt-in should allow loopback: %v", err)
	}
}

// TestCheckSameHostRedirect pins the shared redirect policy: same-host is
// fine, cross-host (and runaway chains) are refused.
func TestCheckSameHostRedirect(t *testing.T) {
	mk := func(raw string) *http.Request {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		return &http.Request{URL: u}
	}
	via := []*http.Request{mk("https://api.example.com/start")}
	if err := CheckSameHostRedirect(mk("https://api.example.com/next"), via); err != nil {
		t.Errorf("same-host redirect should pass: %v", err)
	}
	if err := CheckSameHostRedirect(mk("https://169.254.169.254/latest"), via); err == nil {
		t.Error("cross-host redirect should be blocked")
	}
	long := []*http.Request{via[0], via[0], via[0], via[0], via[0]}
	if err := CheckSameHostRedirect(mk("https://api.example.com/next"), long); err == nil {
		t.Error("5-deep redirect chain should be blocked")
	}
}

// TestErrorSnippetOmitsInternalResponseBody pins the semi-blind-read fix: an
// error response body from a literal internal target must never be embedded
// in doJSON errors (they persist into last_error / delivery history), while
// public targets keep their provider diagnostic body.
func TestErrorSnippetOmitsInternalResponseBody(t *testing.T) {
	body := []byte("internal secret payload")
	if got := errorSnippetFor("http://192.168.1.10:8080/hook", body); strings.Contains(got, "internal secret") {
		t.Fatalf("internal response body leaked into error snippet: %q", got)
	}
	if got := errorSnippetFor("https://oapi.dingtalk.com/robot/send?access_token=x", body); !strings.Contains(got, "internal secret") {
		t.Fatalf("public target snippet should keep the diagnostic body: %q", got)
	}
}
