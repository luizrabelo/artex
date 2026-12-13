package server

import (
	"net/http/httptest"
	"net/netip"
	"testing"
)

func TestParseMCPAccessList(t *testing.T) {
	out, prefixes, err := parseMCPAccessList([]string{" 10.0.0.1 ", "10.0.0.0/24", "10.0.0.1", "", "::1", "2001:db8::/32"})
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != 4 || len(prefixes) != 4 {
		t.Fatalf("out=%v prefixes=%v, want 4 deduped entries", out, prefixes)
	}
	if out[1] != "10.0.0.0/24" {
		t.Fatalf("canonical CIDR = %q", out[1])
	}
	if _, _, err := parseMCPAccessList([]string{"not-an-ip"}); err == nil {
		t.Fatal("invalid entry must error")
	}
	if _, _, err := parseMCPAccessList([]string{"10.0.0.0/99"}); err == nil {
		t.Fatal("invalid CIDR must error")
	}
}

func TestMCPAccessPermits(t *testing.T) {
	_, open, err := normalizeMCPAccessConfig(mcpAccessConfig{})
	if err != nil {
		t.Fatal(err)
	}
	addr := netip.MustParseAddr("203.0.113.9")
	if !open.permits(addr, true) || !open.permits(netip.Addr{}, false) {
		t.Fatal("empty allowlist must permit any source")
	}
	_, restricted, err := normalizeMCPAccessConfig(mcpAccessConfig{AllowedIPs: []string{"198.51.100.0/24"}})
	if err != nil {
		t.Fatal(err)
	}
	if !restricted.permits(netip.MustParseAddr("198.51.100.7"), true) {
		t.Fatal("listed CIDR must permit")
	}
	if restricted.permits(addr, true) {
		t.Fatal("unlisted address must be denied")
	}
	if restricted.permits(netip.Addr{}, false) {
		t.Fatal("unknown address must be denied when an allowlist exists")
	}
}

func TestMCPClientAddrTrustedProxies(t *testing.T) {
	_, access, err := normalizeMCPAccessConfig(mcpAccessConfig{
		TrustedProxies: []string{"10.0.0.0/8"},
	})
	if err != nil {
		t.Fatal(err)
	}
	// Untrusted peer: X-Forwarded-For is ignored entirely.
	r := httptest.NewRequest("POST", "/mcp", nil)
	r.RemoteAddr = "198.51.100.5:1234"
	r.Header.Set("X-Forwarded-For", "203.0.113.1")
	if got, ok := access.clientAddr(r); !ok || got.String() != "198.51.100.5" {
		t.Fatalf("untrusted peer = %v,%v, want 198.51.100.5", got, ok)
	}
	// Trusted proxy: walk from the right, skipping trusted hops; the
	// first untrusted hop wins and anything left of it is ignored.
	r.RemoteAddr = "10.1.2.3:1234"
	r.Header.Set("X-Forwarded-For", "203.0.113.66, 10.9.9.9")
	if got, ok := access.clientAddr(r); !ok || got.String() != "10.9.9.9" {
		// 10.9.9.9 is also inside 10.0.0.0/8, so the walk continues
		// left and lands on 203.0.113.66.
		if !ok || got.String() != "203.0.113.66" {
			t.Fatalf("trusted walk = %v,%v, want 203.0.113.66", got, ok)
		}
	}
	// Spoofed leftmost entries are never consulted.
	r.Header.Set("X-Forwarded-For", "198.51.100.99, 203.0.113.66, 10.9.9.9")
	if got, _ := access.clientAddr(r); got.String() != "203.0.113.66" {
		t.Fatalf("spoofed XFF resolved to %v, want 203.0.113.66", got)
	}
}
