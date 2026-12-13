package server

import (
	"strings"
	"testing"
)

func TestProxyForDTONeverExposesPassword(t *testing.T) {
	got, pwSet := proxyForDTO("http://user:s3cr3t@proxy.local:8080")
	if strings.Contains(got, "s3cr3t") {
		t.Fatalf("proxyForDTO leaked password: %q", got)
	}
	if !pwSet {
		t.Fatalf("expected proxyPasswordSet=true")
	}
	if got != "http://user@proxy.local:8080" {
		t.Fatalf("unexpected DTO proxy: %q", got)
	}
}

func TestProxyForDTONoPassword(t *testing.T) {
	got, pwSet := proxyForDTO("socks5://proxy.local:1080")
	if pwSet {
		t.Fatalf("expected proxyPasswordSet=false")
	}
	if got != "socks5://proxy.local:1080" {
		t.Fatalf("unexpected DTO proxy: %q", got)
	}
}

func TestProxyForDTOUnparseable(t *testing.T) {
	got, pwSet := proxyForDTO("not a url")
	if got != "" || pwSet {
		t.Fatalf("expected empty/false for unparseable proxy, got %q/%v", got, pwSet)
	}
}

func TestWithStoredProxyPassword(t *testing.T) {
	stored := "http://user:s3cr3t@proxy.local:8080"
	// Round-trip of the DTO value (no password, same endpoint) restores it.
	if got := withStoredProxyPassword("http://user@proxy.local:8080", stored); got != stored {
		t.Fatalf("expected stored password transplanted, got %q", got)
	}
	// An explicit new password always wins.
	if got := withStoredProxyPassword("http://user:n3w@proxy.local:8080", stored); got != "http://user:n3w@proxy.local:8080" {
		t.Fatalf("expected new password kept, got %q", got)
	}
	// A different endpoint never inherits the stored password.
	if got := withStoredProxyPassword("http://user@other.local:8080", stored); got != "http://user@other.local:8080" {
		t.Fatalf("expected no transplant for other endpoint, got %q", got)
	}
	// Empty incoming (clear proxy) is preserved.
	if got := withStoredProxyPassword("", stored); got != "" {
		t.Fatalf("expected empty preserved, got %q", got)
	}
}
