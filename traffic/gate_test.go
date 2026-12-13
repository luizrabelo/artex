package traffic

import (
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

// startGateProxy opens a traffic proxy on a free port with the given gate
// and returns a client routed through it.
func startGateProxy(t *testing.T, gf GateFunc) *http.Client {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	tr, err := Open(t.TempDir(), addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tr.Close() })
	tr.SetGateFunc(gf)
	go func() { _ = tr.Start() }()
	proxyURL := "http://" + addr
	deadline := time.Now().Add(5 * time.Second)
	for {
		c, err := net.DialTimeout("tcp", addr, 200*time.Millisecond)
		if err == nil {
			c.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("proxy never listened on %s: %v", addr, err)
		}
		time.Sleep(50 * time.Millisecond)
	}
	u, _ := url.Parse(proxyURL)
	return &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(u)},
		Timeout:   5 * time.Second,
	}
}

func TestGateDeniesBeforeDial(t *testing.T) {
	client := startGateProxy(t, func(host string, port int) (bool, string) {
		if host == "127.0.0.1" {
			return false, "target gate: 127.0.0.1 is not in the approved egress scope"
		}
		return true, ""
	})
	// Plain HTTP proxy request: the gate answers 403 itself; nothing is
	// dialed toward the (closed) target port.
	resp, err := client.Get("http://127.0.0.1:1/")
	if err != nil {
		t.Fatalf("GET through denying gate: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want 403 (body %q)", resp.StatusCode, body)
	}
	if !strings.Contains(string(body), "target gate") {
		t.Fatalf("403 body missing gate reason: %q", body)
	}
	// CONNECT (HTTPS) to the denied host is refused at the tunnel too.
	if _, err := client.Get("https://127.0.0.1:1/"); err == nil || !strings.Contains(err.Error(), "Forbidden") {
		t.Fatalf("CONNECT through denying gate: err = %v, want a 403 (Forbidden) proxy error", err)
	}
}

func TestGateAllowReachesDial(t *testing.T) {
	client := startGateProxy(t, func(host string, port int) (bool, string) {
		return true, ""
	})
	// Allowed by the gate → the proxy attempts the real dial to a closed
	// port and fails with a proxy/dial error, not our 403.
	resp, err := client.Get("http://127.0.0.1:1/")
	if err == nil {
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		if resp.StatusCode == http.StatusForbidden {
			t.Fatalf("gate allowed but proxy answered 403: %q", body)
		}
		// Any non-403 outcome (e.g. 502 from the dial failure) proves the
		// request passed the gate.
		return
	}
	if strings.Contains(err.Error(), "403") {
		t.Fatalf("gate allowed but request was denied: %v", err)
	}
}
