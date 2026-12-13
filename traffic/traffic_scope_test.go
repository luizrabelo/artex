package traffic

import (
	"bytes"
	"testing"
)

// Regression (h-trev-traffic-tools-global-plaintext-cross-task-model-disclosure):
// HostOf and BlobHosts are the lookup primitives the server's task-scoped
// traffic wrapper uses to confine disclosure to the session task's
// authorized hosts. A missing ID must be indistinguishable from an
// out-of-scope one, and a content-addressed blob must report every host
// referencing it.
func TestHostOfAndBlobHosts(t *testing.T) {
	tr, _ := openTraffic(t)

	tr.record(newFlow("api.example.com", "GET", "/hello", []byte("req"), []byte("ok-body")))
	var id string
	if err := tr.DB().QueryRow(`SELECT id FROM exchanges WHERE host='api.example.com'`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	if host, found, err := tr.HostOf(id); err != nil || !found || host != "api.example.com" {
		t.Errorf("HostOf(%q) = (%q, %v, %v), want (api.example.com, true, nil)", id, host, found, err)
	}
	if host, found, err := tr.HostOf("no-such-id"); err != nil || found || host != "" {
		t.Errorf("HostOf(missing) = (%q, %v, %v), want (\"\", false, nil)", host, found, err)
	}

	// One oversized body recorded under two hosts spills to a single
	// content-addressed blob referenced by both exchanges.
	big := bytes.Repeat([]byte("0123456789abcdef"), 20000) // 320 KiB > maxInlineBody (256 KiB): spills
	tr.record(newFlow("a.example.com", "GET", "/big", []byte("req"), big))
	tr.record(newFlow("b.example.org", "GET", "/big", []byte("req"), big))
	var hash string
	if err := tr.DB().QueryRow(`SELECT b.resp_blob FROM exchange_bodies b JOIN exchanges e ON e.id=b.id WHERE e.host='a.example.com'`).Scan(&hash); err != nil || hash == "" {
		t.Fatalf("resp_blob=%q err=%v, want a spilled blob hash", hash, err)
	}
	hosts, err := tr.BlobHosts(hash)
	if err != nil || len(hosts) != 2 || hosts[0] != "a.example.com" || hosts[1] != "b.example.org" {
		t.Errorf("BlobHosts(%q) = %v, %v; want [a.example.com b.example.org]", hash, hosts, err)
	}
	none := "0000000000000000000000000000000000000000000000000000000000000000"
	if hosts, err := tr.BlobHosts(none); err != nil || len(hosts) != 0 {
		t.Errorf("BlobHosts(unknown) = %v, %v; want empty", hosts, err)
	}
}
