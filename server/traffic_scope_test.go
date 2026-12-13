package server

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
	actool "github.com/luizrabelo/norma/tool"
)

func scopedCall(t *testing.T, tool actool.CoreTool, input any) string {
	t.Helper()
	raw, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	r, err := tool.Call(context.Background(), raw, nil)
	if err != nil {
		t.Fatalf("%s: %v", tool.Name(), err)
	}
	return r.Flatten()
}

// Regression (h-trev-traffic-tools-global-plaintext-cross-task-model-disclosure):
// with the task-scoped wrapper, a session whose authorized scope is
// example.com must not list or read traffic captured for other hosts —
// refusals are indistinguishable from non-existence — while in-scope reads
// delegate to the original handlers unchanged.
func TestScopedTrafficToolsConfineToTaskScope(t *testing.T) {
	dir := t.TempDir()
	tr, err := traffic.Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	sq := tr.DB()

	seed := func(id, host, marker string) {
		t.Helper()
		if _, err := sq.Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path) VALUES(?,1,?,'GET','/x',?,200,'text/plain',7,?,'')`, id, host, "http://"+host+"/x", len(marker)); err != nil {
			t.Fatal(err)
		}
		if _, err := sq.Exec(`INSERT INTO exchange_bodies(id,req_head,req_body,resp_head,resp_body) VALUES(?,?,?,?,?)`,
			id, "GET /x HTTP/1.1\r\nHost: "+host, []byte("req-body"), "HTTP/1.1 200 OK", []byte(marker)); err != nil {
			t.Fatal(err)
		}
	}
	seed("ex-in", "api.example.com", "IN-SCOPE-MARKER")
	seed("ex-out", "other.example.net", "OUT-OF-SCOPE-SECRET")

	tools := scopeTrafficTools(tr.Tools(), tr, []db.TaskScope{{Kind: "root_domain", Domain: "example.com"}})
	byName := map[string]actool.CoreTool{}
	for _, tool := range tools {
		byName[tool.Name()] = tool
	}

	// traffic_get: out-of-scope is refused without leaking the body...
	out := scopedCall(t, byName["traffic_get"], map[string]any{"id": "ex-out"})
	if strings.Contains(out, "OUT-OF-SCOPE-SECRET") || !strings.Contains(out, "not found") {
		t.Errorf("traffic_get out-of-scope leaked or answered wrongly: %q", out)
	}
	// ...and in-scope delegates to the original handler.
	out = scopedCall(t, byName["traffic_get"], map[string]any{"id": "ex-in"})
	if !strings.Contains(out, "IN-SCOPE-MARKER") {
		t.Errorf("traffic_get in-scope = %q, want marker", out)
	}

	// traffic_search: an out-of-scope host answers exactly like an empty
	// result set; an in-scope host lists normally.
	out = scopedCall(t, byName["traffic_search"], map[string]any{"host": "other.example.net"})
	if strings.Contains(out, "ex-out") {
		t.Errorf("traffic_search out-of-scope listed a record: %q", out)
	}
	out = scopedCall(t, byName["traffic_search"], map[string]any{"host": "api.example.com"})
	if !strings.Contains(out, "ex-in") {
		t.Errorf("traffic_search in-scope = %q, want ex-in listed", out)
	}

	// traffic_blob: refused when no referencing exchange is in scope;
	// delegated when one is.
	hashIn := strings.Repeat("ab", 32)
	hashOut := strings.Repeat("cd", 32)
	for hash, id := range map[string]string{hashIn: "ex-in", hashOut: "ex-out"} {
		if _, err := sq.Exec(`INSERT INTO blob_refs(hash,exchange_id) VALUES(?,?)`, hash, id); err != nil {
			t.Fatal(err)
		}
	}
	blobDir := filepath.Join(dir, "_blobs", "sha256", hashIn[:2])
	if err := os.MkdirAll(blobDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(blobDir, hashIn+".bin"), []byte("BLOB-IN-SCOPE"), 0o644); err != nil {
		t.Fatal(err)
	}
	out = scopedCall(t, byName["traffic_blob"], map[string]any{"hash": hashOut})
	if !strings.Contains(out, "not found") {
		t.Errorf("traffic_blob out-of-scope = %q, want not found", out)
	}
	out = scopedCall(t, byName["traffic_blob"], map[string]any{"hash": hashIn})
	if !strings.Contains(out, "BLOB-IN-SCOPE") {
		t.Errorf("traffic_blob in-scope = %q, want blob content", out)
	}
}
