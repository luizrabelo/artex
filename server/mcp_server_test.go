package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"
)

// TestMCPServerPG exercises the /mcp endpoint end to end: disabled by
// default (404), token administration behind step-up, scoped tool
// visibility and enforcement, audit rows, and revocation.
func TestMCPServerPG(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()
	td := t.TempDir()
	s := New(context.Background(), m, td, td, td)
	h := s.Handler()
	pg := m.pg

	// Account password for step-up (legacy setting fallback; the API JWT
	// below is minted directly, no login flow involved).
	const password = "mcp-test-password-1"
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		t.Fatal(err)
	}
	if err := pg.SetSetting("auth.password_hash", string(hash)); err != nil {
		t.Fatal(err)
	}

	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	do := func(method, path string, body any, bearer string) (int, map[string]any) {
		var r *http.Request
		if body != nil {
			if raw, ok := body.(string); ok {
				r = httptest.NewRequest(method, path, strings.NewReader(raw))
			} else {
				b, _ := json.Marshal(body)
				r = httptest.NewRequest(method, path, bytes.NewReader(b))
			}
		} else {
			r = httptest.NewRequest(method, path, nil)
		}
		if bearer != "" {
			r.Header.Set("Authorization", "Bearer "+bearer)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}
	rpc := func(method string, params any, bearer string) (int, map[string]any) {
		return do("POST", "/mcp", map[string]any{
			"jsonrpc": "2.0", "id": 1, "method": method, "params": params,
		}, bearer)
	}

	initBody := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}`

	// Disabled by default: /mcp is indistinguishable from an unknown path.
	if code, _ := do("POST", "/mcp", initBody, ""); code != 404 {
		t.Fatalf("disabled /mcp: status %d, want 404", code)
	}

	// Token creation without (or with a wrong) step-up password is refused.
	if code, out := do("POST", "/api/mcp-server/tokens", map[string]any{
		"name": "ci", "scopes": []string{"read"},
	}, tok); code == 201 {
		t.Fatalf("token created without step-up: %v", out)
	}

	// Enabling the server also requires step-up.
	if code, _ := do("PUT", "/api/mcp-server/settings", map[string]any{
		"enabled": true, "step_up_password": "wrong-password-1",
	}, tok); code == 200 {
		t.Fatal("settings enabled with wrong step-up password")
	}
	if code, out := do("PUT", "/api/mcp-server/settings", map[string]any{
		"enabled": true, "step_up_password": password,
	}, tok); code != 200 || out["enabled"] != true {
		t.Fatalf("enable settings: %d %v", code, out)
	}

	// Create a read+assets:write token; the plaintext comes back once.
	code, out := do("POST", "/api/mcp-server/tokens", map[string]any{
		"name": "ci runner", "scopes": []string{"read", "assets:write"},
		"step_up_password": password,
	}, tok)
	if code != 201 {
		t.Fatalf("create token: %d %v", code, out)
	}
	plain, _ := out["token"].(string)
	if !strings.HasPrefix(plain, "artex_mcp_") {
		t.Fatalf("token plaintext = %q", plain)
	}
	item, _ := out["item"].(map[string]any)
	tokenID := int64(item["id"].(float64))

	// Listing never exposes the plaintext or the hash.
	code, out = do("GET", "/api/mcp-server/tokens", nil, tok)
	if code != 200 {
		t.Fatalf("list tokens: %d", code)
	}
	if s2, _ := json.Marshal(out); strings.Contains(string(s2), plain) {
		t.Fatal("token listing leaked the plaintext")
	}

	// initialize negotiates the protocol version and identifies the server.
	code, out = rpc("initialize", map[string]any{"protocolVersion": "2025-03-26"}, plain)
	if code != 200 {
		t.Fatalf("initialize: %d %v", code, out)
	}
	result, _ := out["result"].(map[string]any)
	if result["protocolVersion"] != "2025-03-26" {
		t.Fatalf("protocolVersion = %v", result["protocolVersion"])
	}
	serverInfo, _ := result["serverInfo"].(map[string]any)
	if serverInfo["name"] != "artex" {
		t.Fatalf("serverInfo = %v", serverInfo)
	}

	// Anonymous and admin-JWT calls are both rejected (Bearer MCP token only).
	if code, _ := rpc("ping", map[string]any{}, ""); code != 401 {
		t.Fatalf("anonymous /mcp: %d, want 401", code)
	}
	if code, _ := rpc("ping", map[string]any{}, tok); code != 401 {
		t.Fatalf("admin JWT on /mcp: %d, want 401", code)
	}
	// GET is not supported (no stream, no session).
	if code, _ := do("GET", "/mcp", nil, plain); code != 405 {
		t.Fatalf("GET /mcp: %d, want 405", code)
	}
	// Notifications get 202 with no JSON-RPC body.
	if code, _ := do("POST", "/mcp", `{"jsonrpc":"2.0","method":"notifications/initialized"}`, plain); code != 202 {
		t.Fatalf("notification: %d, want 202", code)
	}

	// tools/list reflects the token's scopes.
	_, out = rpc("tools/list", map[string]any{}, plain)
	result, _ = out["result"].(map[string]any)
	tools, _ := result["tools"].([]any)
	names := map[string]bool{}
	for _, tv := range tools {
		names[tv.(map[string]any)["name"].(string)] = true
	}
	for _, want := range []string{"list_tasks", "get_task", "list_assets", "insert_assets"} {
		if !names[want] {
			t.Errorf("tools/list missing %s (have %v)", want, names)
		}
	}
	if names["spawn_task"] || names["record_finding"] {
		t.Errorf("tools/list exposed out-of-scope tools: %v", names)
	}

	// tools/call within scope: insert an asset.
	_, out = rpc("tools/call", map[string]any{
		"name": "insert_assets",
		"arguments": map[string]any{
			"assets": []any{map[string]any{"type": "root_domain", "domain": "mcp.example.com"}},
		},
	}, plain)
	result, _ = out["result"].(map[string]any)
	if result["isError"] == true {
		t.Fatalf("insert_assets failed: %v", result["content"])
	}
	content, _ := result["content"].([]any)
	text, _ := content[0].(map[string]any)["text"].(string)
	if !strings.Contains(text, `"inserted":1`) {
		t.Fatalf("insert_assets result = %s", text)
	}

	// tools/call outside scope: spawn_task is refused as an isError result.
	_, out = rpc("tools/call", map[string]any{
		"name": "spawn_task", "arguments": map[string]any{"goal": "https://example.com"},
	}, plain)
	result, _ = out["result"].(map[string]any)
	if result["isError"] != true {
		t.Fatalf("spawn_task without scope must be isError, got %v", result)
	}

	// The audit log recorded both calls.
	code, out = do("GET", "/api/mcp-server/audit?limit=10", nil, tok)
	if code != 200 {
		t.Fatalf("audit: %d", code)
	}
	entries, _ := out["entries"].([]any)
	var sawInsert, sawSpawn bool
	for _, ev := range entries {
		e := ev.(map[string]any)
		if e["tool"] == "insert_assets" && e["ok"] == true {
			sawInsert = true
		}
		if e["tool"] == "spawn_task" && e["ok"] == false {
			sawSpawn = true
		}
	}
	if !sawInsert || !sawSpawn {
		t.Fatalf("audit missing expected rows (insert=%v spawn=%v): %v", sawInsert, sawSpawn, out["entries"])
	}
	if _, err := pg.ListMCPAudit(tokenID, 10); err != nil {
		t.Fatal(err)
	}

	// Revoke (step-up) then the token stops working immediately.
	if code, _ := do("POST", "/api/mcp-server/tokens/999999/revoke", map[string]any{
		"step_up_password": password,
	}, tok); code != 404 {
		t.Fatalf("revoke missing token: %d, want 404", code)
	}
	reIDPath := "/api/mcp-server/tokens/" + strconv.FormatInt(tokenID, 10) + "/revoke"
	if code, out := do("POST", reIDPath, map[string]any{"step_up_password": password}, tok); code != 200 {
		t.Fatalf("revoke: %d %v", code, out)
	}
	if code, _ := rpc("ping", map[string]any{}, plain); code != 401 {
		t.Fatalf("revoked token ping: %d, want 401", code)
	}
}