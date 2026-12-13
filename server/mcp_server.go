package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	actool "github.com/luizrabelo/norma/tool"
)

// The MCP server endpoint: a stateless Streamable HTTP endpoint at /mcp
// exposing the tool whitelist in mcp_tools.go to external agents. Only
// initialize / ping / tools/list / tools/call are supported; every
// response is application/json, there is no SSE stream and no session
// state. The endpoint is registered outside the /api JWT wrapper: it
// authenticates exclusively with scoped API tokens (Authorization:
// Bearer artex_mcp_...), never with the admin JWT or cookies, and it is
// disabled by default (db.SettingMCPServerEnabled) — while disabled it is
// indistinguishable from an unknown path.

const (
	mcpEndpointPath = "/mcp"
	mcpMaxBodyBytes = 1 << 20
	mcpCallTimeout  = 2 * time.Minute
	mcpAuditArgsMax = 2000
	mcpAuditResMax  = 500
)

// Protocol revisions this server can speak, newest first. All are served
// identically because only the tools capability is implemented.
var mcpProtocolVersions = []string{"2025-06-18", "2025-03-26", "2024-11-05"}

// JSON-RPC error codes.
const (
	rpcParseError     = -32700
	rpcInvalidRequest = -32600
	rpcMethodNotFound = -32601
	rpcInvalidParams  = -32602
)

type mcpRPCRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type mcpRPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type mcpRPCResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *mcpRPCError    `json:"error,omitempty"`
}

func writeMCPResult(w http.ResponseWriter, id json.RawMessage, result any) {
	writeJSON(w, http.StatusOK, mcpRPCResponse{JSONRPC: "2.0", ID: id, Result: result})
}

func writeMCPError(w http.ResponseWriter, status int, id json.RawMessage, code int, msg string) {
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	writeJSON(w, status, mcpRPCResponse{JSONRPC: "2.0", ID: id, Error: &mcpRPCError{Code: code, Message: msg}})
}

// mcpOriginAllowed rejects cross-origin browser requests (DNS rebinding
// and drive-by pages). Non-browser MCP clients send no Origin header.
func mcpOriginAllowed(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" {
		return false
	}
	return strings.EqualFold(u.Host, r.Host)
}

// mcpBearerToken reads the access token. Only the Authorization header is
// accepted: cookies and query strings would let a browser or a logged URL
// carry it.
func mcpBearerToken(r *http.Request) string {
	h := r.Header.Get("Authorization")
	if len(h) > 7 && strings.EqualFold(h[:7], "Bearer ") {
		return strings.TrimSpace(h[7:])
	}
	return ""
}

func mcpRemoteAddr(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func (s *Server) serveMCP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if s.m == nil || s.m.pg == nil || !s.m.pg.GetBool(db.SettingMCPServerEnabled, false) {
		// Indistinguishable from an unknown path while the feature is off.
		writeErr(w, http.StatusNotFound, "not found")
		return
	}
	store := s.m.pg
	// Source allowlist first: a source that is not allowed learns nothing
	// about tokens. A configuration that cannot be read refuses the
	// request (fail closed).
	_, access, err := loadMCPAccess(store)
	if err != nil {
		log.Printf("[mcp-server] access allowlist read failed: %v", err)
		writeErr(w, http.StatusServiceUnavailable, "access configuration unavailable")
		return
	}
	client, clientKnown := access.clientAddr(r)
	if !access.permits(client, clientKnown) {
		log.Printf("[mcp-server] rejected source outside the allowlist: %s", client)
		writeErr(w, http.StatusForbidden, "source address is not allowed")
		return
	}
	if !mcpOriginAllowed(r) {
		writeErr(w, http.StatusForbidden, "origin not allowed")
		return
	}
	token, authErr := s.authenticateMCP(store, r)
	if authErr != "" {
		w.Header().Set("WWW-Authenticate", `Bearer realm="artex-mcp"`)
		writeErr(w, http.StatusUnauthorized, authErr)
		return
	}
	if r.Method != http.MethodPost {
		// No server-initiated stream and no session to delete.
		w.Header().Set("Allow", http.MethodPost)
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, mcpMaxBodyBytes))
	if err != nil {
		writeMCPError(w, http.StatusRequestEntityTooLarge, nil, rpcInvalidRequest, "request body too large")
		return
	}
	body = bytes.TrimSpace(body)
	if len(body) > 0 && body[0] == '[' {
		writeMCPError(w, http.StatusBadRequest, nil, rpcInvalidRequest, "batch requests are not supported")
		return
	}
	var req mcpRPCRequest
	if err := json.Unmarshal(body, &req); err != nil {
		writeMCPError(w, http.StatusBadRequest, nil, rpcParseError, "parse error")
		return
	}
	if req.JSONRPC != "2.0" {
		writeMCPError(w, http.StatusBadRequest, req.ID, rpcInvalidRequest, `jsonrpc must be "2.0"`)
		return
	}
	// Notifications and client responses carry no id (or no method) and
	// get no body.
	if len(req.ID) == 0 || bytes.Equal(req.ID, []byte("null")) || req.Method == "" {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	switch req.Method {
	case "initialize":
		var p struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		_ = json.Unmarshal(req.Params, &p)
		version := mcpProtocolVersions[0]
		for _, v := range mcpProtocolVersions {
			if v == p.ProtocolVersion {
				version = v
			}
		}
		writeMCPResult(w, req.ID, map[string]any{
			"protocolVersion": version,
			"capabilities":    map[string]any{"tools": map[string]any{"listChanged": false}},
			"serverInfo":      map[string]any{"name": "artex", "title": "ARTEX", "version": BuildVersion},
			"instructions":    mcpInstructions,
		})
	case "ping":
		writeMCPResult(w, req.ID, map[string]any{})
	case "tools/list":
		out := make([]map[string]any, 0)
		for _, tool := range s.mcpTools() {
			if !token.HasScope(tool.Scope) {
				continue
			}
			out = append(out, map[string]any{
				"name":        tool.Name,
				"description": tool.Description,
				"inputSchema": tool.Schema,
				"annotations": map[string]any{
					"readOnlyHint":    tool.Scope == db.APIScopeRead,
					"destructiveHint": false,
				},
			})
		}
		writeMCPResult(w, req.ID, map[string]any{"tools": out})
	case "tools/call":
		remote := mcpRemoteAddr(r)
		if clientKnown {
			remote = client.String()
		}
		s.serveMCPToolCall(r.Context(), w, store, token, req, remote)
	default:
		writeMCPError(w, http.StatusOK, req.ID, rpcMethodNotFound, "method not found: "+req.Method)
	}
}

// authenticateMCP resolves the bearer token. A non-empty message means
// reject.
func (s *Server) authenticateMCP(store *db.DB, r *http.Request) (*db.APIToken, string) {
	plaintext := mcpBearerToken(r)
	if plaintext == "" {
		return nil, "missing access token: send Authorization: Bearer <token>"
	}
	if !strings.HasPrefix(plaintext, db.APITokenPrefix) {
		return nil, "invalid access token"
	}
	token, err := store.APITokenByHash(db.HashAPIToken(plaintext))
	if err != nil {
		log.Printf("[mcp-server] token lookup failed: %v", err)
		return nil, "access token could not be verified"
	}
	if token == nil {
		return nil, "invalid access token"
	}
	if !token.Usable(time.Now()) {
		return nil, "access token revoked or expired"
	}
	if err := store.TouchAPIToken(token.ID); err != nil {
		log.Printf("[mcp-server] token last-used update failed: %v", err)
	}
	return token, ""
}

func (s *Server) serveMCPToolCall(ctx context.Context, w http.ResponseWriter, store *db.DB, token *db.APIToken, req mcpRPCRequest, remote string) {
	var p struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if err := json.Unmarshal(req.Params, &p); err != nil || p.Name == "" {
		writeMCPError(w, http.StatusOK, req.ID, rpcInvalidParams, "params.name is required")
		return
	}
	var tool *mcpTool
	for _, candidate := range s.mcpTools() {
		if candidate.Name == p.Name {
			tool = &candidate
			break
		}
	}
	if tool == nil {
		writeMCPError(w, http.StatusOK, req.ID, rpcInvalidParams, "unknown tool: "+p.Name)
		return
	}
	args := bytes.TrimSpace(p.Arguments)
	if len(args) == 0 || bytes.Equal(args, []byte("null")) {
		args = []byte("{}")
	}
	start := time.Now()
	var result actool.Result
	switch {
	case !token.HasScope(tool.Scope):
		result = actool.Errorf("access token lacks scope " + tool.Scope + " required by " + tool.Name)
	case args[0] != '{':
		result = actool.Errorf("arguments must be a JSON object")
	default:
		result = s.runMCPTool(ctx, tool, token, args)
	}
	text := result.Flatten()
	if err := store.InsertMCPAudit(db.MCPAuditEntry{
		TokenID: token.ID, TokenName: token.Name, Tool: tool.Name,
		Args: truncateRunes(compactJSON(args), mcpAuditArgsMax), OK: !result.IsError,
		Result: truncateRunes(text, mcpAuditResMax), RemoteAddr: remote,
		DurationMS: time.Since(start).Milliseconds(),
	}); err != nil {
		log.Printf("[mcp-server] audit write failed (token=%d tool=%s): %v", token.ID, tool.Name, err)
	}
	writeMCPResult(w, req.ID, map[string]any{
		"content": []map[string]any{{"type": "text", "text": text}},
		"isError": result.IsError,
	})
}

// runMCPTool executes one tool with a deadline. A tool failure is reported
// to the caller as an isError result, never as a transport error.
func (s *Server) runMCPTool(ctx context.Context, tool *mcpTool, token *db.APIToken, args json.RawMessage) (result actool.Result) {
	ctx, cancel := context.WithTimeout(ctx, mcpCallTimeout)
	defer cancel()
	defer func() {
		if rec := recover(); rec != nil {
			log.Printf("[mcp-server] tool %s panicked: %v", tool.Name, rec)
			result = actool.Errorf("tool execution failed")
		}
	}()
	result, err := tool.Run(ctx, token, args)
	if err != nil {
		return actool.Errorf(err.Error())
	}
	return result
}

func compactJSON(raw []byte) string {
	var buf bytes.Buffer
	if err := json.Compact(&buf, raw); err != nil {
		return string(raw)
	}
	return buf.String()
}

func truncateRunes(s string, max int) string {
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max]) + "…"
}
