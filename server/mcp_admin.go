package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// Admin API for the MCP server (JWT-authenticated like every other /api
// route; sensitive mutations additionally require the account password as
// a step-up, same as user administration).

func (s *Server) getMCPServerSettings(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	cfg, access, err := loadMCPAccess(pg)
	if err != nil {
		writeErr(w, 503, "access allowlist read failed: "+err.Error())
		return
	}
	out := map[string]any{
		"enabled":          pg.GetBool(db.SettingMCPServerEnabled, false),
		"path":             mcpEndpointPath,
		"allowed_ips":      cfg.AllowedIPs,
		"trusted_proxies":  cfg.TrustedProxies,
	}
	// How this server sees the administrator's own request, resolved
	// exactly as /mcp would resolve it — the value to put on the allowlist.
	if client, ok := access.clientAddr(r); ok {
		out["client_ip"] = client.String()
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, 200, out)
}

func (s *Server) putMCPServerSettings(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		Enabled          *bool     `json:"enabled"`
		AllowedIPs       *[]string `json:"allowed_ips"`
		TrustedProxies   *[]string `json:"trusted_proxies"`
		StepUpPassword   string    `json:"step_up_password"`
	}
	if err := decode(r, &req); err != nil || (req.Enabled == nil && req.AllowedIPs == nil && req.TrustedProxies == nil) {
		writeErr(w, 400, "invalid request: provide at least one of enabled, allowed_ips, trusted_proxies")
		return
	}
	if !s.requirePasswordStepUp(w, r, "mcp/settings", req.StepUpPassword) {
		return
	}
	if req.AllowedIPs != nil || req.TrustedProxies != nil {
		cfg, _, err := loadMCPAccess(pg)
		if err != nil {
			// A corrupt stored value must stay replaceable from here.
			cfg = mcpAccessConfig{}
		}
		if req.AllowedIPs != nil {
			cfg.AllowedIPs = *req.AllowedIPs
		}
		if req.TrustedProxies != nil {
			cfg.TrustedProxies = *req.TrustedProxies
		}
		cfg, _, err = normalizeMCPAccessConfig(cfg)
		if err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		data, _ := json.Marshal(cfg)
		if err := pg.SetSetting(db.SettingMCPServerAccess, string(data)); err != nil {
			writeErr(w, 500, "save failed: "+err.Error())
			return
		}
		log.Printf("[mcp-server] access allowlist updated: %d allowed, %d trusted proxies", len(cfg.AllowedIPs), len(cfg.TrustedProxies))
	}
	if req.Enabled != nil {
		if err := pg.SetBool(db.SettingMCPServerEnabled, *req.Enabled); err != nil {
			writeErr(w, 500, "save failed: "+err.Error())
			return
		}
		log.Printf("[mcp-server] MCP server %s", map[bool]string{true: "enabled", false: "disabled"}[*req.Enabled])
	}
	s.getMCPServerSettings(w, r)
}

func (s *Server) listMCPServerTokens(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	tokens, err := pg.ListAPITokens()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, 200, map[string]any{"tokens": tokens})
}

func (s *Server) createMCPServerToken(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		Name           string   `json:"name"`
		Scopes         []string `json:"scopes"`
		CompanyIDs     []int64  `json:"company_ids"`
		ExpiresInDays  int      `json:"expires_in_days"` // 0 = never expires
		StepUpPassword string   `json:"step_up_password"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "invalid request")
		return
	}
	if !s.requirePasswordStepUp(w, r, "mcp/token-create", req.StepUpPassword) {
		return
	}
	if req.ExpiresInDays < 0 || req.ExpiresInDays > 3650 {
		writeErr(w, 400, "expires_in_days must be between 0 and 3650")
		return
	}
	in := db.APITokenInput{
		Name: req.Name, Scopes: req.Scopes, CompanyIDs: req.CompanyIDs,
	}
	if req.ExpiresInDays > 0 {
		expires := time.Now().Add(time.Duration(req.ExpiresInDays) * 24 * time.Hour)
		in.ExpiresAt = &expires
	}
	in, err := db.NormalizeAPITokenInput(in)
	if err != nil {
		writeErr(w, 400, strings.TrimPrefix(err.Error(), db.ErrAPITokenInvalid.Error()+": "))
		return
	}
	for _, id := range in.CompanyIDs {
		company, err := pg.Companies().GetCompany(id)
		if err != nil || company == nil {
			writeErr(w, 400, fmt.Sprintf("company #%d does not exist", id))
			return
		}
	}
	token, plaintext, err := pg.CreateAPIToken(in)
	if err != nil {
		writeErr(w, 500, "create failed: "+err.Error())
		return
	}
	log.Printf("[mcp-server] new access token #%d %q scopes=%v companies=%v", token.ID, token.Name, token.Scopes, token.CompanyIDs)
	w.Header().Set("Cache-Control", "no-store")
	// The plaintext is returned exactly once; only its hash is stored.
	writeJSON(w, 201, map[string]any{"token": plaintext, "item": token})
}

func (s *Server) revokeMCPServerToken(w http.ResponseWriter, r *http.Request) {
	s.mutateMCPServerToken(w, r, "revoke", "mcp/token-revoke", func(pg *db.DB, id int64) error { return pg.RevokeAPIToken(id) })
}

func (s *Server) deleteMCPServerToken(w http.ResponseWriter, r *http.Request) {
	s.mutateMCPServerToken(w, r, "delete", "mcp/token-delete", func(pg *db.DB, id int64) error { return pg.DeleteAPIToken(id) })
}

func (s *Server) mutateMCPServerToken(w http.ResponseWriter, r *http.Request, verb, action string, apply func(pg *db.DB, id int64) error) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "invalid token id")
		return
	}
	var req struct {
		StepUpPassword string `json:"step_up_password"`
	}
	_ = decode(r, &req) // an empty body simply fails the step-up below
	if !s.requirePasswordStepUp(w, r, action, req.StepUpPassword) {
		return
	}
	if err := apply(pg, id); err != nil {
		if errors.Is(err, db.ErrAPITokenNotFound) {
			writeErr(w, 404, "access token not found")
			return
		}
		writeErr(w, 500, err.Error())
		return
	}
	log.Printf("[mcp-server] access token #%d %sd", id, verb)
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) listMCPServerAudit(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	tokenID, _ := strconv.ParseInt(r.URL.Query().Get("token_id"), 10, 64)
	limit := 100
	if v, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && v > 0 {
		limit = v
	}
	entries, err := pg.ListMCPAudit(tokenID, limit)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"entries": entries})
}
