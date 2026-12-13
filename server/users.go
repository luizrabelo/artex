package server

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
	"golang.org/x/crypto/bcrypt"
)

// User account and session administration (all under /api/auth/*, which
// requireAuth exempts — every handler therefore validates the caller's
// session itself via requireSessionUser, and every mutation additionally
// requires password step-up via requirePasswordStepUp, preserving the
// pre-users single-operator guarantees per-account).

// GET /api/auth/sessions — the caller's live sessions, current flagged.
func (s *Server) authListSessions(w http.ResponseWriter, r *http.Request) {
	user, claims, ok := s.requireSessionUser(w, r)
	if !ok {
		return
	}
	sessions, err := s.m.pg.ListUserSessions(user.ID)
	if err != nil {
		writeErr(w, 500, "Failed to list sessions: "+err.Error())
		return
	}
	for _, sess := range sessions {
		sess.Current = sess.JTI == claims.ID
	}
	writeJSON(w, 200, map[string]any{"sessions": sessions})
}

// DELETE /api/auth/sessions/{jti} — revoke one of the caller's own sessions.
// Body: {"password": "..."} (step-up). Revoking the current session is
// allowed; the caller is logged out everywhere that matters.
func (s *Server) authRevokeSession(w http.ResponseWriter, r *http.Request) {
	user, _, ok := s.requireSessionUser(w, r)
	if !ok {
		return
	}
	jti := strings.TrimSpace(r.PathValue("jti"))
	if jti == "" {
		writeErr(w, 400, "Missing session id")
		return
	}
	var req struct {
		Password string `json:"password"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "Invalid request format")
		return
	}
	if !s.requirePasswordStepUp(w, r, "auth/revoke-session", req.Password) {
		return
	}
	sess, err := s.m.pg.GetSession(jti)
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	if sess == nil {
		writeErr(w, 404, "Session not found")
		return
	}
	if sess.UserID != user.ID {
		writeErr(w, 403, "Cannot revoke another user's session")
		return
	}
	if err := s.m.pg.RevokeSession(jti); err != nil {
		writeErr(w, 500, "Failed to revoke session: "+err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// GET /api/auth/users — account list (hashes never serialized).
func (s *Server) authListUsers(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := s.requireSessionUser(w, r); !ok {
		return
	}
	users, err := s.m.pg.ListUsers()
	if err != nil {
		writeErr(w, 500, "Failed to list users: "+err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"users": users})
}

// POST /api/auth/users — create an account. Body: {"username","password",
// "stepup_password"}; the step-up password is the CALLER's current password.
func (s *Server) authCreateUser(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := s.requireSessionUser(w, r); !ok {
		return
	}
	var req struct {
		Username        string `json:"username"`
		Password        string `json:"password"`
		StepUpPassword  string `json:"stepup_password"`
		CurrentPassword string `json:"current_password"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "Invalid request format")
		return
	}
	stepUp := req.StepUpPassword
	if stepUp == "" {
		stepUp = req.CurrentPassword
	}
	if !s.requirePasswordStepUp(w, r, "auth/create-user", stepUp) {
		return
	}
	if err := db.ValidateUsernameShape(req.Username); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if msg := validatePassword(req.Password); msg != "" {
		writeErr(w, 400, msg)
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcrypt.DefaultCost)
	if err != nil {
		writeErr(w, 500, "Failed to hash password")
		return
	}
	user, created, err := s.m.pg.CreateUser(req.Username, string(hash))
	if err != nil {
		writeErr(w, 500, "Failed to save: "+err.Error())
		return
	}
	if !created {
		writeErr(w, 409, "Username already exists")
		return
	}
	writeJSON(w, 201, map[string]any{"user": user})
}

// POST /api/auth/users/{id}/enabled — enable/disable an account.
// Body: {"enabled": bool, "stepup_password": "..."} (or current_password).
// Disabling revokes all of the target's sessions immediately. An account
// cannot disable itself (that would lock out the only proven credential
// path mid-flight; other admins can re-enable it).
func (s *Server) authSetUserEnabled(w http.ResponseWriter, r *http.Request) {
	caller, _, ok := s.requireSessionUser(w, r)
	if !ok {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "Invalid user id")
		return
	}
	var req struct {
		Enabled         *bool  `json:"enabled"`
		StepUpPassword  string `json:"stepup_password"`
		CurrentPassword string `json:"current_password"`
	}
	if err := decode(r, &req); err != nil || req.Enabled == nil {
		writeErr(w, 400, "Invalid request format")
		return
	}
	stepUp := req.StepUpPassword
	if stepUp == "" {
		stepUp = req.CurrentPassword
	}
	if !s.requirePasswordStepUp(w, r, "auth/set-user-enabled", stepUp) {
		return
	}
	target, err := s.m.pg.GetUserByID(id)
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	if target == nil {
		writeErr(w, 404, "User not found")
		return
	}
	if !*req.Enabled && target.ID == caller.ID {
		writeErr(w, 400, "Cannot disable your own account")
		return
	}
	if err := s.m.pg.SetUserEnabled(id, *req.Enabled); err != nil {
		writeErr(w, 500, "Failed to update user: "+err.Error())
		return
	}
	if !*req.Enabled {
		if err := s.m.pg.RevokeAllUserSessions(id, ""); err != nil {
			writeErr(w, 500, "User disabled, but session revocation failed: "+err.Error())
			return
		}
	}
	target.Enabled = *req.Enabled
	writeJSON(w, 200, map[string]any{"ok": true, "user": target})
}
