package server

// Target gate: operator-approved egress scope enforced by the recording
// proxy before any dial (traffic.SetGateFunc), plus the HTTP API to manage
// it. The gate is opt-in (settingTargetGateEnabled, default off — enabling
// it with an empty scope denies everything until approvals land, which is
// the point); settingTargetGateKill is the emergency deny-all switch.
//
// Phase note: the recording proxy is shared by all sessions, so decisions
// use the union of per-task and global entries. Scope entries are stored
// per task (exactly what a future per-task egress proxy needs); strict
// per-task attribution arrives with that proxy. Revocation latency is at
// most the gate-cache TTL (3s) — API mutations invalidate immediately.
//
// Every mutation requires password step-up (requirePasswordStepUp): agents
// have no write path to scope or approvals at all.

import (
	"log"
	"net/http"
	"strconv"
	"sync"
	"time"

	pgdb "github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/egress"
	"github.com/Autumn-27/artex/traffic"
)

// gateOperator is the recorded actor for API-driven scope changes. The
// install is single-operator (fixed ARTEX account, see auth.go); user
// tables (a later item) will replace this with the session identity.
const gateOperator = "ARTEX"

const gateCacheTTL = 3 * time.Second

type gateCache struct {
	mu        sync.Mutex
	entries   []egress.Entry
	enabled   bool
	kill      bool
	fetchedAt time.Time
	loaded    bool
}

func newGateCache() *gateCache { return &gateCache{} }

func (c *gateCache) invalidate() {
	c.mu.Lock()
	c.loaded = false
	c.mu.Unlock()
}

// snapshot returns the cached gate state, refreshing from the database
// when stale (or after invalidation). A database error fails closed only
// when the gate was previously enabled — before the first successful load
// an error leaves the gate open so a transient PG hiccup at boot cannot
// brick traffic when the operator never opted in.
func (c *gateCache) snapshot(pg *pgdb.DB) (entries []egress.Entry, enabled, kill bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.loaded && time.Since(c.fetchedAt) < gateCacheTTL {
		return c.entries, c.enabled, c.kill
	}
	rows, err := pg.ListAllEgressScope()
	if err != nil {
		if c.loaded {
			return c.entries, c.enabled, c.kill
		}
		log.Printf("[egress-gate] initial scope load failed (gate left open until it succeeds): %v", err)
		return nil, false, false
	}
	entries = entries[:0]
	for _, r := range rows {
		entries = append(entries, egress.Entry{Kind: r.Kind, Value: r.Value, Port: r.Port})
	}
	c.entries = entries
	c.enabled = pg.GetBool(settingTargetGateEnabled, false)
	c.kill = pg.GetBool(settingTargetGateKill, false)
	c.fetchedAt = time.Now()
	c.loaded = true
	return c.entries, c.enabled, c.kill
}

// egressGateFunc builds the proxy gate callback over the manager's cache.
func (m *Manager) egressGateFunc() traffic.GateFunc {
	return func(host string, port int) (bool, string) {
		if m.egressGate == nil {
			return true, ""
		}
		entries, enabled, kill := m.egressGate.snapshot(m.pg)
		if !enabled {
			return true, ""
		}
		if kill {
			return false, "target gate: KILL SWITCH is on — all egress denied by the operator"
		}
		allow, reason := egress.Decide(entries, host, port, egress.DefaultResolver)
		if !allow {
			// Record the denial as a pending approval (deduplicated).
			_, _ = m.pg.RecordEgressApproval(host, port, nil)
		}
		return allow, reason
	}
}

// --- HTTP API -----------------------------------------------------------------

type egressGateState struct {
	Enabled bool `json:"enabled"`
	Kill    bool `json:"kill"`
}

func (s *Server) getEgressGate(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, egressGateState{
		Enabled: s.m.pg.GetBool(settingTargetGateEnabled, false),
		Kill:    s.m.pg.GetBool(settingTargetGateKill, false),
	})
}

func (s *Server) putEgressGate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Enabled  *bool  `json:"enabled"`
		Kill     *bool  `json:"kill"`
		Password string `json:"password"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "Invalid request format")
		return
	}
	if req.Password == "" {
		writeErr(w, 400, "Current password is required")
		return
	}
	if !s.requirePasswordStepUp(w, r, "egress-gate", req.Password) {
		return
	}
	if req.Enabled != nil {
		if err := s.m.pg.SetBool(settingTargetGateEnabled, *req.Enabled); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.Kill != nil {
		if err := s.m.pg.SetBool(settingTargetGateKill, *req.Kill); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	s.m.egressGate.invalidate()
	s.getEgressGate(w, r)
}

func egressTaskID(r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	return id, err == nil && id > 0
}

func (s *Server) listTaskEgressScope(w http.ResponseWriter, r *http.Request) {
	taskID, ok := egressTaskID(r)
	if !ok {
		writeErr(w, 400, "invalid task id")
		return
	}
	entries, err := s.m.pg.ListEgressScope(taskID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if entries == nil {
		entries = []pgdb.EgressScopeEntry{}
	}
	writeJSON(w, 200, entries)
}

func (s *Server) addEgressScope(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TaskID   *int64 `json:"task_id"` // nil/0 = global
		Kind     string `json:"kind"`
		Value    string `json:"value"`
		Port     int    `json:"port"`
		Note     string `json:"note"`
		Password string `json:"password"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "Invalid request format")
		return
	}
	if req.Password == "" {
		writeErr(w, 400, "Current password is required")
		return
	}
	if !s.requirePasswordStepUp(w, r, "egress-scope", req.Password) {
		return
	}
	var taskID *int64
	if req.TaskID != nil && *req.TaskID > 0 {
		taskID = req.TaskID
	}
	id, err := s.m.pg.AddEgressScope(taskID, req.Kind, req.Value, req.Port, req.Note, gateOperator)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	s.m.egressGate.invalidate()
	writeJSON(w, 200, map[string]any{"id": id})
}

func (s *Server) deleteEgressScope(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "invalid scope entry id")
		return
	}
	var req struct {
		Password string `json:"password"`
	}
	// A DELETE body is optional for simple clients; step-up still applies
	// when a password is supplied... it is REQUIRED: scope revocation is
	// exactly the kind of action a stolen token must not perform.
	if err := decode(r, &req); err != nil || req.Password == "" {
		writeErr(w, 400, "Current password is required")
		return
	}
	if !s.requirePasswordStepUp(w, r, "egress-scope", req.Password) {
		return
	}
	deleted, err := s.m.pg.DeleteEgressScope(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if !deleted {
		writeErr(w, 404, "scope entry not found")
		return
	}
	s.m.egressGate.invalidate()
	writeJSON(w, 200, map[string]any{"deleted": true})
}

func (s *Server) listEgressApprovals(w http.ResponseWriter, r *http.Request) {
	page, size, paginated := parsePageParams(r.URL.Query())
	if !paginated {
		rows, err := s.m.pg.ListEgressApprovals(r.URL.Query().Get("status"))
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		if rows == nil {
			rows = []pgdb.EgressApproval{}
		}
		writeJSON(w, 200, rows)
		return
	}
	rows, total, err := s.m.pg.ListEgressApprovalsPage(r.URL.Query().Get("status"), page, size)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	resp := map[string]any{"approvals": rows}
	addPageMeta(resp, total, page, size)
	writeJSON(w, 200, resp)
}

func (s *Server) decideEgressApproval(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "invalid approval id")
		return
	}
	var req struct {
		Approve  bool   `json:"approve"`
		TaskID   *int64 `json:"task_id"` // absent = request's task; 0 = global; >0 = that task
		Password string `json:"password"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "Invalid request format")
		return
	}
	if req.Password == "" {
		writeErr(w, 400, "Current password is required")
		return
	}
	if !s.requirePasswordStepUp(w, r, "egress-approval", req.Password) {
		return
	}
	var taskID *int64
	forceGlobal := false
	if req.TaskID != nil {
		if *req.TaskID > 0 {
			taskID = req.TaskID
		} else {
			forceGlobal = true
		}
	}
	if err := s.m.pg.DecideEgressApproval(id, req.Approve, taskID, forceGlobal, gateOperator); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	s.m.egressGate.invalidate()
	writeJSON(w, 200, map[string]any{"decided": true})
}

// suggestEgressScope proposes scope candidates for a task from its goal,
// description, and known asset hosts.
func (s *Server) suggestEgressScope(w http.ResponseWriter, r *http.Request) {
	taskID, ok := egressTaskID(r)
	if !ok {
		writeErr(w, 400, "invalid task id")
		return
	}
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok || t == nil {
		writeErr(w, 404, "task not found")
		return
	}
	texts := []string{t.Goal, t.Description}
	if hosts, err := s.m.assets.HostsByTask(taskID); err == nil {
		texts = append(texts, hosts...)
	}
	writeJSON(w, 200, map[string]any{"candidates": egress.ExtractCandidates(texts)})
}
