package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// Scheduler drives P3 triggers: on each tick it fires due interval triggers and
// scans for new findings / newly-met goals (any task) to fire event triggers.
// Each fire enqueues a NEW conversation on the agent's per-agent trigger queue
// (StartTriggeredRun): fires for the same agent run one at a time in FIFO order,
// distinct agents still run concurrently. State is persisted (per-trigger last_fire
// + finding watermark + fired-goal set) so a restart resumes without double-firing,
// and every delivery additionally goes through a durable claim (see fireDelivery)
// so a crash between the watermark write and the in-memory enqueue can neither
// lose nor duplicate a fire. Triggers only attach to CUSTOM agents.
type Scheduler struct {
	s    *Server
	pg   *db.DB
	tick time.Duration
}

const (
	schedKeyLastFinding    = "last_finding_id"     // watermark: max finding node id fired for
	schedKeyFiredGoals     = "fired_goals"         // JSON array of goal node ids already fired
	schedKeyLastTimeout    = "last_timeout_id"     // legacy watermark: max task id fired for task timeout (migration source only)
	schedKeyTimeoutCursor  = "last_timeout_cursor" // watermark: "<unixnano>:<taskID>" of the last fired task timeout by (event time, id)
	schedKeyLastToolCall   = "last_toolcall_id"    // watermark: max activity id fired for tool call
	schedKeyLastTaskCreate = "last_taskcreate_id"  // watermark: max task id fired for task create
)

func newScheduler(s *Server) *Scheduler {
	return &Scheduler{s: s, pg: s.m.pg, tick: 5 * time.Second}
}

// Run loops until ctx is done, ticking the scheduler. Started once from server New.
func (sc *Scheduler) Run(ctx context.Context) {
	if sc.pg == nil {
		return
	}
	sc.init()
	t := time.NewTicker(sc.tick)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			sc.s.reconcileConcurrency() // Start queued tasks when a concurrency slot is available.
			sc.step()
		}
	}
}

// init seeds the watermarks on first run so pre-existing findings/goals don't all
// fire at once — only events created AFTER the scheduler first starts count.
func (sc *Scheduler) init() {
	if sc.mustState(schedKeyLastFinding) == "" {
		var maxID int64
		if evs, err := sc.pg.NewFindingsSince(0); err == nil {
			for _, e := range evs {
				if e.NodeID > maxID {
					maxID = e.NodeID
				}
			}
		}
		_ = sc.pg.SetSchedState(schedKeyLastFinding, strconv.FormatInt(maxID, 10))
	}
	if sc.mustState(schedKeyFiredGoals) == "" {
		set := map[int64]bool{}
		if evs, err := sc.pg.MetGoals(); err == nil {
			for _, e := range evs {
				set[e.NodeID] = true
			}
		}
		sc.saveFiredGoalSet(set)
	}
	// Task-timeout watermark is a (time, id) cursor. timeoutCursor migrates
	// the legacy id-only watermark once and seeds the cursor at the last
	// already-timed-out task so a fresh install does not replay history.
	_ = sc.timeoutCursor()
	if sc.mustState(schedKeyLastToolCall) == "" {
		var maxID int64
		if evs, err := sc.pg.NewToolCallsSince(0); err == nil {
			for _, e := range evs {
				if e.NodeID > maxID {
					maxID = e.NodeID
				}
			}
		}
		_ = sc.pg.SetSchedState(schedKeyLastToolCall, strconv.FormatInt(maxID, 10))
	}
	if sc.mustState(schedKeyLastTaskCreate) == "" {
		var maxID int64
		if evs, err := sc.pg.NewTasksSince(0); err == nil {
			for _, e := range evs {
				if e.NodeID > maxID {
					maxID = e.NodeID
				}
			}
		}
		_ = sc.pg.SetSchedState(schedKeyLastTaskCreate, strconv.FormatInt(maxID, 10))
	}
	// Settle delivery claims a previous process left pending (crash between
	// claim and completion) before the first tick runs.
	sc.reconcileClaims()
}

func (sc *Scheduler) step() {
	triggers, err := sc.pg.ListEnabledTriggers()
	if err != nil {
		return
	}
	if len(triggers) == 0 {
		return
	}
	sc.fireIntervals(triggers)
	sc.fireFindings(triggers)
	sc.fireGoals(triggers)
	sc.fireTaskTimeouts(triggers)
	sc.fireToolCalls(triggers)
	sc.fireTaskCreates(triggers)
}

// ---------- durable delivery claims (crash-safe watermark passes) ----------
//
// Advancing a watermark and delivering the fire are not one atomic operation:
// the watermark is a DB write, the delivery is an in-memory queue plus a new
// conversation. A crash between them either lost the fire (watermark moved,
// queue gone) or duplicated it (run executed, watermark not yet moved). Every
// fire therefore goes through a durable claim keyed by (kind, trigger, event):
//
//   - fireDelivery claims FIRST (INSERT-if-absent on scheduler_state claim.*),
//     enqueues second; the watermark advance stays last (unchanged order). A
//     replayed pass finds the claim: done/discarded → skip (no duplicate);
//     pending → re-enqueue (the earlier pass died before completing).
//   - runTriggeredRun marks the claim done (with the conversation id) as soon
//     as the conversation exists, and discarded when the fire is dropped
//     (agent deleted). Merged runs settle every folded claim.
//   - reconcileClaims (startup, from init) re-enqueues pending claims left by
//     a crashed process and purges terminal claims past the retention window.
//
// The claim payload carries the full run so reconciliation can re-deliver
// without re-reading the event (which may no longer exist).
const (
	schedClaimPrefix    = "claim."
	schedClaimPending   = "pending"
	schedClaimDone      = "done"
	schedClaimDiscarded = "discarded"
	schedClaimRetention = 30 * 24 * time.Hour
)

type schedClaimPayload struct {
	AgentKey  string `json:"agent_key"`
	Title     string `json:"title"`
	Message   string `json:"message"`
	TaskID    int64  `json:"task_id"`
	Mergeable bool   `json:"mergeable"`
	TaskDesc  string `json:"task_desc"`
	TaskGoal  string `json:"task_goal"`
}

type schedClaim struct {
	Status    string            `json:"status"`
	ConvID    int64             `json:"conv_id,omitempty"`
	UpdatedAt string            `json:"updated_at"` // RFC3339Nano
	Payload   schedClaimPayload `json:"payload"`
}

// schedClaimKey is the deterministic idempotency key of one (trigger, event)
// delivery. Determinism is what makes a replayed pass converge on the same
// claim instead of minting a second one.
func schedClaimKey(kind string, triggerID, eventID int64) string {
	return schedClaimPrefix + kind + "." + strconv.FormatInt(triggerID, 10) + "." + strconv.FormatInt(eventID, 10)
}

func marshalSchedClaim(c schedClaim) string {
	b, err := json.Marshal(c)
	if err != nil {
		return ""
	}
	return string(b)
}

func parseSchedClaim(raw string) (schedClaim, bool) {
	var c schedClaim
	if raw == "" || json.Unmarshal([]byte(raw), &c) != nil {
		return schedClaim{}, false
	}
	return c, true
}

// setSchedClaimStatus records a terminal state for a claim, preserving the
// payload when readable. Best-effort by design: it runs on the delivery path
// and must never fail a run. key=="" (unkeyed fires) is a no-op.
func setSchedClaimStatus(pg *db.DB, key, status string, convID int64) {
	if pg == nil || key == "" {
		return
	}
	var c schedClaim
	if raw, err := pg.GetSchedState(key); err == nil {
		if existing, ok := parseSchedClaim(raw); ok {
			c = existing
		}
	}
	c.Status = status
	if convID != 0 {
		c.ConvID = convID
	}
	c.UpdatedAt = time.Now().UTC().Format(time.RFC3339Nano)
	if raw := marshalSchedClaim(c); raw != "" {
		if err := pg.SetSchedState(key, raw); err != nil {
			log.Printf("[scheduler] mark claim %s as %s failed: %v", key, status, err)
		}
	}
}

// fireDelivery claims one (trigger, event) delivery durably and enqueues it.
// pre (optional) runs after the claim is durable and before enqueue — interval
// triggers use it to touch last_fire inside the claimed window (touching first
// would lose the fire in the same crash window). A claim error fails OPEN
// (deliver anyway, logged): losing the idempotency guard must not lose the
// fire. The caller still advances the watermark afterwards, exactly as before.
func (sc *Scheduler) fireDelivery(kind string, tr *db.AgentTrigger, eventID int64, title, message string, taskID int64, mergeable bool, taskDesc, taskGoal string, pre func()) {
	if sc.s == nil || sc.pg == nil || tr == nil {
		return
	}
	key := schedClaimKey(kind, tr.ID, eventID)
	claim := schedClaim{
		Status:    schedClaimPending,
		UpdatedAt: time.Now().UTC().Format(time.RFC3339Nano),
		Payload: schedClaimPayload{
			AgentKey: tr.AgentKey, Title: title, Message: message,
			TaskID: taskID, Mergeable: mergeable, TaskDesc: taskDesc, TaskGoal: taskGoal,
		},
	}
	created, err := sc.pg.SetSchedStateIfAbsent(key, marshalSchedClaim(claim))
	switch {
	case err != nil:
		log.Printf("[scheduler] claim %s failed (%v); delivering without idempotency guard", key, err)
	case !created:
		if existing, ok := parseSchedClaim(sc.mustState(key)); ok &&
			(existing.Status == schedClaimDone || existing.Status == schedClaimDiscarded) {
			return // delivered by an earlier pass that crashed before the watermark moved
		}
		// Pending (or unreadable): a previous pass died after claiming but
		// before completing. Re-deliver; completion is marked on the claim
		// and the in-process inflight set dedupes, so this converges instead
		// of duplicating.
	}
	if pre != nil {
		pre()
	}
	sc.s.StartTriggeredRunKeyed(key, tr.AgentKey, title, message, taskID, mergeable, taskDesc, taskGoal)
}

// reconcileClaims settles durable delivery claims left by a previous process:
// pending claims are re-enqueued (their watermark pass may already have moved
// on — which is exactly how fires used to be lost), terminal claims older
// than the retention window are purged. Runs once from init, before the
// first tick, so a restart resumes delivery without waiting for new events.
func (sc *Scheduler) reconcileClaims() {
	if sc.s == nil || sc.pg == nil {
		return
	}
	claims, err := sc.pg.ListSchedStateByPrefix(schedClaimPrefix)
	if err != nil {
		log.Printf("[scheduler] list delivery claims failed: %v", err)
		return
	}
	cutoff := time.Now().Add(-schedClaimRetention)
	var redelivered, discarded, purged, garbage int
	for key, raw := range claims {
		c, ok := parseSchedClaim(raw)
		if !ok {
			garbage++
			_ = sc.pg.DeleteSchedState(key)
			continue
		}
		updated, _ := time.Parse(time.RFC3339Nano, c.UpdatedAt)
		if c.Status == schedClaimDone || c.Status == schedClaimDiscarded {
			if !updated.IsZero() && updated.Before(cutoff) {
				purged++
				_ = sc.pg.DeleteSchedState(key)
			}
			continue
		}
		// Pending: deliver now, unless the agent is gone (same fail-closed
		// rule as enqueue/execution). A trigger disabled or deleted since
		// the claim does not cancel it: the fire was armed while the trigger
		// was live, so it is delivered exactly once.
		if !sc.s.triggerAgentExists(c.Payload.AgentKey) {
			setSchedClaimStatus(sc.pg, key, schedClaimDiscarded, 0)
			discarded++
			continue
		}
		sc.s.StartTriggeredRunKeyed(key, c.Payload.AgentKey, c.Payload.Title, c.Payload.Message,
			c.Payload.TaskID, c.Payload.Mergeable, c.Payload.TaskDesc, c.Payload.TaskGoal)
		redelivered++
	}
	if redelivered > 0 || discarded > 0 || purged > 0 || garbage > 0 {
		log.Printf("[scheduler] delivery claims reconciled: %d redelivered, %d discarded, %d purged, %d unreadable removed",
			redelivered, discarded, purged, garbage)
	}
}

// fireIntervals fires triggers whose interval has elapsed since last_fire.
func (sc *Scheduler) fireIntervals(triggers []*db.AgentTrigger) {
	now := time.Now()
	for _, tr := range triggers {
		if tr.IntervalSec <= 0 {
			continue
		}
		due := tr.LastFire == nil || now.Sub(*tr.LastFire) >= time.Duration(tr.IntervalSec)*time.Second
		if !due {
			continue
		}
		msgCtx := "\n\n[Scheduled trigger] " + now.Format(" 2006-01-02 15:04:05 MST")
		var lastFireNano int64
		if tr.LastFire != nil {
			lastFireNano = tr.LastFire.UnixNano()
		}
		// The claim key derives from the previous last_fire, so a crash inside
		// this window replays the SAME delivery window; pre touches last_fire
		// only after the claim is durable.
		sc.fireDelivery("interval", tr, lastFireNano,
			fmt.Sprintf("Scheduled trigger · %s", now.Format("15:04")),
			tr.IntervalMessage+msgCtx, 0, false, "", "",
			func() { _ = sc.pg.TouchTriggerFire(tr.ID) })
	}
}

// fireFindings fires on_finding triggers for findings above the persisted
// watermark (monotonic node id → no double-fire across restarts).
func (sc *Scheduler) fireFindings(triggers []*db.AgentTrigger) {
	var want []*db.AgentTrigger
	for _, tr := range triggers {
		if tr.OnFinding {
			want = append(want, tr)
		}
	}
	last, _ := strconv.ParseInt(sc.mustState(schedKeyLastFinding), 10, 64)
	events, err := sc.pg.NewFindingsSince(last)
	if err != nil || len(events) == 0 {
		return
	}
	// Advance the watermark whether or not any on_finding trigger is active: a
	// finding fires only for triggers live at the moment it appears. Otherwise a
	// trigger enabled later would replay the entire historical backlog at once.
	maxID := last
	for _, e := range events {
		if e.NodeID > maxID {
			maxID = e.NodeID
		}
		if len(want) == 0 {
			continue
		}
		msgCtx := fmt.Sprintf("\n\n[Triggered by a task finding]\nFinding: [%s/%s] %s",
			e.VulnClass, e.Severity, e.Summary)
		for _, tr := range want {
			sc.fireDelivery("finding", tr, e.NodeID, fmt.Sprintf("Finding trigger · task#%d", e.TaskID), tr.FindingMessage+msgCtx, e.TaskID, true, e.TaskDesc, e.TaskGoal, nil)
		}
	}
	_ = sc.pg.SetSchedState(schedKeyLastFinding, strconv.FormatInt(maxID, 10))
}

// fireGoals fires on_goal_met triggers for met goals not yet in the fired set.
func (sc *Scheduler) fireGoals(triggers []*db.AgentTrigger) {
	var want []*db.AgentTrigger
	for _, tr := range triggers {
		if tr.OnGoalMet {
			want = append(want, tr)
		}
	}
	events, err := sc.pg.MetGoals()
	if err != nil || len(events) == 0 {
		return
	}
	// Mark goals as consumed whether or not a trigger is active, so enabling an
	// on_goal_met trigger later doesn't replay every already-met goal.
	fired := sc.firedGoalSet()
	changed := false
	for _, e := range events {
		if fired[e.NodeID] {
			continue
		}
		fired[e.NodeID] = true
		changed = true
		if len(want) == 0 {
			continue
		}
		msgCtx := fmt.Sprintf("\n\n[Triggered by task goal completion]\nGoal achieved: %s", e.Summary)
		for _, tr := range want {
			sc.fireDelivery("goal", tr, e.NodeID, fmt.Sprintf("Goal trigger · task#%d", e.TaskID), tr.GoalMessage+msgCtx, e.TaskID, true, e.TaskDesc, e.TaskGoal, nil)
		}
	}
	if changed {
		sc.saveFiredGoalSet(fired)
	}
}

// fireTaskTimeouts fires on_task_timeout triggers for tasks that newly reached
// status='timeout' after the persisted (event time, task id) cursor. Ordering
// and expiry are decided by each task's own timeout time (completed_at); the
// task id only breaks same-timestamp ties, so a low-id task timing out late
// fires even after a high-id task timed out earlier.
func (sc *Scheduler) fireTaskTimeouts(triggers []*db.AgentTrigger) {
	var want []*db.AgentTrigger
	for _, tr := range triggers {
		if tr.OnTaskTimeout {
			want = append(want, tr)
		}
	}
	cursor := sc.timeoutCursor()
	events, err := sc.pg.TimedOutTasksSinceCursor(cursor)
	if err != nil || len(events) == 0 {
		return
	}
	// Advance the cursor even with no active trigger — see fireFindings.
	for _, e := range events {
		if len(want) == 0 {
			continue
		}
		msgCtx := "\n\n[Triggered by task timeout]"
		for _, tr := range want {
			sc.fireDelivery("timeout", tr, e.TaskID, fmt.Sprintf("Timeout trigger · task#%d", e.TaskID), tr.TaskTimeoutMessage+msgCtx, e.TaskID, true, e.TaskDesc, e.TaskGoal, nil)
		}
	}
	next := timeoutCursorAfter(events, cursor)
	_ = sc.pg.SetSchedState(schedKeyTimeoutCursor, formatTimeoutCursor(next))
	// Keep the legacy id watermark monotonic for any older binary reading it.
	legacy, _ := strconv.ParseInt(sc.mustState(schedKeyLastTimeout), 10, 64)
	for _, e := range events {
		if e.TaskID > legacy {
			legacy = e.TaskID
		}
	}
	_ = sc.pg.SetSchedState(schedKeyLastTimeout, strconv.FormatInt(legacy, 10))
}

func formatTimeoutCursor(c db.TaskEventCursor) string {
	return strconv.FormatInt(c.At.UnixNano(), 10) + ":" + strconv.FormatInt(c.ID, 10)
}

func parseTimeoutCursor(raw string) (db.TaskEventCursor, bool) {
	at, id, ok := strings.Cut(strings.TrimSpace(raw), ":")
	if !ok {
		return db.TaskEventCursor{}, false
	}
	nano, err := strconv.ParseInt(at, 10, 64)
	if err != nil {
		return db.TaskEventCursor{}, false
	}
	taskID, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return db.TaskEventCursor{}, false
	}
	return db.TaskEventCursor{At: time.Unix(0, nano).UTC(), ID: taskID}, true
}

// timeoutCursorAfter returns the greatest (OccurredAt, TaskID) tuple among the
// events and the current cursor — time first, id only as the tie-breaker.
func timeoutCursorAfter(events []db.TaskEvent, current db.TaskEventCursor) db.TaskEventCursor {
	best := current
	for _, e := range events {
		if e.OccurredAt.After(best.At) || (e.OccurredAt.Equal(best.At) && e.TaskID > best.ID) {
			best = db.TaskEventCursor{At: e.OccurredAt, ID: e.TaskID}
		}
	}
	return best
}

// timeoutCursor loads the persisted task-timeout cursor, migrating the legacy
// id-only watermark on first use: the cursor is set to the legacy task's own
// (time, id) tuple when it still exists, so low-id tasks that timed out after
// it are recovered instead of staying skipped. A fresh install seeds at the
// newest existing timeout (no historical replay); a legacy id whose task is
// gone seeds at now.
func (sc *Scheduler) timeoutCursor() db.TaskEventCursor {
	if sc.pg == nil {
		return db.TaskEventCursor{At: time.Now().UTC()}
	}
	if cursor, ok := parseTimeoutCursor(sc.mustState(schedKeyTimeoutCursor)); ok {
		return cursor
	}
	events, err := sc.pg.TimedOutTasksSinceCursor(db.TaskEventCursor{})
	if err != nil {
		return db.TaskEventCursor{At: time.Now().UTC()}
	}
	legacyID, _ := strconv.ParseInt(sc.mustState(schedKeyLastTimeout), 10, 64)
	cursor := db.TaskEventCursor{At: time.Now().UTC()}
	if legacyID <= 0 {
		// Fresh install: consume everything already timed out.
		cursor = timeoutCursorAfter(events, db.TaskEventCursor{At: time.Time{}.UTC()})
		if cursor.ID == 0 && cursor.At.IsZero() {
			cursor = db.TaskEventCursor{At: time.Now().UTC()}
		}
	} else {
		for _, e := range events {
			if e.TaskID == legacyID {
				cursor = db.TaskEventCursor{At: e.OccurredAt, ID: e.TaskID}
				break
			}
		}
	}
	_ = sc.pg.SetSchedState(schedKeyTimeoutCursor, formatTimeoutCursor(cursor))
	return cursor
}

// fireTaskCreates fires on_task_create triggers for tasks newly created above the
// persisted watermark (task id → no double-fire across restarts).
func (sc *Scheduler) fireTaskCreates(triggers []*db.AgentTrigger) {
	var want []*db.AgentTrigger
	for _, tr := range triggers {
		if tr.OnTaskCreate {
			want = append(want, tr)
		}
	}
	last, _ := strconv.ParseInt(sc.mustState(schedKeyLastTaskCreate), 10, 64)
	events, err := sc.pg.NewTasksSince(last)
	if err != nil || len(events) == 0 {
		return
	}
	// Advance the watermark even with no active trigger — see fireFindings.
	maxID := last
	for _, e := range events {
		if e.NodeID > maxID {
			maxID = e.NodeID
		}
		if len(want) == 0 {
			continue
		}
		msgCtx := "\n\n[Triggered by task creation]"
		for _, tr := range want {
			sc.fireDelivery("taskcreate", tr, e.NodeID, fmt.Sprintf("Task creation trigger · task#%d", e.TaskID), tr.TaskCreateMessage+msgCtx, e.TaskID, true, e.TaskDesc, e.TaskGoal, nil)
		}
	}
	_ = sc.pg.SetSchedState(schedKeyLastTaskCreate, strconv.FormatInt(maxID, 10))
}

// fireToolCalls fires on_tool_call triggers for tool calls (tool_result rows) above
// the persisted watermark whose tool name is in the trigger's selected set. The fire
// message carries the task id/desc/goal + tool name + (truncated) input & output.
func (sc *Scheduler) fireToolCalls(triggers []*db.AgentTrigger) {
	var want []*db.AgentTrigger
	for _, tr := range triggers {
		if tr.OnToolCall && len(tr.ToolNames) > 0 {
			want = append(want, tr)
		}
	}
	last, _ := strconv.ParseInt(sc.mustState(schedKeyLastToolCall), 10, 64)
	events, err := sc.pg.NewToolCallsSince(last)
	if err != nil || len(events) == 0 {
		return
	}
	// Advance the watermark even with no active trigger — see fireFindings.
	maxID := last
	for _, e := range events {
		if e.NodeID > maxID {
			maxID = e.NodeID
		}
		if len(want) == 0 {
			continue
		}
		// A failed finding write has no committed finding to report. Keep other
		// tool-error triggers available for user-defined automation.
		if e.ToolIsErr && e.Tool == "report_finding" {
			continue
		}
		errTag := ""
		if e.ToolIsErr {
			errTag = "[error] "
		}
		msgCtx := fmt.Sprintf("\n\n[Triggered by tool call]\nTool: %s\nArguments: %s\nResult: %s%s",
			e.Tool, trunc(e.ToolInput, 1500), errTag, trunc(e.ToolOutput, 1500))
		for _, tr := range want {
			if !containsFold(tr.ToolNames, e.Tool) {
				continue
			}
			sc.fireDelivery("toolcall", tr, e.NodeID, fmt.Sprintf("Tool trigger · %s · task#%d", e.Tool, e.TaskID), tr.ToolCallMessage+msgCtx, e.TaskID, true, e.TaskDesc, e.TaskGoal, nil)
		}
	}
	_ = sc.pg.SetSchedState(schedKeyLastToolCall, strconv.FormatInt(maxID, 10))
}

// containsFold reports whether name is in set (case-insensitive).
func containsFold(set []string, name string) bool {
	for _, s := range set {
		if strings.EqualFold(s, name) {
			return true
		}
	}
	return false
}

// trunc caps s to max runes, appending an ellipsis + original length when cut.
func trunc(s string, max int) string {
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max]) + fmt.Sprintf("…(truncated; %d characters total)", len(r))
}

func (sc *Scheduler) mustState(key string) string {
	v, _ := sc.pg.GetSchedState(key)
	return v
}

func (sc *Scheduler) firedGoalSet() map[int64]bool {
	out := map[int64]bool{}
	raw := sc.mustState(schedKeyFiredGoals)
	if raw == "" {
		return out
	}
	var ids []int64
	if json.Unmarshal([]byte(raw), &ids) == nil {
		for _, id := range ids {
			out[id] = true
		}
	}
	return out
}

func (sc *Scheduler) saveFiredGoalSet(set map[int64]bool) {
	ids := make([]int64, 0, len(set))
	for id := range set {
		ids = append(ids, id)
	}
	b, _ := json.Marshal(ids)
	if err := sc.pg.SetSchedState(schedKeyFiredGoals, string(b)); err != nil {
		log.Printf("[scheduler] save fired goals failed: %v", err)
	}
}
