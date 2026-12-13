package server

import "time"

// Aggregate cost budget for paid side-question calls, per conversation.
//
// Before this, the only ceiling on side-question spend was per call: every
// accepted question triggered a paid summary call (+ the answer call) whose
// input is bounded per request, but nothing bounded the SUM over a
// conversation. An authenticated client (or a leaked session) could repeat
// side questions indefinitely and multiply provider cost linearly, limited
// only by how fast the endpoint accepts them.
//
// The budget is charged at admission time, before the request is persisted
// or launched, using a per-call ceiling estimate (the summary+answer calls
// each read up to the model's input budget; the estimate uses a fixed
// per-question allowance plus the question's own size — deliberately an
// estimate of the ceiling, not an exact accounting of SDK-side usage, which
// this layer does not observe). When the ledger would exceed the per-
// conversation ceiling the handler refuses with 429 before spending
// anything. Clearing the side history (DELETE) resets the ledger — it is
// the operator/user's explicit "start over" — and entries idle past the TTL
// expire on next touch, so the in-memory map stays bounded without a
// background sweeper.
//
// All access happens under sideQuestionState.commands (the handler's
// admission/clear lock), so this state needs no lock of its own. Check and
// charge are separate steps so a request that fails admission checks after
// the budget check is never charged: peek first, persist, then charge only
// when the request was actually created.
const (
	// sideCallTokenEstimate is the estimated ceiling cost (in tokens) of one
	// side question: one summary call plus one answer call, each bounded by
	// the per-call input budget in sidequestion/context.go.
	sideCallTokenEstimate = 16_000
	// sideBudgetTokensPerConversation caps the summed estimated cost of side
	// questions accepted for one conversation (≈16 typical questions).
	sideBudgetTokensPerConversation = 256_000
	// sideBudgetTTL expires a conversation's ledger after this much idle
	// time; the map is also opportunistically swept once it grows large.
	sideBudgetTTL = 24 * time.Hour
)

type sideBudgetEntry struct {
	tokens  int64
	touched time.Time
}

// estimateSideCost returns the budget charge for one new side question.
func estimateSideCost(question string) int64 {
	return sideCallTokenEstimate + int64(len(question))/4
}

// sideBudgetLive returns the entry's live token total at now, treating an
// idle-expired entry as zero (and resetting it).
func (e *sideBudgetEntry) live(now time.Time) int64 {
	if e == nil {
		return 0
	}
	if now.Sub(e.touched) > sideBudgetTTL {
		e.tokens = 0
		e.touched = now
	}
	return e.tokens
}

// sideBudgetCheck reports whether charging cost to key would fit the
// conversation ceiling. Caller must hold st.commands.
func (st *sideQuestionState) sideBudgetCheck(key string, cost int64, now time.Time) bool {
	if st.budget == nil {
		return true
	}
	return st.budget[key].live(now)+cost <= sideBudgetTokensPerConversation
}

// sideBudgetCharge records cost against key (already validated by
// sideBudgetCheck under the same lock) and returns the remaining allowance.
// Caller must hold st.commands.
func (st *sideQuestionState) sideBudgetCharge(key string, cost int64, now time.Time) int64 {
	if st.budget == nil {
		st.budget = map[string]*sideBudgetEntry{}
	}
	st.sweepSideBudget(now)
	e := st.budget[key]
	if e == nil {
		e = &sideBudgetEntry{}
		st.budget[key] = e
	}
	e.tokens = e.live(now) + cost
	e.touched = now
	return sideBudgetTokensPerConversation - e.tokens
}

// sideBudgetReset clears key's ledger (side history cleared by the user).
// Caller must hold st.commands.
func (st *sideQuestionState) sideBudgetReset(key string) {
	if st.budget != nil {
		delete(st.budget, key)
	}
}

// sweepSideBudget expires idle entries when the map grows past a bound, so
// abandoned conversations cannot accumulate without limit. Caller must hold
// st.commands.
func (st *sideQuestionState) sweepSideBudget(now time.Time) {
	if len(st.budget) <= 1024 {
		return
	}
	for k, e := range st.budget {
		if e == nil || now.Sub(e.touched) > sideBudgetTTL {
			delete(st.budget, k)
		}
	}
}
