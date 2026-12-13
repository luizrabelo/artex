package server

import (
	"testing"
	"time"
)

// The aggregate budget charges per created question, refuses past the
// per-conversation ceiling, and is reset by clearing the side history.
func TestSideBudgetAggregateCeiling(t *testing.T) {
	st := &sideQuestionState{budget: map[string]*sideBudgetEntry{}}
	now := time.Now()
	key := "task:1:worker:2"

	cost := estimateSideCost("what happened?")
	if cost <= sideCallTokenEstimate {
		t.Fatalf("cost estimate = %d, want > call allowance", cost)
	}

	charged := int64(0)
	for i := 0; ; i++ {
		if !st.sideBudgetCheck(key, cost, now) {
			break
		}
		st.sideBudgetCharge(key, cost, now)
		charged += cost
		if i > 1000 {
			t.Fatal("budget never refused")
		}
	}
	if charged+cost <= sideBudgetTokensPerConversation {
		t.Fatalf("charged %d but one more (%d) would still fit — ceiling not enforced", charged, cost)
	}
	if charged > sideBudgetTokensPerConversation {
		t.Fatalf("charged %d exceeds ceiling %d", charged, sideBudgetTokensPerConversation)
	}
	// Peek does not charge: repeated checks at the ceiling keep refusing and
	// a different conversation is unaffected.
	if st.sideBudgetCheck(key, cost, now) {
		t.Fatal("exhausted conversation must keep refusing")
	}
	if !st.sideBudgetCheck("task:9:worker:9", cost, now) {
		t.Fatal("other conversations must be unaffected")
	}

	// Clearing the side history resets the ledger.
	st.sideBudgetReset(key)
	if !st.sideBudgetCheck(key, cost, now) {
		t.Fatal("reset conversation must accept again")
	}
	rem := st.sideBudgetCharge(key, cost, now)
	if rem != sideBudgetTokensPerConversation-cost {
		t.Fatalf("remaining = %d, want %d", rem, sideBudgetTokensPerConversation-cost)
	}
}

// An idle-expired ledger starts over on next touch (no background sweeper).
func TestSideBudgetTTLExpiry(t *testing.T) {
	st := &sideQuestionState{budget: map[string]*sideBudgetEntry{}}
	t0 := time.Now()
	key := "k"
	cost := estimateSideCost("q")
	for st.sideBudgetCheck(key, cost, t0) {
		st.sideBudgetCharge(key, cost, t0)
	}
	if st.sideBudgetCheck(key, cost, t0) {
		t.Fatal("expected refusal at ceiling")
	}
	later := t0.Add(sideBudgetTTL + time.Minute)
	if !st.sideBudgetCheck(key, cost, later) {
		t.Fatal("idle-expired ledger must accept again")
	}
	rem := st.sideBudgetCharge(key, cost, later)
	if rem != sideBudgetTokensPerConversation-cost {
		t.Fatalf("remaining after expiry = %d, want %d (fresh ledger)", rem, sideBudgetTokensPerConversation-cost)
	}
}

// Nil-map servers (tests, unwired) must not panic and never refuse via nil
// state — charge lazily initializes.
func TestSideBudgetNilMap(t *testing.T) {
	st := &sideQuestionState{}
	now := time.Now()
	if !st.sideBudgetCheck("k", 1, now) {
		t.Fatal("nil budget must not refuse")
	}
	if rem := st.sideBudgetCharge("k", 5, now); rem != sideBudgetTokensPerConversation-5 {
		t.Fatalf("remaining = %d", rem)
	}
	st.sideBudgetReset("k")
	st.sideBudgetReset("missing")
}
