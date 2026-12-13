package server

import (
	"errors"
	"testing"

	"github.com/Autumn-27/artex/selfupdate"
)

func newTestHub() *updateHub {
	return &updateHub{
		cur:  updateProgress{Phase: selfupdate.PhaseIdle, Percent: -1},
		subs: map[chan updateProgress]struct{}{},
	}
}

// Apply and rollback must share ONE slot, claimed atomically: whichever
// acquires first wins, the other is rejected (HTTP 409 at the handler) —
// including rollback-vs-rollback and apply-vs-apply.
func TestUpdateHubRollbackSharesSlotWithApply(t *testing.T) {
	h := newTestHub()

	// Rollback holds the slot: apply and a second rollback are rejected.
	if !h.beginRollback() {
		t.Fatal("first rollback must claim the slot")
	}
	if h.begin("v1.2.3") {
		t.Fatal("apply must be rejected while a rollback holds the slot")
	}
	if h.beginRollback() {
		t.Fatal("second rollback must be rejected while the first holds the slot")
	}
	h.endRollback()

	// Apply holds the slot: rollback is rejected; finish releases for both.
	if !h.begin("v1.2.3") {
		t.Fatal("apply must claim the slot after rollback released it")
	}
	if h.beginRollback() {
		t.Fatal("rollback must be rejected while an apply holds the slot")
	}
	h.finish(errors.New("boom"))
	if !h.beginRollback() {
		t.Fatal("rollback must claim the slot after apply finished (even failed)")
	}
	h.endRollback()
	if _, running := h.snapshot(); running {
		t.Fatal("slot must be free after endRollback")
	}
}

// beginRollback must not clobber the progress state the UI is showing.
func TestUpdateHubBeginRollbackLeavesProgressUntouched(t *testing.T) {
	h := newTestHub()
	before, _ := h.snapshot()
	if !h.beginRollback() {
		t.Fatal("rollback must claim the slot")
	}
	after, _ := h.snapshot()
	if after != before {
		t.Fatalf("rollback claim must not change progress state: before=%+v after=%+v", before, after)
	}
	h.endRollback()
}
