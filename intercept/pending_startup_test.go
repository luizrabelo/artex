package intercept

import (
	"testing"
	"time"
)

func TestPendingManagerHasAndResolve(t *testing.T) {
	p := newPendingManager()
	if p.has(42) {
		t.Fatal("empty pending manager must not report a waiter")
	}
	ch := p.add(42)
	if !p.has(42) {
		t.Fatal("registered waiter not found")
	}
	p.resolve(42, true)
	select {
	case allowed := <-ch:
		if !allowed {
			t.Fatal("waiter received deny, want allow")
		}
	case <-time.After(time.Second):
		t.Fatal("waiter was not signalled")
	}
	if p.has(42) {
		t.Fatal("resolved waiter must be removed")
	}

	p.add(7)
	p.remove(7)
	if p.has(7) {
		t.Fatal("removed waiter must not be reported")
	}
}

func TestNewInterceptorRecordsStartupCutoff(t *testing.T) {
	before := time.Now()
	i := New(nil)
	if i.startedAt.Before(before) || i.startedAt.After(time.Now()) {
		t.Fatalf("startedAt=%v outside test window [%v, now]", i.startedAt, before)
	}
	if i.pending == nil {
		t.Fatal("New must initialise the pending manager")
	}
	// The sweep is a no-op without a DB but still advances the cutoff used by
	// Decide to recognise orphans from a previous process.
	n, err := i.InterruptOrphanedPending()
	if err != nil || n != 0 {
		t.Fatalf("nil-db sweep n=%d err=%v, want 0/nil", n, err)
	}
}
