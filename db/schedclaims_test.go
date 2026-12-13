package db

import (
	"testing"
)

// SetSchedStateIfAbsent is the atomic claim primitive behind crash-safe
// scheduler deliveries: the first writer wins, replays observe the existing
// claim instead of minting a duplicate delivery.
func TestSetSchedStateIfAbsentClaimsOnce(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	prefix := "claim.test.claimonce."
	k1, k2 := prefix+"1", prefix+"2"
	t.Cleanup(func() {
		_ = d.DeleteSchedState(k1)
		_ = d.DeleteSchedState(k2)
	})

	created, err := d.SetSchedStateIfAbsent(k1, "pending-1")
	if err != nil {
		t.Fatal(err)
	}
	if !created {
		t.Fatal("first claim must report created=true")
	}
	created, err = d.SetSchedStateIfAbsent(k1, "pending-OVERWRITE")
	if err != nil {
		t.Fatal(err)
	}
	if created {
		t.Fatal("second claim on the same key must report created=false (replay)")
	}
	v, err := d.GetSchedState(k1)
	if err != nil || v != "pending-1" {
		t.Fatalf("losing claim must not overwrite the winner: %q err=%v", v, err)
	}

	if _, err := d.SetSchedStateIfAbsent(k2, "pending-2"); err != nil {
		t.Fatal(err)
	}
	listed, err := d.ListSchedStateByPrefix(prefix)
	if err != nil {
		t.Fatal(err)
	}
	if listed[k1] != "pending-1" || listed[k2] != "pending-2" {
		t.Fatalf("prefix list mismatch: %v", listed)
	}
	for k := range listed {
		if k != k1 && k != k2 {
			t.Fatalf("prefix list leaked foreign key %q", k)
		}
	}

	if err := d.DeleteSchedState(k1); err != nil {
		t.Fatal(err)
	}
	if v, _ := d.GetSchedState(k1); v != "" {
		t.Fatalf("deleted key must read empty, got %q", v)
	}
}
