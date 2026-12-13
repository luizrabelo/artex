package db

import (
	"testing"
	"time"
)

// The destination fingerprint must round-trip through persistence: it is the
// boot restore's trust anchor (see server newLLMHealthRegistry).
func TestLLMHealthDestHashRoundTrip(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	profID, err := d.SaveProfile(&LLMProfile{Name: "health-fixture", Format: "openai", Model: "m1"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM llm_profiles WHERE id=$1`, profID) })

	openUntil := time.Now().Add(time.Hour)
	h := LLMHealth{
		ProfileID: profID, Fails: 2, Trips: 1, OpenUntil: &openUntil,
		LastError: "connection refused", DestHash: "deadbeefcafe",
	}
	if err := d.SaveLLMHealth(h); err != nil {
		t.Fatal(err)
	}
	// Upsert overwrites the fingerprint along with the counters.
	h.DestHash = "0011223344556677"
	h.Trips = 2
	if err := d.SaveLLMHealth(h); err != nil {
		t.Fatal(err)
	}

	rows, err := d.LoadLLMHealth()
	if err != nil {
		t.Fatal(err)
	}
	var found *LLMHealth
	for i := range rows {
		if rows[i].ProfileID == profID {
			found = &rows[i]
		}
	}
	if found == nil {
		t.Fatal("saved health row not loaded")
	}
	if found.DestHash != "0011223344556677" || found.Trips != 2 {
		t.Fatalf("round trip mismatch: %+v", found)
	}

	if err := d.ClearLLMHealth(profID); err != nil {
		t.Fatal(err)
	}
	rows, err = d.LoadLLMHealth()
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		if r.ProfileID == profID {
			t.Fatal("cleared health row must not load")
		}
	}
}
