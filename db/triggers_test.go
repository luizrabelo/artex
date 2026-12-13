package db

import (
	"testing"
	"time"
)

func TestTimedOutTasksSinceCursorOrdersByTimeThenID(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	low, err := d.CreateTask("timeout cursor low id", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	high, err := d.CreateTask("timeout cursor high id", "goal", nil, 0, 0)
	if err != nil {
		_ = d.DeleteTask(low.ID)
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = d.DeleteTask(low.ID)
		_ = d.DeleteTask(high.ID)
	})
	if !(low.ID < high.ID) {
		t.Fatalf("fixture ids out of order: low=%d high=%d", low.ID, high.ID)
	}

	base := time.Date(2099, 1, 1, 10, 0, 0, 0, time.UTC)
	// The high-id task timed out first; the low-id task timed out later. An
	// id-only watermark advanced past high would skip low forever.
	for id, at := range map[int64]time.Time{high.ID: base, low.ID: base.Add(2 * time.Minute)} {
		if _, err := d.Exec(`UPDATE tasks SET status='timeout', completed_at=$2 WHERE id=$1`, id, at); err != nil {
			t.Fatal(err)
		}
	}

	filter := func(events []TaskEvent) []int64 {
		var ids []int64
		for _, e := range events {
			if e.TaskID == low.ID || e.TaskID == high.ID {
				ids = append(ids, e.TaskID)
			}
		}
		return ids
	}

	events, err := d.TimedOutTasksSinceCursor(TaskEventCursor{})
	if err != nil {
		t.Fatal(err)
	}
	if got := filter(events); len(got) != 2 || got[0] != high.ID || got[1] != low.ID {
		t.Fatalf("zero cursor order=%v, want [%d %d] by timeout time", got, high.ID, low.ID)
	}

	// Cursor just past the high-id task still returns the low-id task.
	events, err = d.TimedOutTasksSinceCursor(TaskEventCursor{At: base, ID: high.ID})
	if err != nil {
		t.Fatal(err)
	}
	if got := filter(events); len(got) != 1 || got[0] != low.ID {
		t.Fatalf("after high-id cursor got=%v, want [%d]", got, low.ID)
	}

	// Cursor past both returns neither.
	events, err = d.TimedOutTasksSinceCursor(TaskEventCursor{At: base.Add(2 * time.Minute), ID: low.ID})
	if err != nil {
		t.Fatal(err)
	}
	if got := filter(events); len(got) != 0 {
		t.Fatalf("after both cursors got=%v, want none", got)
	}
}
