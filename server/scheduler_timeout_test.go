package server

import (
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestTimeoutCursorRoundTrip(t *testing.T) {
	want := db.TaskEventCursor{At: time.Date(2026, 12, 13, 10, 30, 0, 123456789, time.UTC), ID: 42}
	got, ok := parseTimeoutCursor(formatTimeoutCursor(want))
	if !ok {
		t.Fatalf("parse failed for %q", formatTimeoutCursor(want))
	}
	if !got.At.Equal(want.At) || got.ID != want.ID {
		t.Fatalf("round trip = %+v, want %+v", got, want)
	}
	for _, bad := range []string{"", "no-colon", "x:1", "1:x", "1:2:3"} {
		if _, ok := parseTimeoutCursor(bad); ok {
			t.Fatalf("parseTimeoutCursor(%q) unexpectedly succeeded", bad)
		}
	}
}

func TestTimeoutCursorAfterUsesTimeBeforeID(t *testing.T) {
	t1 := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
	t2 := t1.Add(time.Minute)
	events := []db.TaskEvent{
		// A high-id task that timed out first must not hide the low-id task
		// that timed out later (the old id-only watermark skipped it).
		{NodeID: 900, TaskID: 900, OccurredAt: t1},
		{NodeID: 5, TaskID: 5, OccurredAt: t2},
		// Same timestamp as the low-id task: id breaks the tie.
		{NodeID: 7, TaskID: 7, OccurredAt: t2},
	}
	got := timeoutCursorAfter(events, db.TaskEventCursor{})
	if !got.At.Equal(t2) || got.ID != 7 {
		t.Fatalf("cursor=%+v, want (%v, 7)", got, t2)
	}
	// The current cursor is never rewound by older events.
	got = timeoutCursorAfter(events[:1], got)
	if !got.At.Equal(t2) || got.ID != 7 {
		t.Fatalf("cursor rewound to %+v", got)
	}
}

func TestTimeoutCursorNilDBFailsSafe(t *testing.T) {
	sc := &Scheduler{}
	before := time.Now().Add(-time.Second)
	cursor := sc.timeoutCursor()
	if cursor.At.Before(before) || cursor.ID != 0 {
		t.Fatalf("nil-db cursor=%+v, want ~now with id 0", cursor)
	}
}
