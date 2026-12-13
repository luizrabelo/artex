package server

import (
	"reflect"
	"testing"
)

// The claim key must be a pure function of (kind, trigger, event): determinism
// is what makes a crash-replayed watermark pass converge on the SAME claim.
func TestSchedClaimKeyDeterministic(t *testing.T) {
	a := schedClaimKey("finding", 7, 42)
	b := schedClaimKey("finding", 7, 42)
	if a != b {
		t.Fatalf("same inputs must yield same key: %q vs %q", a, b)
	}
	if a != "claim.finding.7.42" {
		t.Fatalf("unexpected key shape: %q", a)
	}
	if schedClaimKey("finding", 7, 43) == a || schedClaimKey("goal", 7, 42) == a || schedClaimKey("finding", 8, 42) == a {
		t.Fatal("distinct (kind, trigger, event) must yield distinct keys")
	}
}

func TestSchedClaimRoundTrip(t *testing.T) {
	want := schedClaim{
		Status:    schedClaimPending,
		UpdatedAt: "2026-12-12T00:00:00Z",
		Payload: schedClaimPayload{
			AgentKey: "agent-x", Title: "Finding trigger · task#3", Message: "body",
			TaskID: 3, Mergeable: true, TaskDesc: "desc", TaskGoal: "goal",
		},
	}
	got, ok := parseSchedClaim(marshalSchedClaim(want))
	if !ok {
		t.Fatal("claim must round-trip")
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("round trip mismatch:\n got %+v\nwant %+v", got, want)
	}
	if _, ok := parseSchedClaim("not json"); ok {
		t.Fatal("garbage must not parse")
	}
	if _, ok := parseSchedClaim(""); ok {
		t.Fatal("empty must not parse")
	}
}

// Merged runs must carry the claim keys of every folded item (deduplicated),
// so completing or discarding the merged run settles each original delivery.
func TestCollectIdemKeysAggregatesAndDedupes(t *testing.T) {
	items := []triggeredRun{
		{taskID: 5, idemKeys: []string{"claim.finding.1.10", "claim.goal.1.10"}},
		{taskID: 5, idemKeys: []string{"claim.finding.1.10", "claim.finding.1.11"}},
		{taskID: 6}, // unkeyed fire contributes nothing
	}
	got := collectIdemKeys(items)
	want := []string{"claim.finding.1.10", "claim.goal.1.10", "claim.finding.1.11"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("collectIdemKeys = %v, want %v", got, want)
	}
	if got := collectIdemKeys(nil); len(got) != 0 {
		t.Fatalf("empty input must yield no keys, got %v", got)
	}
}

func TestMergeRunsCarryIdemKeys(t *testing.T) {
	a := triggeredRun{agentKey: "ag", title: "t1", message: "m1", taskID: 5, mergeable: true, idemKeys: []string{"claim.finding.1.10"}}
	b := triggeredRun{agentKey: "ag", title: "t2", message: "m2", taskID: 5, mergeable: true, idemKeys: []string{"claim.finding.1.11"}}
	c := triggeredRun{agentKey: "ag", title: "t3", message: "m3", taskID: 9, mergeable: true, idemKeys: []string{"claim.timeout.1.9"}}

	mergedByTask := mergeTriggeredRuns([]triggeredRun{a, b})
	if want := []string{"claim.finding.1.10", "claim.finding.1.11"}; !reflect.DeepEqual(mergedByTask.idemKeys, want) {
		t.Fatalf("by-task merge keys = %v, want %v", mergedByTask.idemKeys, want)
	}

	mergedAll := mergeAllRuns([]triggeredRun{a, b, c})
	wantAll := []string{"claim.finding.1.10", "claim.finding.1.11", "claim.timeout.1.9"}
	if !reflect.DeepEqual(mergedAll.idemKeys, wantAll) {
		t.Fatalf("merge-all keys = %v, want %v", mergedAll.idemKeys, wantAll)
	}

	// Single-item merges return the item untouched (keys already aboard).
	single := mergeTriggeredRuns([]triggeredRun{a})
	if !reflect.DeepEqual(single.idemKeys, a.idemKeys) {
		t.Fatalf("single merge must preserve keys, got %v", single.idemKeys)
	}
}
