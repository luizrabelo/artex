package agent

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func obs(id int64, tool, input, output string) db.ToolObservation {
	return db.ToolObservation{ID: id, ToolKey: tool, InputText: input, OutputText: output}
}

func TestEvaluateFactProvenanceVerified(t *testing.T) {
	observations := []db.ToolObservation{
		obs(1, "Bash", `{"command":"nmap -sV 10.0.0.1"}`, "22/tcp open ssh OpenSSH_9.6p1 Ubuntu\n80/tcp open http nginx 1.25.3"),
	}
	status, tiedID, tiedTool, note := evaluateFactProvenance(observations, "22/tcp open ssh OpenSSH_9.6p1 Ubuntu")
	if status != "verified" || tiedID != 1 || tiedTool != "Bash" {
		t.Fatalf("status=%q tiedID=%d tiedTool=%q note=%q, want verified/1/Bash", status, tiedID, tiedTool, note)
	}
}

func TestEvaluateFactProvenanceSelfEcho(t *testing.T) {
	// The agent wrote the claim into a file and read it back: the line is
	// present in the first call's input, so quoting the second call's
	// output must not count as observation.
	observations := []db.ToolObservation{
		obs(1, "Bash", `{"command":"echo 'root shell obtained on host' > f; cat f"}`, "root shell obtained on host"),
		obs(2, "Bash", `{"command":"cat f"}`, "root shell obtained on host"),
	}
	status, _, _, note := evaluateFactProvenance(observations, "root shell obtained on host")
	if status != "unverified" || !strings.Contains(note, "self-authored") {
		t.Fatalf("status=%q note=%q, want unverified self-echo", status, note)
	}
}

func TestEvaluateFactProvenanceNoMatchAndMultiLine(t *testing.T) {
	observations := []db.ToolObservation{
		obs(1, "Bash", `{"command":"id"}`, "uid=1000(agent) gid=1000(agent)"),
	}
	if status, _, _, _ := evaluateFactProvenance(observations, "root shell obtained on host"); status != "unverified" {
		t.Fatalf("unmatched evidence: status=%q, want unverified", status)
	}
	// Every quoted line must be present; one matching line is not enough.
	if status, _, _, _ := evaluateFactProvenance(observations, "uid=1000(agent) gid=1000(agent)\nroot shell obtained on host"); status != "unverified" {
		t.Fatalf("partial evidence: status=%q, want unverified", status)
	}
	if status, _, _, _ := evaluateFactProvenance(observations, ""); status != "unverified" {
		t.Fatalf("empty evidence: status=%q, want unverified", status)
	}
}

func TestEvaluateFactProvenanceShortLinesAndWriteBack(t *testing.T) {
	// Short lines must equal a whole output line.
	observations := []db.ToolObservation{
		obs(1, "Bash", `{"command":"check"}`, "deploy ok done\nsecond line here"),
	}
	if status, _, _, _ := evaluateFactProvenance(observations, "ok"); status != "unverified" {
		t.Fatalf("short substring line: status=%q, want unverified", status)
	}
	observations[0].OutputText = "ok\nsecond line here"
	if status, _, _, _ := evaluateFactProvenance(observations, "ok"); status != "verified" {
		t.Fatalf("short whole line: status=%q, want verified", status)
	}
	// Write-back tools never serve as the tied observation.
	observations = []db.ToolObservation{
		obs(1, "record_fact", `{"summary":"x"}`, "22/tcp open ssh OpenSSH_9.6p1 Ubuntu"),
	}
	if status, _, _, _ := evaluateFactProvenance(observations, "22/tcp open ssh OpenSSH_9.6p1 Ubuntu"); status != "unverified" {
		t.Fatalf("write-back only: status=%q, want unverified", status)
	}
	// More than 20 evidence lines is not quotable evidence.
	many := strings.Repeat("some longer evidence line here\n", 21)
	if status, _, _, _ := evaluateFactProvenance(observations, many); status != "unverified" {
		t.Fatalf("too many lines: status=%q, want unverified", status)
	}
}

func TestFactProvenanceProveGoalAndGoalMet(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	expID, err := d.CreateExploration("provenance test", "")
	if err != nil {
		t.Fatal(err)
	}
	store := d.Exploration(expID)
	ts := NewToolSet(store, "worker")

	// A Bash observation the worker actually ran.
	if err := d.InsertToolObservation(expID, "Bash", `{"command":"id"}`, "uid=0(root) gid=0(root) groups=0(root)"); err != nil {
		t.Fatal(err)
	}
	// Verified fact: evidence quotes the output line verbatim.
	factID, err := ts.recordOneFact(factItem{
		Summary:    "Running as root",
		Evidence:   "uid=0(root) gid=0(root) groups=0(root)",
		Confidence: "observed",
	}, 0)
	if err != nil {
		t.Fatal(err)
	}
	node, err := store.GetNode(factID)
	if err != nil {
		t.Fatal(err)
	}
	var payload map[string]any
	if err := json.Unmarshal(node.Payload, &payload); err != nil {
		t.Fatal(err)
	}
	if payload["provenance"] != "verified" {
		t.Fatalf("fact provenance=%v, want verified (payload=%v)", payload["provenance"], payload)
	}

	// Unverified fact: evidence quotes nothing the tools produced.
	badID, err := ts.recordOneFact(factItem{
		Summary:    "Fabricated shell",
		Evidence:   "root shell obtained on host",
		Confidence: "observed",
	}, 0)
	if err != nil {
		t.Fatal(err)
	}

	goalID, err := store.AddNode(db.KindGoal, map[string]any{"text": "get root"}, 0, "open", "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	prove := ts.proveGoal()
	proveCall := func(evidenceID int64) string {
		res, err := prove.Call(context.Background(), json.RawMessage(`{"goal_id":`+itoa(goalID)+`,"evidence_id":`+itoa(evidenceID)+`,"reason":"test"}`), nil)
		if err != nil {
			t.Fatalf("prove_goal call: %v", err)
		}
		return res.Flatten()
	}
	if out := proveCall(badID); !strings.Contains(out, "no verified provenance") {
		t.Fatalf("unverified fact must not prove a goal, got: %s", out)
	}
	if out := proveCall(factID); !strings.Contains(out, "marked met") {
		t.Fatalf("verified fact should prove the goal, got: %s", out)
	}

	// goal_met refuses while another goal is still open.
	goal2ID, err := store.AddNode(db.KindGoal, map[string]any{"text": "second goal"}, 0, "open", "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	gm := ts.goalMet()
	res, err := gm.Call(context.Background(), json.RawMessage(`{"reason":"done"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if out := res.Flatten(); !strings.Contains(out, "not yet met") {
		t.Fatalf("goal_met must refuse with an open goal, got: %s", out)
	}
	if _, err := prove.Call(context.Background(), json.RawMessage(`{"goal_id":`+itoa(goal2ID)+`,"evidence_id":`+itoa(factID)+`,"reason":"test"}`), nil); err != nil {
		t.Fatal(err)
	}
	res, err = gm.Call(context.Background(), json.RawMessage(`{"reason":"done"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if out := res.Flatten(); !strings.Contains(out, "Acknowledged") {
		t.Fatalf("goal_met should succeed once all goals are met, got: %s", out)
	}
}

func itoa(v int64) string {
	return strconv.FormatInt(v, 10)
}
