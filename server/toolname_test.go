package server

import "testing"

// The collision that motivates the guard: two different (server, tool)
// pairs concatenate to the same flat MCP name. First occurrence wins; the
// duplicate — whichever server it came from — is dropped.
func TestClaimToolNameCollision(t *testing.T) {
	seen := map[string]bool{}

	// server "a" tool "b__c" and server "a__b" tool "c" — same flat name.
	first := "mcp__" + "a" + "__" + "b__c"
	second := "mcp__" + "a__b" + "__" + "c"
	if first != second {
		t.Fatalf("fixture broken: %q != %q", first, second)
	}
	if !claimToolName(seen, first) {
		t.Fatal("first occurrence must win")
	}
	if claimToolName(seen, second) {
		t.Fatal("colliding duplicate must be refused")
	}
	if !claimToolName(seen, "mcp__a__other") {
		t.Fatal("distinct names must be accepted")
	}
	if claimToolName(seen, "mcp__a__other") {
		t.Fatal("exact duplicates must be refused")
	}
	if !claimToolName(seen, "Bash") {
		t.Fatal("unrelated tool names must be accepted")
	}
}
