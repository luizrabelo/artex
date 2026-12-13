package server

// MCP tool identity is the flat concatenated name "mcp__<server>__<tool>"
// with no escaping (mcphttp.ToolName; the SDK's stdio transport uses the
// same scheme). That encoding is NOT injective: server "a" tool "b__c" and
// server "a__b" tool "c" both produce "mcp__a__b__c". Tool identity is then
// used as a bare string everywhere — the unlock set, per-skill serverTools,
// and ToolResolve's by-name lookup — so a colliding pair lets a skill-gated
// (locked) tool ride on its global homonym's unlocked name, and makes
// dispatch ambiguous even between two globals.
//
// Full injective naming is out of reach here (the stdio scheme lives in the
// external SDK), so assembly fails closed instead: the first occurrence of
// each full tool name wins and later duplicates are dropped with a log at
// both assembly points (ToolAugment's MCP connection loop and ToolResolve).
// Dropping can only cost availability (a shadowed legitimate tool), never
// unlock a gated one: a dropped gated duplicate never reaches the tool
// list, serverTools, or the unlock set under its colliding name.

// claimToolName records name in seen and reports whether this is its first
// occurrence. Callers drop (and log) the tool when it returns false.
func claimToolName(seen map[string]bool, name string) bool {
	if seen[name] {
		return false
	}
	seen[name] = true
	return true
}
