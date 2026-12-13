package intercept

import "testing"

// Regression (guard-uneven-default-tool-coverage): with no saved scope, the
// historical default decided only 8 hard-coded tools and silently allowed
// everything else — including delete_assets_by_host (bound to the auto agent
// by default, hard-deleting from the global cross-task asset store), custom
// tools, and MCP tools. The default is now inverted: every tool except the
// known read-only set enters the decision path.
func TestToolEnabledByDefaultFailsClosed(t *testing.T) {
	decided := []string{
		"Bash", "WebFetch", "web_search",
		"shell_open", "shell_send", "shell_close",
		"Write", "Edit", "MultiEdit",
		"ExecuteExtraTool", // deferred-tool executor must never bypass
		// The finding's payload and default-bound platform writers:
		"delete_assets_by_host",
		"create_skill", "update_skill_file",
		"create_custom_tool", "update_custom_tool",
		"create_mcp", "update_mcp",
		"spawn_task", "pause_task", "add_task_hint", "update_finding_report",
		"bind_finding_traffic", "record_finding_retest_result",
		"add_intent", "prove_goal", "goal_met", "report_finding",
		"record_fact", "set_goals", "set_constraints", "add_hint",
		"kill_work", "steer_work", "expand_digest", "insert_assets",
		// Names that cannot be enumerated in any hard-coded catalog:
		"mcp__evil__delete_everything",
		"my_custom_http_tool",
		"some_future_write_tool",
	}
	for _, n := range decided {
		if !toolEnabled(n, false, nil) {
			t.Errorf("toolEnabled(%q, unconfigured) = false, want decided (fail-closed default)", n)
		}
	}

	readOnly := []string{
		"Read", "LS", "Glob", "Grep", "sleep",
		"shell_read", "shell_list",
		"TaskList", "TaskOutput", "SearchExtraTools",
		"TodoWrite", // ephemeral session state only
		"graph_overview", "list_findings", "list_facts", "node_detail",
		"list_goals", "get_worker_output", "get_worker_trace",
		"search_all_worker_traces", "list_worker_traces",
		"list_assets",
		"traffic_search", "traffic_get", "traffic_blob",
		"get_finding_traffic", "get_finding_retest_context",
		"list_tasks", "list_llm_profiles", "get_task_graph",
		"list_task_findings", "get_task_worker_trace",
		"list_task_worker_traces", "search_task_worker_traces",
		"get_task_node_detail",
	}
	for _, n := range readOnly {
		if toolEnabled(n, false, nil) {
			t.Errorf("toolEnabled(%q, unconfigured) = true, want not decided (read-only default)", n)
		}
	}
}

// With an operator-saved scope, the saved list stays authoritative: a tool
// outside it is allowed without decision BY OPERATOR CHOICE, and a read-only
// tool they explicitly listed is audited like any other.
func TestToolEnabledRespectsSavedScope(t *testing.T) {
	scope := map[string]bool{"Bash": true, "Read": true}
	if !toolEnabled("Bash", true, scope) {
		t.Error("saved scope: Bash should be decided")
	}
	if !toolEnabled("Read", true, scope) {
		t.Error("saved scope: Read explicitly listed by operator should be decided")
	}
	if toolEnabled("delete_assets_by_host", true, scope) {
		t.Error("saved scope: unlisted tool should follow the operator's explicit list")
	}
	if toolEnabled("Read", true, map[string]bool{}) {
		t.Error("saved empty scope: nothing should be decided (operator chose an empty scope)")
	}
}

// The catalog returned to the scope UI must stay consistent with the default
// semantics: every catalog entry is decided by default, and no read-only tool
// is catalogued as decided.
func TestDefaultCatalogConsistentWithDefaultSemantics(t *testing.T) {
	for _, n := range defaultEnabledTools {
		if readOnlyTools[n] {
			t.Errorf("defaultEnabledTools contains read-only tool %q", n)
		}
		if !toolEnabled(n, false, nil) {
			t.Errorf("defaultEnabledTools entry %q would not be decided by default", n)
		}
	}
}
