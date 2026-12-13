package server

// Sandbox wiring: the process-wide sandbox backend chosen at startup
// (ARTEX_SANDBOX; see the sandbox package). When set, tool assembly
// replaces the SDK's host Bash with the container-backed Bash for
// task/session runs and withholds the host shell-session tools (they
// would spawn host PTYs outside the sandbox). Stdio MCP servers — host
// processes by definition — are refused while a sandbox backend is
// active (connectMCP gate in mcpdiscover.go).

import (
	"path/filepath"
	"strconv"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/sandbox"
)

// activeSandbox is set once by NewManager (nil in local mode). Tool
// assembly (agent.ToolResolve) and MCP discovery read it process-wide;
// the server runs a single Manager per process.
var activeSandbox *sandbox.Backend

// sandboxActive reports whether sandbox execution is in effect.
func sandboxActive() bool { return activeSandbox != nil }

// shellSessionTools are the SDK host-PTY tools withheld in sandbox mode.
var shellSessionTools = map[string]bool{
	"shell_open": true, "shell_send": true, "shell_read": true,
	"shell_close": true, "shell_list": true,
}

// sandboxBashForRun builds the container-backed Bash for a run, or nil when
// the run has no mountable root (no task and no chat session — e.g. the
// goals decomposer, which runs tool-less capture paths anyway).
func sandboxBashForRun(runInfo agent.RunInfo) (key, mountRoot string, ok bool) {
	if activeSandbox == nil {
		return "", "", false
	}
	base := activeSandbox.Dir
	switch {
	case runInfo.TaskID > 0:
		id := strconv.FormatInt(runInfo.TaskID, 10)
		return "task-" + id, filepath.Join(base, "tasks", id), true
	case runInfo.SessionID != "":
		return "session-" + runInfo.SessionID, filepath.Join(base, "sessions", runInfo.SessionID), true
	default:
		return "", "", false
	}
}
