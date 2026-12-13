package sandbox

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	actool "github.com/luizrabelo/norma/tool"
)

// SandboxNote is appended to the Bash description in sandbox sessions so
// the model knows the execution model (and its differences from host Bash).
const SandboxNote = "\n\nSandbox: this Bash runs inside an isolated per-task Linux container (toolbox image) with your task directory mounted at /work; the host filesystem outside the task is not reachable. HTTP(S) goes through the recording proxy (target gate applies). Long-running commands: set run_in_background and poll its log file with Read — foreground timeouts kill the command (no auto-background in sandbox mode), and interactive-shell tools (shell_open etc.) are disabled; use script files for multi-step work."

const (
	defaultTimeoutMs = 120_000
	maxTimeoutMs     = 600_000
	maxOutputBytes   = 256 * 1024
)

// bashInput mirrors the SDK Bash tool's accepted fields.
type bashInput struct {
	Command         string `json:"command"`
	TimeoutMs       int    `json:"timeout_ms"`
	RunInBackground bool   `json:"run_in_background"`
}

// BashTool returns a CoreTool named "Bash" that executes in the per-key
// container with mountRoot bind-mounted at /work. It replaces the SDK's
// host Bash in sandbox sessions (server assembly); every failure to reach
// Docker surfaces as a tool error — never a silent host fallback.
func (b *Backend) BashTool(key, mountRoot string) actool.CoreTool {
	var bgCounter atomic.Int64
	return actool.Build(actool.Spec{
		Name:        "Bash",
		Description: "Executes a shell command in the sandbox container working directory and returns combined stdout and stderr." + SandboxNote,
		Prompt:      "Commands run through bash -lc inside the container: chain with && or ;, use pipes and heredocs. For anything beyond a one-liner, write a script file and run it. A timeout (default 120s, max 600s) applies; use run_in_background for longer work.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"command":           map[string]any{"type": "string", "description": "The shell command to execute."},
				"timeout_ms":        map[string]any{"type": "integer", "description": "Timeout in ms (default 120000, max 600000)."},
				"run_in_background": map[string]any{"type": "boolean", "description": "Run detached in the container and return immediately; poll the returned log file with Read to follow output and completion."},
			},
			"required": []any{"command"},
		},
		Concurrent: func(json.RawMessage) bool { return true },
		Run: func(ctx context.Context, input json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
			var in bashInput
			if err := json.Unmarshal(input, &in); err != nil {
				return actool.Errorf(fmt.Sprintf("Bash: invalid input: %v", err)), nil
			}
			if strings.TrimSpace(in.Command) == "" {
				return actool.Errorf("Bash: command is required"), nil
			}
			cwd, err := b.containerCwd(mountRoot, tc.WorkingDir)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			container, err := b.EnsureContainer(ctx, key, mountRoot)
			if err != nil {
				return actool.Errorf(fmt.Sprintf("Bash: sandbox unavailable (refusing host execution): %v", err)), nil
			}
			env := TranslateEnv(tc.Env, mountRoot)
			if in.RunInBackground {
				return b.runBackground(ctx, container, cwd, env, mountRoot, tc.WorkingDir, in.Command, &bgCounter)
			}
			timeoutMs := in.TimeoutMs
			if timeoutMs <= 0 {
				timeoutMs = defaultTimeoutMs
			}
			if timeoutMs > maxTimeoutMs {
				timeoutMs = maxTimeoutMs
			}
			runCtx, cancel := context.WithTimeout(ctx, time.Duration(timeoutMs)*time.Millisecond)
			defer cancel()
			// `timeout` inside the container bounds the command even if the
			// docker-exec client is killed with the context; exit 124 = timed out.
			secs := (timeoutMs + 999) / 1000
			argv := []string{"bash", "-lc", fmt.Sprintf("exec timeout -k 5 %ds bash -lc %s", secs, ShellQuote(in.Command))}
			res, err := b.ExecForeground(runCtx, container, cwd, env, argv...)
			if err != nil {
				return actool.Errorf(fmt.Sprintf("Bash: sandbox exec failed: %v (partial output: %s)", err, truncateTail(res.Output, 2000))), nil
			}
			out := truncateMiddle(res.Output, maxOutputBytes)
			switch {
			case res.ExitCode == 124:
				out += fmt.Sprintf("\n[command TIMED OUT after %ds and was killed; re-run with run_in_background for long jobs]", secs)
			case res.ExitCode != 0:
				out += fmt.Sprintf("\n[exit code %d]", res.ExitCode)
			}
			if out == "" {
				out = "(no output)"
			}
			return actool.Text(out), nil
		},
	})
}

// containerCwd maps a host working directory under mountRoot to its
// container path (/work/...). Directories outside the mount are rejected.
func (b *Backend) containerCwd(mountRoot, hostWD string) (string, error) {
	if hostWD == "" {
		return "/work", nil
	}
	rel, err := filepath.Rel(mountRoot, hostWD)
	if err != nil {
		return "", fmt.Errorf("Bash: cannot map working directory %s into the sandbox", hostWD)
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("Bash: working directory %s is outside the sandbox mount (%s)", hostWD, mountRoot)
	}
	if rel == "." {
		return "/work", nil
	}
	return "/work/" + filepath.ToSlash(rel), nil
}

// runBackground starts the command detached (own session, output to a log
// file on the shared mount) and returns the host log path for polling.
func (b *Backend) runBackground(ctx context.Context, container, cwd string, env []string, mountRoot, hostWD, command string, counter *atomic.Int64) (actool.Result, error) {
	bgDir := filepath.Join(hostWD, ".bg")
	if err := os.MkdirAll(bgDir, 0o755); err != nil {
		return actool.Errorf(fmt.Sprintf("Bash: cannot create background log dir: %v", err)), nil
	}
	n := counter.Add(1)
	logHost := filepath.Join(bgDir, fmt.Sprintf("bg-%d-%d.log", time.Now().Unix(), n))
	rel, err := filepath.Rel(mountRoot, logHost)
	if err != nil {
		return actool.Errorf("Bash: cannot map background log into the sandbox"), nil
	}
	logPath := "/work/" + filepath.ToSlash(rel)
	// Pre-create the log with its header, then APPEND from inside the
	// container so the header survives the job's own output.
	if err := os.WriteFile(logHost, []byte("# command: "+command+"\n"), 0o644); err != nil {
		return actool.Errorf(fmt.Sprintf("Bash: cannot create background log: %v", err)), nil
	}
	script := fmt.Sprintf("setsid bash -lc %s >>%s 2>&1 </dev/null & echo started", ShellQuote(command), ShellQuote(logPath))
	cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	res, err := b.ExecForeground(cctx, container, cwd, env, "bash", "-lc", script)
	if err != nil || res.ExitCode != 0 {
		return actool.Errorf(fmt.Sprintf("Bash: sandbox background start failed (exit %d): %v %s", res.ExitCode, err, truncateTail(res.Output, 500))), nil
	}
	return actool.Text(fmt.Sprintf("started in background in sandbox container %s; output log: %s\nPoll the log with the Read tool (or `cat` via Bash) to follow progress and detect completion — sandbox background jobs do not auto-notify.", container, logHost)), nil
}

func truncateMiddle(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	head := maxBytes / 2
	tail := maxBytes - head
	return s[:head] + "\n...[output truncated]...\n" + s[len(s)-tail:]
}

func truncateTail(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	return "..." + s[len(s)-maxBytes:]
}
