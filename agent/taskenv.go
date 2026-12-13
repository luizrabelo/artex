package agent

// Per-task temporary directory and file-tool confinement.
//
// Task-bound sessions (worker, planner, main agent) run with a dedicated
// temp dir under the task root (<workDir>/tasks/<taskID>/.tmp) instead of the
// shared process temp dir, so concurrent tasks — and the operator's own
// files — cannot collide or be read through predictable temp paths. The
// directory is handed to subprocesses through TMPDIR/TEMP/TMP (and
// ARTEX_TMPDIR for tools that look for it) via the session BashEnv, which
// the SDK also exposes to custom script tools as ToolContext.Env.
//
// The built-in file tools (Read/Write/Edit/Glob/Grep/LS) resolve paths
// against the session working directory without any boundary check, so a
// task-bound session is wrapped with confinedTool: any path argument that
// resolves outside the task root (lexically, or through a symlink) is
// rejected before the tool runs. Bash itself is intentionally not confined
// here — that is the sandbox item's job; this guard covers the structured
// file tools that otherwise offer a quiet escape from the task tree.

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	actool "github.com/luizrabelo/norma/tool"
)

// EnsureTaskTmpDir creates (mode 0700) and returns <root>/.tmp, or "" when
// the directory cannot be created (callers then leave the temp env unset).
func EnsureTaskTmpDir(root string) string {
	if root == "" {
		return ""
	}
	dir := filepath.Join(root, ".tmp")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return ""
	}
	_ = os.Chmod(dir, 0o700) // tighten a pre-existing dir created by older runs
	return dir
}

// TmpEnvVars renders the temp-dir environment entries for dir.
func TmpEnvVars(dir string) []string {
	if dir == "" {
		return nil
	}
	return []string{
		"TMPDIR=" + dir,
		"TEMP=" + dir,
		"TMP=" + dir,
		"ARTEX_TMPDIR=" + dir,
	}
}

// TaskRootOf derives the task root (<base>/tasks/<taskID>) from any work
// directory inside it, returning "" when dir is not under a tasks tree.
func TaskRootOf(wd string) string {
	dir := filepath.Clean(wd)
	for {
		parent := filepath.Dir(dir)
		if filepath.Base(parent) == "tasks" && dir != parent {
			return dir
		}
		if parent == dir {
			return ""
		}
		dir = parent
	}
}

// TmpEnvForWorkDir derives the task root from a session working directory,
// ensures its .tmp dir, and returns the temp env entries (nil when the
// session is not task-bound). Used by server-side tool processes that only
// see the session working directory.
func TmpEnvForWorkDir(wd string) []string {
	root := TaskRootOf(wd)
	if root == "" {
		return nil
	}
	return TmpEnvVars(EnsureTaskTmpDir(root))
}

// fileToolPathField maps a built-in file tool to the input field carrying
// the path it operates on. Glob additionally carries a "pattern" that must
// not traverse upward.
var fileToolPathField = map[string]string{
	"Read":  "file_path",
	"Write": "file_path",
	"Edit":  "file_path",
	"LS":    "path",
	"Grep":  "path",
	"Glob":  "path",
}

// confinedTool rejects file-tool calls whose path escapes the task root.
type confinedTool struct {
	actool.CoreTool
	root string // absolute, cleaned task root
}

func (t *confinedTool) Call(ctx context.Context, input json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	if bad := confinedViolation(t.root, tc.WorkingDir, t.CoreTool.Name(), input); bad != "" {
		return actool.Errorf(fmt.Sprintf("path %s is outside the task workspace (%s); file tools are confined to the task directory — use a path inside it, or Bash with an explicit operator-approved location", bad, t.root)), nil
	}
	return t.CoreTool.Call(ctx, input, tc)
}

// ConfineFileTools wraps the built-in file tools in tools so their path
// arguments cannot escape root. Non-file tools pass through untouched; a
// root of "" is a no-op.
func ConfineFileTools(tools []actool.CoreTool, root string) []actool.CoreTool {
	if root == "" {
		return tools
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		return tools
	}
	abs = filepath.Clean(abs)
	out := make([]actool.CoreTool, len(tools))
	for i, t := range tools {
		if _, ok := fileToolPathField[t.Name()]; ok {
			out[i] = &confinedTool{CoreTool: t, root: abs}
		} else {
			out[i] = t
		}
	}
	return out
}

// confinedViolation returns the offending path when the call's path
// argument escapes root, or "" when the call is confined (or carries no
// path argument to check).
func confinedViolation(root, workDir, toolName string, input json.RawMessage) string {
	field, ok := fileToolPathField[toolName]
	if !ok {
		return ""
	}
	var args map[string]json.RawMessage
	if json.Unmarshal(input, &args) != nil {
		return ""
	}
	get := func(key string) string {
		raw, ok := args[key]
		if !ok {
			return ""
		}
		var s string
		_ = json.Unmarshal(raw, &s)
		return s
	}
	if p := get(field); p != "" && !pathWithinRoot(root, workDir, p) {
		return strconvQuote(p)
	}
	if toolName == "Glob" {
		if pat := get("pattern"); pat != "" && globEscapes(pat) {
			return strconvQuote(pat)
		}
	}
	return ""
}

func strconvQuote(s string) string { return "\"" + s + "\"" }

// globEscapes reports whether a glob pattern traverses above its base via
// a ".." segment (forward-slash separated, as glob patterns are written).
func globEscapes(pattern string) bool {
	for _, seg := range strings.Split(pattern, "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}

// pathWithinRoot reports whether p (absolute, or relative to workDir)
// stays inside root, following symlinks on the nearest existing ancestor
// so a link inside the task cannot smuggle reads/writes outside it.
func pathWithinRoot(root, workDir, p string) bool {
	abs := p
	if !filepath.IsAbs(abs) {
		abs = filepath.Join(workDir, abs)
	}
	abs = filepath.Clean(abs)
	if !withinDir(root, abs) {
		return false
	}
	// Symlink check: resolve the nearest existing ancestor and confirm it
	// still lands inside the (resolved) root. The remainder of the path is
	// lexical-only (already Cleaned, no ".."), so it cannot climb out.
	existing := abs
	for {
		if _, err := os.Lstat(existing); err == nil {
			break
		}
		parent := filepath.Dir(existing)
		if parent == existing {
			return true
		}
		existing = parent
	}
	real, err := filepath.EvalSymlinks(existing)
	if err != nil {
		return true // lexical check passed; nothing resolvable to escape through
	}
	rootReal := root
	if r, err := filepath.EvalSymlinks(root); err == nil {
		rootReal = r
	}
	return withinDir(rootReal, real)
}

func withinDir(dir, p string) bool {
	dir = filepath.Clean(dir)
	p = filepath.Clean(p)
	if p == dir {
		return true
	}
	rel, err := filepath.Rel(dir, p)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}
