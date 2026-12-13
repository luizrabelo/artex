package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	actool "github.com/luizrabelo/norma/tool"
)

func fakeFileTool(name string) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: name, Description: "fake",
		Run: func(_ context.Context, _ json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			return actool.Text("ok"), nil
		},
	})
}

func callConfined(t *testing.T, tools []actool.CoreTool, name, input string, tc *actool.ToolContext) actool.Result {
	t.Helper()
	for _, tool := range tools {
		if tool.Name() == name {
			res, err := tool.Call(context.Background(), json.RawMessage(input), tc)
			if err != nil {
				t.Fatalf("%s call error: %v", name, err)
			}
			return res
		}
	}
	t.Fatalf("tool %s not found", name)
	return actool.Result{}
}

func TestEnsureTaskTmpDirAndEnv(t *testing.T) {
	root := t.TempDir()
	dir := EnsureTaskTmpDir(root)
	if dir != filepath.Join(root, ".tmp") {
		t.Fatalf("tmp dir = %q", dir)
	}
	if st, err := os.Stat(dir); err != nil || !st.IsDir() {
		t.Fatalf("tmp dir not created: %v", err)
	}
	env := TmpEnvVars(dir)
	want := []string{"TMPDIR=" + dir, "TEMP=" + dir, "TMP=" + dir, "ARTEX_TMPDIR=" + dir}
	if strings.Join(env, "|") != strings.Join(want, "|") {
		t.Fatalf("env = %v, want %v", env, want)
	}
	if got := TmpEnvVars(""); got != nil {
		t.Fatalf("empty dir env = %v, want nil", got)
	}
	if got := EnsureTaskTmpDir(""); got != "" {
		t.Fatalf("empty root dir = %q, want \"\"", got)
	}
}

func TestTaskRootOf(t *testing.T) {
	base := filepath.Join("w", "tasks", "42")
	cases := map[string]string{
		base:                                 base,
		filepath.Join(base, "i7"):            base,
		filepath.Join(base, "i7", "deep"):    base,
		filepath.Join("w", "sessions", "s1"): "",
		filepath.Join("elsewhere", "tasksx"): "",
		"tasks":                              "",
	}
	for in, want := range cases {
		if got := TaskRootOf(in); got != want {
			t.Errorf("TaskRootOf(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestTmpEnvForWorkDir(t *testing.T) {
	base := t.TempDir()
	runDir := filepath.Join(base, "tasks", "9", "i3")
	if err := os.MkdirAll(runDir, 0o755); err != nil {
		t.Fatal(err)
	}
	env := TmpEnvForWorkDir(runDir)
	if len(env) != 4 || !strings.HasPrefix(env[0], "TMPDIR=") {
		t.Fatalf("env = %v", env)
	}
	tmp := filepath.Join(base, "tasks", "9", ".tmp")
	if st, err := os.Stat(tmp); err != nil || !st.IsDir() {
		t.Fatalf("task tmp dir not created: %v", err)
	}
	if env := TmpEnvForWorkDir(filepath.Join(base, "sessions", "s1")); env != nil {
		t.Fatalf("non-task env = %v, want nil", env)
	}
}

func TestConfinedFileToolsRejectEscape(t *testing.T) {
	root := t.TempDir()
	workDir := filepath.Join(root, "i7")
	if err := os.MkdirAll(workDir, 0o755); err != nil {
		t.Fatal(err)
	}
	tools := ConfineFileTools([]actool.CoreTool{
		fakeFileTool("Read"), fakeFileTool("Write"), fakeFileTool("Edit"),
		fakeFileTool("LS"), fakeFileTool("Grep"), fakeFileTool("Glob"),
		fakeFileTool("Bash"),
	}, root)
	tc := &actool.ToolContext{WorkingDir: workDir}

	inside := map[string]string{
		"Read":  `{"file_path":"notes/a.txt"}`,
		"Write": `{"file_path":"` + filepath.ToSlash(filepath.Join(root, "out.txt")) + `"}`,
		"Edit":  `{"file_path":"../i7/x.txt"}`,
		"LS":    `{}`,
		"Grep":  `{"path":"sub"}`,
		"Glob":  `{"pattern":"src/**/*.go","path":"sub"}`,
		"Bash":  `{"command":"cat /etc/passwd"}`,
	}
	for name, in := range inside {
		if res := callConfined(t, tools, name, in, tc); res.IsError {
			t.Errorf("%s inside call rejected: %s", name, in)
		}
	}

	outsideDir := t.TempDir()
	outside := map[string]string{
		"Read":  `{"file_path":"../../escape.txt"}`,
		"Write": `{"file_path":"` + filepath.ToSlash(filepath.Join(outsideDir, "x.txt")) + `"}`,
		"Edit":  `{"file_path":"../../../etc/passwd"}`,
		"LS":    `{"path":"../.."}`,
		"Grep":  `{"path":"` + filepath.ToSlash(outsideDir) + `"}`,
		"Glob":  `{"pattern":"../*.txt"}`,
	}
	for name, in := range outside {
		if res := callConfined(t, tools, name, in, tc); !res.IsError {
			t.Errorf("%s escaping call %s was allowed", name, in)
		}
	}
}

func TestConfinedSymlinkEscape(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	link := filepath.Join(root, "link")
	if err := os.Symlink(outside, link); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	tools := ConfineFileTools([]actool.CoreTool{fakeFileTool("Read")}, root)
	tc := &actool.ToolContext{WorkingDir: root}
	res := callConfined(t, tools, "Read", `{"file_path":"link/secret.txt"}`, tc)
	if !res.IsError {
		t.Fatal("symlink escape through file tools was allowed")
	}
}

func TestConfineFileToolsNoRootIsNoop(t *testing.T) {
	tools := []actool.CoreTool{fakeFileTool("Read")}
	if got := ConfineFileTools(tools, ""); len(got) != 1 || got[0].Name() != "Read" {
		t.Fatalf("noop confinement changed tools: %v", got)
	}
}
