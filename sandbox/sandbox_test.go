package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	actool "github.com/luizrabelo/norma/tool"
)

type fakeRunner struct {
	fn    func(args []string) (string, int, error)
	calls [][]string
}

func (f *fakeRunner) Run(_ context.Context, args ...string) (string, int, error) {
	f.calls = append(f.calls, append([]string{}, args...))
	return f.fn(args)
}

func (f *fakeRunner) saw(prefix ...string) []string {
	for _, c := range f.calls {
		ok := len(c) >= len(prefix)
		for i := range prefix {
			if ok && c[i] != prefix[i] {
				ok = false
			}
		}
		if ok {
			return c
		}
	}
	return nil
}

// scriptBackend returns a Backend whose fake docker reports: container
// missing → image present → run ok → exec yields execOut/execCode/execErr.
func scriptBackend(t *testing.T, execOut string, execCode int, execErr error) (*Backend, *fakeRunner) {
	t.Helper()
	fr := &fakeRunner{fn: func(args []string) (string, int, error) {
		switch args[0] {
		case "inspect":
			return "", 1, nil // container missing
		case "image":
			return "[]", 0, nil // image present
		case "run":
			return "containerid\n", 0, nil
		case "exec":
			return execOut, execCode, execErr
		}
		return "", 0, nil
	}}
	b := NewBackend(t.TempDir(), "")
	b.Runner = fr
	return b, fr
}

func callBash(t *testing.T, tool actool.CoreTool, in bashInput, tc *actool.ToolContext) actool.Result {
	t.Helper()
	raw, _ := json.Marshal(in)
	res, err := tool.Call(context.Background(), raw, tc)
	if err != nil {
		t.Fatalf("Bash call error: %v", err)
	}
	return res
}

func TestModeFromEnv(t *testing.T) {
	for _, tc := range []struct {
		val  string
		want string
	}{
		{"", ModeRequired},
		{"required", ModeRequired},
		{"LOCAL", ModeLocal},
		{" docker ", ModeDocker},
	} {
		t.Setenv("ARTEX_SANDBOX", tc.val)
		got, err := ModeFromEnv()
		if err != nil || got != tc.want {
			t.Errorf("ARTEX_SANDBOX=%q -> %q, %v; want %q", tc.val, got, err, tc.want)
		}
	}
	t.Setenv("ARTEX_SANDBOX", "yolo")
	if _, err := ModeFromEnv(); err == nil {
		t.Error("invalid mode accepted")
	}
}

func TestTranslateEnv(t *testing.T) {
	mount := filepath.Join("host", "tasks", "7")
	env := []string{
		"DOCKER_HOST=tcp://127.0.0.1:2375",
		"docker_config=/x",
		"TMPDIR=" + filepath.Join(mount, ".tmp"),
		"HTTP_PROXY=http://127.0.0.1:8788",
		"https_proxy=http://localhost:8788",
		"SSL_CERT_FILE=/host/traffic/_ca/ca.pem",
		"PATH=/usr/bin",
	}
	got := TranslateEnv(env, mount)
	joined := strings.Join(got, "\n")
	if strings.Contains(joined, "DOCKER_HOST") || strings.Contains(joined, "docker_config") {
		t.Errorf("DOCKER_* keys leaked into container env: %v", got)
	}
	wantTmp := "TMPDIR=" + filepath.ToSlash(filepath.Join("/work", ".tmp"))
	if !strings.Contains(joined, wantTmp) {
		t.Errorf("TMPDIR not translated: %v (want %s)", got, wantTmp)
	}
	if !strings.Contains(joined, "HTTP_PROXY=http://host.docker.internal:8788") {
		t.Errorf("HTTP_PROXY loopback not swapped: %v", got)
	}
	if !strings.Contains(joined, "https_proxy=http://host.docker.internal:8788") {
		t.Errorf("https_proxy loopback not swapped: %v", got)
	}
	if !strings.Contains(joined, "SSL_CERT_FILE=/host/traffic/_ca/ca.pem") {
		t.Errorf("CA path should pass through (mounted at same path): %v", got)
	}
}

func TestContainerRunArgsHardening(t *testing.T) {
	b := NewBackend(t.TempDir(), "/host/traffic/_ca")
	args := b.ContainerRunArgs("task-7", "/host/tasks/7")
	joined := strings.Join(args, " ")
	for _, want := range []string{
		"--name artex-sb-task-7", "artex.sandbox=1", "artex.key=task-7",
		"no-new-privileges:true", "/host/tasks/7:/work",
		"/host/traffic/_ca:/host/traffic/_ca:ro", "sleep infinity",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("run args missing %q: %s", want, joined)
		}
	}
	for _, never := range []string{"docker.sock", "--privileged", "--network host", "-v /var/run"} {
		if strings.Contains(joined, never) {
			t.Errorf("run args must never contain %q: %s", never, joined)
		}
	}
}

func TestBashToolForeground(t *testing.T) {
	mount := t.TempDir()
	b, fr := scriptBackend(t, "hello from container", 0, nil)
	tool := b.BashTool("task-7", mount)
	tc := &actool.ToolContext{
		WorkingDir: filepath.Join(mount, "sub"),
		Env:        []string{"HTTP_PROXY=http://127.0.0.1:9999", "DOCKER_HOST=tcp://x"},
	}
	res := callBash(t, tool, bashInput{Command: "echo hello"}, tc)
	if res.IsError {
		t.Fatalf("foreground call failed: %s", res.Flatten())
	}
	if !strings.Contains(res.Flatten(), "hello from container") {
		t.Fatalf("output lost: %s", res.Flatten())
	}
	execCall := fr.saw("exec")
	if execCall == nil {
		t.Fatalf("docker exec never invoked; calls=%v", fr.calls)
	}
	joined := strings.Join(execCall, " ")
	if !strings.Contains(joined, "-w /work/sub") {
		t.Errorf("cwd not mapped under /work: %s", joined)
	}
	if strings.Contains(joined, "127.0.0.1") || strings.Contains(joined, "DOCKER_HOST") {
		t.Errorf("exec env leaked host loopback/docker keys: %s", joined)
	}
	if !strings.Contains(joined, "host.docker.internal:9999") {
		t.Errorf("proxy host not swapped: %s", joined)
	}
	if !strings.Contains(joined, "timeout -k 5 120s") {
		t.Errorf("inner timeout wrapper missing: %s", joined)
	}
}

func TestBashToolExitCodeAndTimeout(t *testing.T) {
	mount := t.TempDir()
	tc := &actool.ToolContext{WorkingDir: mount}

	b, _ := scriptBackend(t, "boom output", 3, nil)
	res := callBash(t, b.BashTool("task-7", mount), bashInput{Command: "false"}, tc)
	if res.IsError {
		t.Fatalf("non-zero exit must not be a tool error: %s", res.Flatten())
	}
	if !strings.Contains(res.Flatten(), "[exit code 3]") {
		t.Fatalf("exit code not reported: %s", res.Flatten())
	}

	b, _ = scriptBackend(t, "partial", 124, nil)
	res = callBash(t, b.BashTool("task-7", mount), bashInput{Command: "sleep 999", TimeoutMs: 1000}, tc)
	if !strings.Contains(res.Flatten(), "TIMED OUT") {
		t.Fatalf("timeout not reported: %s", res.Flatten())
	}
}

func TestBashToolInfraFailureIsToolError(t *testing.T) {
	mount := t.TempDir()
	b, _ := scriptBackend(t, "", -1, errors.New("daemon unreachable"))
	res := callBash(t, b.BashTool("task-7", mount), bashInput{Command: "echo x"}, &actool.ToolContext{WorkingDir: mount})
	if !res.IsError {
		t.Fatalf("infra failure must be a tool error (fail-closed), got success: %s", res.Flatten())
	}
}

func TestBashToolRejectsOutsideWorkingDir(t *testing.T) {
	mount := t.TempDir()
	b, fr := scriptBackend(t, "x", 0, nil)
	tool := b.BashTool("task-7", mount)
	res := callBash(t, tool, bashInput{Command: "echo x"}, &actool.ToolContext{WorkingDir: filepath.Dir(mount)})
	if !res.IsError {
		t.Fatalf("outside-mount working dir accepted: %s", res.Flatten())
	}
	if fr.saw("exec") != nil {
		t.Fatal("docker exec was invoked for an outside-mount working directory")
	}
	// Empty command is rejected before any docker call.
	fr.calls = nil
	res = callBash(t, tool, bashInput{Command: "  "}, &actool.ToolContext{WorkingDir: mount})
	if !res.IsError || len(fr.calls) != 0 {
		t.Fatalf("empty command: isError=%v calls=%v", res.IsError, fr.calls)
	}
}

func TestBashToolBackground(t *testing.T) {
	mount := t.TempDir()
	b, fr := scriptBackend(t, "started", 0, nil)
	tool := b.BashTool("task-7", mount)
	wd := filepath.Join(mount, "i3")
	if err := os.MkdirAll(wd, 0o755); err != nil {
		t.Fatal(err)
	}
	res := callBash(t, tool, bashInput{Command: "sleep 5; echo done", RunInBackground: true}, &actool.ToolContext{WorkingDir: wd})
	if res.IsError {
		t.Fatalf("background start failed: %s", res.Flatten())
	}
	flat := res.Flatten()
	logPath := filepath.Join(wd, ".bg")
	dirEntries, err := os.ReadDir(logPath)
	if err != nil || len(dirEntries) != 1 {
		t.Fatalf("bg log not created under .bg: %v %v", dirEntries, err)
	}
	logName := dirEntries[0].Name()
	if !strings.Contains(flat, filepath.Join(logPath, logName)) {
		t.Fatalf("result does not name the host log path: %s", flat)
	}
	headBytes, err := os.ReadFile(filepath.Join(logPath, logName))
	head := string(headBytes)
	if err != nil || !strings.Contains(head, "sleep 5") {
		t.Fatalf("log header missing: %q %v", head, err)
	}
	execCall := fr.saw("exec")
	if execCall == nil || !strings.Contains(strings.Join(execCall, " "), "setsid") {
		t.Fatalf("background exec does not detach via setsid: %v", fr.calls)
	}
}

func TestSandboxDockerIntegration(t *testing.T) {
	b := NewBackend(t.TempDir(), "")
	ctx := context.Background()
	pctx, cancel := ProbeContext(ctx)
	defer cancel()
	if !b.Available(pctx) {
		t.Skip("docker daemon unavailable — skipping sandbox integration test")
	}
	mount := t.TempDir()
	tool := b.BashTool("test-integ", mount)
	t.Cleanup(func() { _ = b.RemoveContainer(context.Background(), "test-integ") })
	res := callBash(t, tool, bashInput{Command: "echo integ-ok; pwd"}, &actool.ToolContext{WorkingDir: mount})
	if res.IsError {
		t.Fatalf("sandbox integration exec failed: %s", res.Flatten())
	}
	if !strings.Contains(res.Flatten(), "integ-ok") {
		t.Fatalf("unexpected output: %s", res.Flatten())
	}
}
