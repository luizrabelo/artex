// Package sandbox runs agent shell commands inside per-task Docker
// containers instead of on the host.
//
// Design (the server is the only process that ever talks to the Docker
// daemon — containers never see the socket, DOCKER_HOST, or any daemon
// credential):
//   - One long-lived container per task (or chat session), labeled
//     artex.sandbox=1 / artex.key=<key>, with the task's host directory
//     bind-mounted at /work and the traffic CA directory bind-mounted
//     read-only at its host path (so SSL_CERT_FILE keeps working).
//   - Commands run via `docker exec ... bash -lc <command>` with the
//     session environment translated into container terms (host paths
//     under the mount become /work paths; loopback proxy addresses become
//     host.docker.internal; DOCKER_* keys are stripped).
//   - Egress still flows through the recording proxy (HTTP(S)_PROXY env),
//     so the target gate (egress package) authorizes destinations before
//     dialing, exactly as on the host.
//   - Fail-closed: when sandbox mode is on, any Docker failure surfaces as
//     a tool error — commands are NEVER executed on the host as a fallback.
//
// Modes (ARTEX_SANDBOX): "local" (host execution via the SDK Bash tool,
// explicit opt-out with a startup warning), "docker" and "required"
// (default; identical fail-closed semantics — startup refuses to run
// without a reachable Docker daemon).
package sandbox

import (
	"bytes"
	"context"
	_ "embed"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

//go:embed Dockerfile
var dockerfile []byte

// Mode env values.
const (
	ModeLocal    = "local"
	ModeDocker   = "docker"
	ModeRequired = "required"
)

// ModeFromEnv resolves ARTEX_SANDBOX. Unset/empty defaults to required.
func ModeFromEnv() (string, error) {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("ARTEX_SANDBOX"))) {
	case "", ModeRequired:
		return ModeRequired, nil
	case ModeLocal:
		return ModeLocal, nil
	case ModeDocker:
		return ModeDocker, nil
	default:
		return "", fmt.Errorf("ARTEX_SANDBOX must be local, docker or required (got %q)", os.Getenv("ARTEX_SANDBOX"))
	}
}

// DefaultImage is used unless ARTEX_SANDBOX_IMAGE overrides it.
const DefaultImage = "artex-sandbox:latest"

// ImageFromEnv resolves the sandbox image reference.
func ImageFromEnv() string {
	if v := strings.TrimSpace(os.Getenv("ARTEX_SANDBOX_IMAGE")); v != "" {
		return v
	}
	return DefaultImage
}

// Runner executes the docker CLI. It is an interface so tests can script
// argv/response pairs without a daemon. A non-nil error means the CLI
// itself failed (missing binary, daemon unreachable, context cancelled);
// a non-zero exit code is reported separately so command failures are not
// confused with infrastructure failures.
type Runner interface {
	Run(ctx context.Context, args ...string) (stdout string, exitCode int, err error)
}

// execRunner is the production Runner (docker CLI on PATH).
type execRunner struct{ bin string }

func (r execRunner) Run(ctx context.Context, args ...string) (string, int, error) {
	bin := r.bin
	if bin == "" {
		bin = "docker"
	}
	cmd := exec.CommandContext(ctx, bin, args...)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	err := cmd.Run()
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return out.String(), ee.ExitCode(), nil
		}
		return out.String(), -1, err
	}
	return out.String(), 0, nil
}

// Backend owns sandbox state for one server process.
type Backend struct {
	// Dir is the server data dir (mount roots derive from it server-side;
	// kept here for image staging and diagnostics).
	Dir string
	// Image is the toolbox image reference.
	Image string
	// CADir, when set, is bind-mounted read-only at the same absolute path
	// inside containers (traffic MITM CA).
	CADir string
	// DockerBin is the docker CLI path/name (default "docker").
	DockerBin string

	Runner Runner // nil → execRunner
}

// NewBackend builds a Backend for data dir with the env-resolved image.
func NewBackend(dir, caDir string) *Backend {
	return &Backend{Dir: dir, Image: ImageFromEnv(), CADir: caDir}
}

func (b *Backend) runner() Runner {
	if b.Runner != nil {
		return b.Runner
	}
	return execRunner{bin: b.DockerBin}
}

// Available reports whether the docker CLI can reach a daemon.
func (b *Backend) Available(ctx context.Context) bool {
	out, code, err := b.runner().Run(ctx, "version", "--format", "{{.Server.Version}}")
	return err == nil && code == 0 && strings.TrimSpace(out) != ""
}

// EnsureImage builds the toolbox image from the embedded Dockerfile when
// it is absent. Safe to call repeatedly and concurrently.
func (b *Backend) EnsureImage(ctx context.Context) error {
	if _, code, err := b.runner().Run(ctx, "image", "inspect", b.Image); err == nil && code == 0 {
		return nil
	}
	tmp, err := os.MkdirTemp("", "artex-sandbox-build-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	if err := os.WriteFile(filepath.Join(tmp, "Dockerfile"), dockerfile, 0o644); err != nil {
		return err
	}
	out, _, err := b.runner().Run(ctx, "build", "-t", b.Image, "-f", filepath.Join(tmp, "Dockerfile"), tmp)
	if err != nil {
		return fmt.Errorf("build sandbox image %s: %w: %s", b.Image, err, strings.TrimSpace(lastLines(out, 3)))
	}
	return nil
}

func lastLines(s string, n int) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}

// ContainerName is the deterministic per-key container name.
func ContainerName(key string) string { return "artex-sb-" + key }

// ContainerRunArgs builds the `docker run` argv for a fresh container.
func (b *Backend) ContainerRunArgs(key, mountRoot string) []string {
	name := ContainerName(key)
	args := []string{
		"run", "-d",
		"--name", name,
		"--label", "artex.sandbox=1",
		"--label", "artex.key=" + key,
		"--security-opt", "no-new-privileges:true",
		"--pids-limit", "512",
		"--add-host", "host.docker.internal:host-gateway",
		"-v", mountRoot + ":/work",
	}
	if b.CADir != "" {
		args = append(args, "-v", b.CADir+":"+b.CADir+":ro")
	}
	if uid, gid := os.Getuid(), os.Getgid(); uid > 0 && gid > 0 {
		args = append(args, "--user", fmt.Sprintf("%d:%d", uid, gid))
	}
	args = append(args, b.Image, "sleep", "infinity")
	return args
}

// containerStatus returns "running", "exited", "missing", or "" on error.
func (b *Backend) containerStatus(ctx context.Context, name string) string {
	out, code, err := b.runner().Run(ctx, "inspect", "-f", "{{.State.Status}}", name)
	if err != nil || code != 0 {
		return "missing"
	}
	return strings.TrimSpace(out)
}

// EnsureContainer makes sure the per-key container exists and is running,
// creating it against mountRoot on first use. The mount is fixed at
// creation: reusing a container created for a different mount root is an
// error (keys are per task/session, so this indicates state drift).
func (b *Backend) EnsureContainer(ctx context.Context, key, mountRoot string) (string, error) {
	name := ContainerName(key)
	switch b.containerStatus(ctx, name) {
	case "running":
		return name, nil
	case "missing":
		if err := b.EnsureImage(ctx); err != nil {
			return "", err
		}
		if err := os.MkdirAll(mountRoot, 0o755); err != nil {
			return "", err
		}
		out, _, err := b.runner().Run(ctx, b.ContainerRunArgs(key, mountRoot)...)
		if err != nil {
			return "", fmt.Errorf("create sandbox container: %w: %s", err, strings.TrimSpace(lastLines(out, 3)))
		}
		return name, nil
	default: // created/exited/paused: start it
		if _, code, err := b.runner().Run(ctx, "start", name); err != nil || code != 0 {
			// Stale container (image/mount drift): replace it.
			_, _, _ = b.runner().Run(ctx, "rm", "-f", name)
			if err := os.MkdirAll(mountRoot, 0o755); err != nil {
				return "", err
			}
			out, _, err := b.runner().Run(ctx, b.ContainerRunArgs(key, mountRoot)...)
			if err != nil {
				return "", fmt.Errorf("recreate sandbox container: %w: %s", err, strings.TrimSpace(lastLines(out, 3)))
			}
		}
		return name, nil
	}
}

// RemoveContainer stops and removes the per-key container (best-effort
// cleanup on task deletion; failures are the caller's to log).
func (b *Backend) RemoveContainer(ctx context.Context, key string) error {
	_, _, err := b.runner().Run(ctx, "rm", "-f", ContainerName(key))
	return err
}

// Exec runs one shell command inside the container and returns combined
// output plus the exit code. A non-zero exit is NOT an error (mirrors the
// SDK Bash tool: agents read the output); infrastructure failures are.
type ExecResult struct {
	Output   string
	ExitCode int
}

// execArgs builds the `docker exec` argv (pure; unit-tested).
func execArgs(container, cwd string, env []string, argv ...string) []string {
	args := []string{"exec", "-w", cwd}
	for _, kv := range env {
		args = append(args, "-e", kv)
	}
	args = append(args, container)
	return append(args, argv...)
}

// ExecForeground runs argv (already a full command vector, typically
// ["bash","-lc",script]) in the container working directory.
func (b *Backend) ExecForeground(ctx context.Context, container, cwd string, env []string, argv ...string) (ExecResult, error) {
	out, code, err := b.runner().Run(ctx, execArgs(container, cwd, env, argv...)...)
	if err != nil {
		return ExecResult{Output: out, ExitCode: code}, err
	}
	return ExecResult{Output: out, ExitCode: code}, nil
}

// TranslateEnv maps host session env entries into container terms:
//   - DOCKER_* keys are stripped (the daemon stays server-only).
//   - Values under mountRoot become /work-prefixed (TMPDIR & friends).
//   - Loopback proxy hosts (127.0.0.1/localhost) in *_PROXY values become
//     host.docker.internal so container traffic reaches the host proxy.
func TranslateEnv(env []string, mountRoot string) []string {
	out := make([]string, 0, len(env))
	mountSlash := filepath.ToSlash(mountRoot)
	for _, kv := range env {
		k, v, hasEq := strings.Cut(kv, "=")
		if !hasEq {
			continue
		}
		upper := strings.ToUpper(k)
		if strings.HasPrefix(upper, "DOCKER_") {
			continue
		}
		if mountRoot != "" && !strings.HasSuffix(upper, "_PROXY") && (strings.Contains(v, mountRoot) || strings.Contains(v, mountSlash)) {
			// Env values carry host paths with OS separators (backslashes on
			// Windows hosts); translate both the raw and slash forms.
			v = strings.ReplaceAll(v, mountRoot, "/work")
			v = strings.ReplaceAll(v, mountSlash, "/work")
			v = strings.ReplaceAll(v, "\\", "/")
		}
		if strings.HasSuffix(upper, "_PROXY") {
			v = strings.ReplaceAll(v, "127.0.0.1", "host.docker.internal")
			v = strings.ReplaceAll(v, "localhost", "host.docker.internal")
		}
		out = append(out, k+"="+v)
	}
	return out
}

// ShellQuote single-quotes a string for POSIX sh.
func ShellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'"'"'`) + "'"
}

const probeTimeout = 15 * time.Second

// ProbeContext bounds daemon probes.
func ProbeContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(ctx, probeTimeout)
}
