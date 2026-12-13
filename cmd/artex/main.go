// Command artex runs the ARTEX backend: the dual SQLite graph stores,
// the event-driven exploration engine, and the JSON HTTP API consumed by the
// shadcn/ui frontend.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/selfupdate"
	"github.com/Autumn-27/artex/server"
)

// version is the build version, injected at release time via
// -ldflags "-X main.version=<tag>". Defaults to "dev" for local builds.
var version = "dev"

const banner = `
    _    ____ _____ _______  __
   / \  |  _ \_   _| ____\ \/ /
  / _ \ | |_) || | |  _|  \  /
 / ___ \|  _ < | | | |___ /  \
/_/   \_\_| \_\|_| |_____/_/\_\
`

// printBanner writes the startup banner + version/runtime info to stdout.
func printBanner(addr string) {
	fmt.Print(banner)
	fmt.Println("  AI Autonomous Penetration Testing System")
	fmt.Printf("  Version %s  ·  %s/%s  ·  %s  ·  Listening on %s\n\n",
		version, runtime.GOOS, runtime.GOARCH, runtime.Version(), addr)
}

// main only maps run's result onto the process exit code. The exit code is part
// of the update protocol — the supervising start script reads it to decide
// whether to relaunch us (see selfupdate.ExitRestart) — so the body has to live
// in a function that can *return* rather than os.Exit past its own defers.
func main() {
	os.Exit(run())
}

func run() int {
	// Capture backend logs into the in-memory sink (still to stderr) so the /logs
	// page can show a live log stream. Do this first, to catch startup logs too.
	server.StartLogCapture()

	// Self-update bootstrap FIRST — before flag parsing: it swaps in a staged
	// binary, or counts this startup toward the post-update attempt limit and
	// persists the count before any new-version code can fail. An unknown flag
	// makes flag.Parse exit below; counted only afterwards, a bad-flag
	// crash-loop would never reach the limit and the automatic rollback would
	// never fire. Help invocations (-h/--help, including the update smoke
	// test's) are not startups and must not consume attempts. Must also run
	// before opening stores or binding a port: it may end with "exit and let
	// the start script relaunch me".
	if !wantsHelp(os.Args[1:]) {
		action, upState := selfupdate.Bootstrap()
		server.SetBootUpdateState(upState)
		if action == selfupdate.Restart {
			return selfupdate.ExitRestart
		}
	}

	var (
		addr    = flag.String("addr", "127.0.0.1:8787", "HTTP listen address (loopback by default; use -addr :8787 to listen on all interfaces)")
		dataDir = flag.String("data", filepath.Join(config.BaseDir(), "data"), "data directory for SQLite stores (default: data/ next to the executable)")
		proxy   = flag.String("proxy", "127.0.0.1:8788", "traffic recording proxy address (empty to disable)")
	)
	flag.Parse()

	// Default NORMA_RIPGREP_NO_INSTALL=1 unless the operator explicitly set the
	// variable (even to empty): without this, the norma library silently runs
	// `npm install -g @vscode/ripgrep` (unpinned) on first Grep use when `rg`
	// is missing from PATH (docs/NORMA-AUDIT.md, finding N1). Setting the
	// variable to an empty value explicitly restores the auto-install.
	if _, ok := os.LookupEnv("NORMA_RIPGREP_NO_INSTALL"); !ok {
		_ = os.Setenv("NORMA_RIPGREP_NO_INSTALL", "1")
	}

	// hand the build version to the server package so GET /api/health can report it
	// to the frontend top bar.
	server.BuildVersion = version

	printBanner(*addr)

	// surface which config file the binary reads (absolute, so `go run`'s relative
	// "config.json" — resolved against the CWD — is unambiguous).
	cfgPath := config.Path()
	if abs, e := filepath.Abs(cfgPath); e == nil {
		cfgPath = abs
	}
	origin := "discovered (install dir first, then CWD)"
	if strings.TrimSpace(os.Getenv("ARTEX_CONFIG")) != "" {
		origin = "ARTEX_CONFIG"
	}
	if _, e := os.Stat(cfgPath); e == nil {
		log.Printf("[config] config file: %s (from %s)", cfgPath, origin)
	} else {
		log.Printf("[config] WARNING: config file %s not found (from %s) — only environment variable ARTEX_PG_DSN will be tried for the database; skill_dir and other file settings fall back to defaults", cfgPath, origin)
	}

	sigCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, shutdown := shutdownContext(sigCtx)
	defer shutdown(agent.AbortShutdown)

	mgr, err := server.NewManager(*dataDir, *proxy)
	if err != nil {
		log.Fatalf("open stores: %v", err)
	}
	defer mgr.Close()

	// Surviving this long means a freshly swapped-in build actually works, so drop
	// the upgrade marker and stop counting attempts. Until it fires, every boot
	// increments the count and a build that keeps dying gets rolled back.
	settle := time.AfterFunc(selfupdate.SettleDelay, selfupdate.Settle)
	defer settle.Stop()

	skillDir := config.SkillDir()
	if abs, err := filepath.Abs(skillDir); err == nil {
		skillDir = abs
	}
	log.Printf("[config] skill directory: %s", skillDir)
	srv := server.New(ctx, mgr, skillDir, *dataDir, config.BaseDir())
	httpSrv := &http.Server{
		Addr:              *addr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	// Everything that reads secrets from the environment has now run (the
	// database is open; the env LLM profile is resolved inside server.New).
	// Scrub them from this process's environment so agent subprocesses
	// (shell tools, custom tools, smoke tests) cannot inherit credentials
	// such as the database DSN or provider API keys.
	scrubbed := scrubStartupSecrets()
	if scrubbed > 0 {
		log.Printf("[security] scrubbed %d secret environment variable(s) from the process environment", scrubbed)
	}

	// A wildcard listen address is sometimes required (e.g. Docker port
	// publishing forwards to the container interface; the shipped image
	// passes -addr :8787 explicitly). The binary default is loopback — warn
	// proportionally when an operator widens it: the API is protected by a
	// single-operator JWT and must not be casually exposed on a LAN.
	if host, _, err := net.SplitHostPort(*addr); err == nil && (host == "" || host == "0.0.0.0" || host == "::") {
		log.Printf("[security] WARNING: ARTEX listens on %s (all interfaces). For single-host deployments bind loopback explicitly (-addr 127.0.0.1:8787), and for remote access front it with a TLS reverse proxy.", *addr)
	}

	go func() {
		log.Printf("ARTEX %s backend listening on %s (data=%s, workers=%d)", version, *addr, *dataDir, mgr.Workers())
		if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("serve: %v", err)
		}
	}()

	// Two ways out: a signal (normal stop → exit 0, the start script stops looping)
	// or a staged update / rollback (→ exit 75, the script relaunches us and the
	// bootstrap above installs the new build).
	code := 0
	select {
	case <-ctx.Done():
	case <-server.RestartRequested():
		code = selfupdate.ExitRestart
		shutdown(agent.AbortShutdown)
	}

	log.Println("shutting down...")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(shutdownCtx)
	return code
}

// scrubStartupSecrets unsets secret-bearing environment variables from this
// process so subprocesses spawned by agent tools cannot inherit them. It
// must run only after every startup consumer has read its secrets (database
// open, env LLM profile resolution); runtime code keeps its copies in
// memory (open pool, resolved profiles). The operator's shell environment
// is unaffected — a supervising start script relaunches us with a fresh
// environment on restart. Returns the number of variables scrubbed.
func scrubStartupSecrets() int {
	scrubbed := 0
	for _, kv := range os.Environ() {
		name, _, _ := strings.Cut(kv, "=")
		if isSecretEnvName(name) {
			_ = os.Unsetenv(name)
			scrubbed++
		}
	}
	return scrubbed
}

// isSecretEnvName classifies an environment variable name as secret-bearing:
// the database DSN, the well-known provider key variables, and any ARTEX_
// variable whose name advertises a credential.
func isSecretEnvName(name string) bool {
	switch name {
	case "ARTEX_PG_DSN", "ANTHROPIC_API_KEY", "OPENAI_API_KEY":
		return true
	}
	if !strings.HasPrefix(name, "ARTEX_") {
		return false
	}
	for _, marker := range []string{"_KEY", "_TOKEN", "_SECRET", "_PASSWORD", "_DSN"} {
		if strings.Contains(name, marker) {
			return true
		}
	}
	return false
}

// wantsHelp reports whether the invocation asks for usage (-h/-help/--help in
// any flag position, mirroring what the flag package treats as help). Help
// runs exit from flag parsing without starting the service — including the
// self-update smoke test, which invokes the binary with -h — so they must
// not count as post-update startup attempts.
func wantsHelp(args []string) bool {
	for _, a := range args {
		if !strings.HasPrefix(a, "-") {
			continue
		}
		name, _, _ := strings.Cut(strings.TrimLeft(a, "-"), "=")
		if name == "h" || name == "help" {
			return true
		}
	}
	return false
}

// shutdownContext deliberately does not derive from signalCtx. If it did, the
// parent's plain context.Canceled could win the race before AbortShutdown was
// attached to the child, losing the diagnostic cause in every running Agent.
func shutdownContext(signalCtx context.Context) (context.Context, context.CancelCauseFunc) {
	ctx, shutdown := context.WithCancelCause(context.Background())
	go func() {
		select {
		case <-signalCtx.Done():
			shutdown(agent.AbortShutdown)
		case <-ctx.Done():
		}
	}()
	return ctx, shutdown
}
