# Audit of the `norma` library (v0.4.3)

Companion to `docs/SECURITY-AUDIT.md`. That report traces this fork's
code to the boundary of the external library
`github.com/Autumn-27/norma` (findings D1/X2 there): the agent's Bash
tool, background tasks, interactive PTY shell sessions, and MCP stdio
spawning are all implemented inside `norma`, not in this repository.
This document closes that gap for the pinned version.

- **Subject:** `github.com/Autumn-27/norma` at tag **v0.4.3**
  (commit `320ae32`), as pinned by this repo's `go.mod`. Clone taken
  from github.com/Autumn-27/norma; checked out at the tag, not HEAD
  (HEAD was already ahead: 0.4.4 exists).
- **Method:** static only (read + grep), same discipline as the main
  audit — nothing was built or executed. 206 Go files.
- **Scope honesty:** the *execution surface* (every `os/exec` site),
  egress literals, kill-switch/env handling, and the dependency graph
  were mapped completely. Provider/MCP client internals beyond their
  spawn/egress points were grep-mapped, not line-audited.

## Dependency graph

Minimal and clean (`go.mod` read in full): `creack/pty`,
`hinshun/vt10x` (terminal emulation), `golang.org/x/net`,
`gopkg.in/yaml.v3`. No `replace` directives. The two terminal
libraries explain the indirect entries of the same name in this repo's
`go.mod`.

## Execution sites (complete list, non-test code)

| site | purpose | notes |
|---|---|---|
| `tool/bash.go:160` | Bash tool (sync path) | timeout default 120s / max 600s; catastrophic-command deny floor (below) |
| `tool/task.go:231` | background/foreground tasks | output file `0600` in `os.TempDir()/norma/<session>/tasks`; detached process group; tree-kill on Windows (`taskkill /T`); stale-session GC |
| `tool/shell_session.go:302` + `tool/pty_unix.go` | interactive PTY sessions | `creack/pty` + `vt10x`; scrollback ring capped at 256 KiB/session; 30-min idle reap; killed with the session manager |
| `mcp/stdio.go:33` | MCP stdio transport | spawns the operator-configured MCP server command; full env inheritance + operator extras |
| `tool/ripgrep.go:64,77,148` | Grep tool backend | `rg` lookup; see N1 for the auto-install path |

No other `exec` sites exist in the library. `unsafe` appears only in
`examples/*/main.go` (not part of the imported packages); `go:linkname`
occurs nowhere.

## Safety controls found

- **Permission floor:** Bash defaults to `AskUser`; a small hard-deny
  regex set blocks `rm -rf /`, fork bombs, `mkfs` on devices, and
  `dd of=/dev/sd*`. The code itself states this is "a safety floor,
  not a full sandbox — hosts should still gate Bash via CanUseTool."
  This fork does (guard audit-log + intercept rules + human approval),
  so the layering is as designed — see N2.
- **Kill switches (env):** `AGENT_CORE_DISABLE_INTERACTIVE_SHELL`
  (PTY sessions), background-tasks disable, and
  `NORMA_RIPGREP_NO_INSTALL` (below) — all checked at the tool layer.
- **Bounds:** Bash timeouts (120s default, 600s cap), PTY scrollback
  cap, task output truncation, session idle reaping, stale temp-dir GC.

## Egress literals

Hardcoded hosts across the library are only declared provider
defaults: `api.openai.com`, `api.anthropic.com`, `api.deepseek.com`
(LLM providers), `api.tavily.com`, `api.search.brave.com`,
`html.duckduckgo.com` (web search). No unknown endpoints; actual base
URLs/keys are operator configuration from the host application.

## Findings

- **N1 (medium-low) — startup auto-install of ripgrep via npm.**
  `tool/ripgrep.go`: if `rg` is not on PATH and
  `NORMA_RIPGREP_NO_INSTALL` is unset, `resolveRipgrep` runs
  `npm install -g @vscode/ripgrep` (unpinned) — by default at host
  startup via `EnsureRipgrep`. A silent global install on first run,
  executing a registry package's install scripts with user
  privileges. This fork's Docker image apt-installs `ripgrep`, so
  containers are unaffected; bare-metal installs without `rg` are.
  **Action for this fork:** ship with `NORMA_RIPGREP_NO_INSTALL=1`
  defaulted (compose env / start scripts) or guarantee `rg` presence,
  and document the opt-out.
- **N2 (low) — catastrophic floor is narrow, by design.** `rm -rf /*`,
  `python -c` payloads, etc. pass the regex floor; the design
  explicitly delegates gating to the host, and this fork's intercept
  layer + AskUser default provide it. Recorded so nobody mistakes the
  floor for a sandbox.
- **N3 (low) — sync Bash timeout kills only the shell.** The legacy
  sync path (`runBashSync`) uses `exec.CommandContext`, which kills
  the direct child; grandchildren can outlive a timeout. The managed
  task path (used when the host provides a task manager, as this fork
  does) detaches into a process group and tree-kills. Prefer the
  managed path everywhere; note the sync fallback's limit.
- **N4 (low) — full environment inheritance.** Bash/task/MCP-stdio
  children inherit the host process's entire environment (plus
  operator extras). Same pattern as F2 in the main report: secrets
  present in the artex process env (e.g. LLM keys via compose) are
  visible to spawned tools/MCP servers. Operator-trust domain, but an
  env allowlist/scrub in the host layer is the standing hardening.

## Verdict

**No backdoor found in `norma` v0.4.3.** Every execution path is a
declared tool feature with timeouts, permission gating hooks, and
kill switches; egress is provider defaults only; dependencies are
minimal and expected. This closes findings **D1/X2** of the main
report at the library level, with one actionable default to fix in
this fork (N1) and standing hardening notes (N2–N4). Re-audit on any
`norma` version bump — 0.4.4 already exists upstream.
