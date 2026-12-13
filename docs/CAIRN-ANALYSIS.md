# Cairn Analysis

Date: 2026-12-13. Upstream: [oritera/Cairn](https://github.com/oritera/Cairn)
@ `8e7e0ea` (2026-09-07), tags `v0.1.0`–`v0.2.1`, ~70 commits. Our fork for
tracking upstream: [luizrabelo/Cairn](https://github.com/luizrabelo/Cairn)
(created 2026-12-13). Local audit clone is kept outside this repo
(`scratch/cairn`). ARTEX at the time of writing: `v0.4.18` + the Unreleased
norma v0.4.5 migration.

## Verdict

The Cairn reference in the README **remains coherent — as a conceptual
reference, not as a dependency**. ARTEX contains zero `cairn` strings in code
(only the inherited README References line): no vendored code, no runtime
link, and the languages/runtimes differ (Go monolith + PostgreSQL vs Python
FastAPI server + dispatcher). What ARTEX took from the same design lineage is
the model itself: a shared blackboard of facts/intents/hints searched from an
origin toward a goal, split into a reason/planning role and explore/execution
workers. The README therefore keeps the **original** `oritera/Cairn` as the
credited reference; the fork exists only to track upstream.

## What Cairn is

- **Stack**: Python ≥3.12 (uv), FastAPI + SQLite server, ~5.7k LOC under
  `cairn/src/cairn`. AGPL-3.0 (the README also offers commercial licensing).
- **Model**: Project = origin → goal search over a Fact / Intent / Hint
  graph (blackboard / stigmergy — agents coordinate only through the board).
- **Server** (`server/`) maintains graph consistency only; the UI is a
  single static page (vendored cytoscape/alpine).
- **Dispatcher** (`dispatcher/`) is the sole writer to the protocol. Its
  scheduler dispatches three task types, all executed by the same worker
  pool: **bootstrap** (try to solve directly at project start), **reason**
  (read the full graph: goal met? complete / new intents / no-op), and
  **explore** (claim one intent, execute, report one fact). Workers receive a
  prompt and return structured JSON only (`contracts.py`,
  `output_parser.py`); prompts live in `dispatcher/prompts/default/*.md`
  (Chinese) with a two-phase act → conclude pattern.
- **Workers** are external CLIs — Claude Code, Codex, Pi adapters
  (`workers/adapters/`) — running in a per-project Kali container
  (`container/Dockerfile`, published as
  `ghcr.io/oritera/cairn-worker-container`), or directly on the host in
  **local mode** (unsandboxed, `runtime.execution: local`).
- **Healthchecks**: configurable modes (startup-only by default),
  in-code worker health instead of in-container curl (recent commits
  `668d339`, `29765df`). Worker selection skips task types no healthy worker
  supports (`scheduler/worker_select.py`).
- **Validation claim** (its README): Tencent Cloud Hackathon AI penetration
  testing challenge, 2nd edition — 54/54 problems solved, 3rd of 610 teams,
  with zero MCP tools, zero RAG, zero predefined roles.

## Mapping to ARTEX

| Cairn | ARTEX equivalent | Notes |
|---|---|---|
| Server (graph store) | `db` — PostgreSQL dual graphs + anchors | ARTEX broader: global asset graph, coverage, findings workflow |
| Dispatcher scheduler | `server/engine.go` (`plannerLoop`, `claimNext`) | Equivalent loop, in-process Go |
| Reason task | `agent/planner.go` + shared todolist across wake-ups | ARTEX ahead: goal decomposition, quantitative acceptance checks, `prove_goal` re-checked against fact provenance (v0.4.2), worker-trace sharing |
| Explore task | `agent/worker.go` (norma tool loop) | Different trust model: Cairn workers return JSON and the dispatcher writes; ARTEX workers write through the guarded tool layer (untrusted-output boundary, fact provenance) |
| Bootstrap task | `agent/goals.go` decomposition, then planner dispatches | **Gap**: no direct-solve bootstrap attempt (candidate 2) |
| Hint | Hint nodes + human-in-the-loop `mainagent` chat | Equivalent, ARTEX richer |
| Per-project worker container | Per-task sandbox containers, required by default (v0.4.8) | ARTEX stricter: fail-closed without Docker; Cairn local mode is the opposite default |
| Worker CLI backends (Claude Code/Codex/Pi) | norma SDK direct LLM APIs (Anthropic/OpenAI/Gemini) | Divergent by design (see "Not recommended") |
| Export | Task archives, reports, traffic evidence | Equivalent |

## Borrow candidates (ranked)

1. **Enrich the sandbox toolbox from Cairn's container inventory.**
   Cairn's Kali worker image ships nuclei (+templates), katana, dalfox,
   cloudfox, kerbrute, naabu, netexec, enum4linux-ng, coercer/bloodyad,
   gitleaks, dirsearch, nikto, pwncat, chisel, adb, the
   PayloadsAllTheThings/HackTricks corpora, POC collections, and cloud CLIs
   (awscli, tccli, aliyun-cli). ARTEX's `sandbox/Dockerfile` is a slim Debian
   toolbox (bash/curl/python3/ripgrep/fd/dnsutils/ping/iproute2/git).
   Proposal: an optional tools image (e.g. `sandbox/Dockerfile.tools`, used
   via `ARTEX_SANDBOX_IMAGE`) starting with the scanners whose output ARTEX
   already ingests since v0.4.16 (bbot, httpx, nuclei, nmap) plus katana and
   dalfox — **pinned versions**, following our Docker pinning audit
   decisions (K2/K3); Cairn's own `@latest`/floating downloads must not be
   copied. Note: nmap SYN scans need `NET_RAW` on the sandbox containers —
   verify capabilities before advertising them.
2. **Bootstrap direct-solve attempt.** Cairn's first task tries to solve the
   problem directly from origin + goal + hints, with a conclude phase that
   extracts the result as a fact (`prompts/default/bootstrap.md` +
   `bootstrap_conclude.md`). ARTEX adaptation: an optional seeded
   `bootstrapper` agent (the `retester` pattern), running one direct-solve
   intent per task behind a task-template toggle, skipped when no capable
   agent/profile is bound (Cairn's `11b0256` lesson). Cheap to prototype;
   measure against the current first-intent path.
3. **Mock-worker end-to-end engine test.** Cairn runs its full dispatch loop
   against mock workers without Docker or live models (`dispatch_mock.yaml`,
   `prompts/mock/`, `test_mock_end_to_end.py`). ARTEX equivalent: a scripted
   fake LLM provider driving the Engine planner/worker loop in Go tests.
   Catches orchestration regressions that unit tests miss. Medium effort.
4. **Reason checkpoint dedup.** Cairn's scheduler skips a Reason dispatch
   when the relevant graph state (facts/hints/intents) is unchanged since
   the last checkpoint (`scheduler/loop.py`, `_reason_trigger`). ARTEX's
   `plannerLoop` already debounces and guards paused/terminal/settling/
   goalless states, but activity-only writes can still burn a planning
   round. Proposal: hash the graph-overview-relevant state per task and
   skip the round (with a logged reason) when unchanged. Low–medium effort,
   direct LLM cost saving.
5. **LLM profile probe + capability-aware dispatch.** Cairn selects workers
   by supported task type and health state (busy/unhealthy/rejected). ARTEX
   has llmpool breakers but no profile connection probe in the UI. Proposal:
   a "test connection" probe on the LLM settings page (one tiny completion
   through the profile, breaker state surfaced), and skipping bootstrap
   (candidate 2) when the bound profile is unhealthy. Low effort.

## Not recommended

- **CLI-subprocess workers** (Claude Code/Codex/Pi as the agent runtime):
  conflicts with the sandbox-required security posture (v0.4.8). ARTEX's
  `ARTEX_SANDBOX=local` already covers host execution as an explicit opt-out.
- **Server/dispatcher process split**: the single-binary Go monolith with
  embedded UI is a deliberate deployment property; the split buys nothing
  at current scale.
- **Porting code**: Python → Go across different runtimes; both projects are
  AGPL-3.0 so reuse would be license-compatible with attribution, but the
  realistic path is concept/prompt porting. Cairn's prompts are
  Chinese-language design references — adapt freely, do not transliterate.
- **Cairn's static UI / export surface**: superseded by the Next.js UI and
  task archives.
- **Unpinned tool installs** (`@latest`, floating `wget`): violates our
  Docker pinning decisions.

## License note

Both projects are AGPL-3.0. Cairn's README additionally offers commercial
licensing and states that PR contributions may be used under that commercial
license; that does not affect our AGPL fork, but any future vendoring of
Cairn code or prompts must keep attribution and AGPL obligations. The
README reference intentionally stays the original:
https://github.com/oritera/Cairn — the fork is for tracking upstream only.
