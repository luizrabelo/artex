# Security audit — resulting code (base v0.3.15, translated)

Scope: the code resulting from the archaeology + translation in this
repository (imported from the v0.3.15 originals, `e6ec5699`, translated via
reviewable slices). The cousins' later code (e.g. RuoJi6 v0.3.39) is **not**
in scope yet.

Method: static reading and grep-based surface mapping of the worktree.
Nothing imported has been executed: no `install.sh`/`update.sh`/`build.sh`
runs, no `go build`/`npm` installs yet. Dynamic checks come only after the
static map is complete, in an isolated environment.

Status legend: `[x]` section complete · `[ ]` pending.

- [x] `selfupdate/` package (this section, 2026-12-12)
- [x] Shell scripts: `install.sh`, `update.sh`, `build.sh`, `start.sh/.bat`,
      `reset-password.sh`, `dev.sh` (2026-12-12)
- [x] Execution surface: `agent/`, `intercept/`, `sidequestion/`, `skills/`,
      sandbox/Docker (2026-12-12; in-repo trace complete — command
      execution itself lives in the external `norma` library, see X2)
- [x] Network egress map: `notify/` webhooks, `llmpool/`, `llmrec/`,
      `llmhttp`-equivalents, `mcphttp/`, `traffic/`, update-check callers
      (2026-12-12, surface map below; per-package deep reads continue)
- [x] Auth surface: `/api/update/*` and other privileged endpoints
      (2026-12-12)
- [x] Dependencies: `go.mod/go.sum`, `web/package-lock.json`
      (`npm audit` executed; `govulncheck` pending a Go 1.26 toolchain —
      see section)
- [x] Obfuscation checks: base64 blobs, `unsafe`, reflection, hardcoded
      IPs/domains, suspicious env vars (2026-12-12; see closing sections)
- [x] `screenshots/wx.png` divergence (binary changed in the cousins'
      translation commit; we kept the ancestor binary) (2026-12-12)
- [x] Docker: `Dockerfile`, `docker-compose*.yml` (2026-12-12) (images, mounts, ports)

## `selfupdate/` package

Files read in full: `selfupdate.go`, `github.go`, `stage.go`, `bootstrap.go`
(plus tests enumerated by `ls-files`).

### Design (as implemented)

1. On `/api/update/apply`, the running server downloads the current
   platform zip from GitHub Releases (`Repo = "Autumn-27/artex"`, hard-coded),
   verifies its SHA256 against the release's `SHA256SUMS`, extracts the
   binary, smoke-tests it (`-h`, 30 s timeout), stages it as `artex.new`,
   and exits with code 75.
2. The supervisor script (`start.sh`/`start.bat`) restarts the old binary;
   `Bootstrap` re-verifies the staged SHA256, smoke-tests again, swaps
   `artex` ↔ `artex.old`, stages `artex.new`, and exits 75 again.
3. The new binary counts startup attempts in `artex.upgrade.json`; after
   `SettleDelay` (30 s) of stable running the marker clears. Three failed
   startups trigger automatic rollback to `artex.old`.

### Safeguards verified in code

- Hard-coded release source; comment explicitly rejects configurability as
  an RCE path. Latest-stable endpoint only (skips drafts/prereleases).
- HTTPS-only plus a host allowlist (`api.github.com`, `github.com`,
  `objects.githubusercontent.com`, `release-assets.githubusercontent.com`,
  `raw.githubusercontent.com`) enforced on the initial URL **and every
  redirect** (max 10).
- Dedicated transport with default TLS verification (no
  `InsecureSkipVerify`); optional explicit proxy from user settings.
- `SHA256SUMS` is mandatory: update refused if the manifest or the asset
  entry is missing; zip digest verified before extraction and staged-binary
  digest re-verified before swap.
- Zip extraction matches by basename and writes to a fixed staging path —
  entry names are never used as filesystem paths (no zip-slip). Extracted
  size capped at 512 MiB; empty binary rejected.
- Strict 3-part semver comparison; dev/`git describe` builds are treated
  as incomparable so updates cannot overwrite development builds.
- Rollback keeps the failed binary as `.failed` for inspection; manual
  rollback via API smoke-tests the backup before swapping.

No hidden endpoints, extra hosts, obfuscated payloads, or credential
handling were found in this package. Behavior matches the documented
design in the package comments and tests cover the download/verify and
proxy paths.

### Findings

- **F1 (decision required) — trust anchor is upstream, unsigned.**
  Integrity is checked against `SHA256SUMS` from the *same* release:
  that proves integrity in transit, not authenticity. There is no
  signature (minisign/cosign) or pinned key. Compromise of the
  `Autumn-27/artex` releases would yield code execution on every install
  that auto-updates. Additionally, `Repo` still points at upstream: a
  build from this repository would update itself into upstream binaries,
  discarding this translation/audit work. Before any release of this
  fork: repoint `Repo` to `luizrabelo/artex` (precedent: the Hinln fork
  repointed its own copy) and consider adding release signing.
- **F2 (accepted-risk note) — smoke test executes the downloaded binary**
  before replacement, with the server's full environment (`os.Environ()`),
  to catch corrupt/wrong-arch binaries. Inherent to self-update designs
  of this kind; mitigated by F1's channel checks. Hardening option:
  scrub secrets from the smoke-test environment.
- **F3 (low) — download size unbounded before hashing.** The zip streams
  to disk while hashing; completeness is checked against the API-reported
  size, but a hostile/buggy release asset could fill the disk. GitHub
  asset-size limits bound the practical risk.
- **F4 (note) — staged files are mode `0644` in the executable directory.**
  Local tampering requires already having write access as the service
  user, i.e. local code execution; not a remote boundary.

Verdict for this package: **no backdoor indicators found**; the design is
defensive and coherent. Ship-blocking item is the F1 decision (release
source), not a code defect.

## Shell scripts

Files read in full: `install.sh`, `update.sh`, `build.sh`, `start.sh`,
`start.bat`, `reset-password.sh`, `dev.sh`.

### Behavior summary

- `install.sh` — interactive installer. Docker path optionally installs
  Docker (`curl -fsSL https://get.docker.com | sh`, prompt-gated, after
  `sudo usermod -aG docker`), generates `.env` with a `/dev/urandom`
  password, then `docker compose pull/up`. Local path writes
  `config.json`, runs `npm ci && npm run build:static`, `go build`, and
  starts `./artex` directly.
- `update.sh` — optional `git pull --ff-only` (prompted), then either
  `docker compose pull artex && up -d artex` (tag editable in `.env`) or
  a local rebuild identical to install. No downloads besides Docker/Go/npm
  ecosystems; no force operations.
- `build.sh` — cross-platform builder. `GOSUMDB=sum.golang.org` enforced
  for Go downloads; frontend via `npm ci`; UPX off by default (opt-in
  `--upx`); packages zips with supervisor script + `skills/` and writes
  `SHA256SUMS`. Release workflow sets compression off with an explanatory
  comment (UPX crash risk), consistent with this file.
- `start.sh` / `start.bat` — minimal supervisors: restart on exit 75,
  exponential backoff otherwise, signal forwarding in `start.sh`. No
  downloads, no writes besides logging to stdout.
- `reset-password.sh` — carefully written: new password passes via
  environment + psql `\getenv` (not argv), DB password via `PGPASSWORD`,
  SQL values escaped with `:'var'`, confirmation prompt unless `-y`,
  bcrypt cost 10 via pgcrypto. Docker mode passes only variable *names*
  with `docker exec -e`, keeping secrets out of argv.
- `dev.sh` — dev-only process-group launcher (`go run` + `npm run dev`).

No `eval`, no base64 decode-and-execute, no cron/systemd persistence
writes, no SSH key handling, no unexpected endpoints. The only absolute
URLs in scripts are `get.docker.com` (install.sh) and documentation links.

### Findings

- **S1 (supply chain, opt-in) — `curl | sh` for Docker** in `install.sh`.
  Official Docker script over HTTPS, prompt-gated (`y` default), but
  unpinned: compromise or MITM of `get.docker.com` at install time yields
  root (script runs as invoking user, then `sudo usermod`). Hardening:
  download, show checksum/diff, then run; or drop auto-install entirely.
- **S2 (hardening) — `reset-password.sh` sources `.env` as shell code**
  (`set -a; . ./.env`) in Docker mode. A hostile `.env` would execute
  arbitrary commands and export arbitrary variables (including
  `LD_PRELOAD`) into subsequent commands. `.env` is locally generated by
  `install.sh`, so the realistic risk is a tampered/shared `.env`.
  Hardening: parse `POSTGRES_*` keys with grep instead of sourcing.
- **S3 (minor) — non-silent secret prompts in `install.sh`.**
  `ask()` uses `read -rp` without `-s`, so the Postgres password (when
  typed rather than generated) and the Anthropic API key echo on screen.
  Generated `config.json` also holds the DB password with default umask
  permissions; consider silent read + `chmod 600`.
- **S4 (robustness) — `sed` interpolation of user input** in
  `install.sh`/`update.sh` (`.env` edits): passwords/tags containing
  `|`, `&`, or `\` can corrupt the replacement. Functional hardening,
  not a backdoor vector (input is the operator's own).
- **S5 (note) — `sudo usermod -aG docker`** grants root-equivalent Docker
  access; standard Docker caveat, prompted and documented in-script.

Verdict for the scripts: **no backdoor indicators found**. The update and
build paths are conventional and transparent; `reset-password.sh` is
above-average careful about argv leakage. Items S1–S5 are hardening
candidates for the improvements phase.

## Execution & egress surface map (resulting Go code)

Method: ripgrep sweeps over all `.go` files (tests included), followed by
context reads of every production-relevant hit. Counts are files matched.

| Pattern | Files | Classification |
|---|---|---|
| `exec.Command` | 2 | `selfupdate` smoke test; `server/customtool.go` Python runner (below) |
| `syscall.` | 3 | signal handling (`cmd/artex`), SSRF dialer signature (`notify/http.go`) |
| `unsafe` package | **0** | all hits are the word in strings/variable names |
| `encoding/base64` | 5 | `notify` webhook signing/encoding (4), `db` (1); no decode-and-execute |
| `net.Dial` | 3 | all in `notify` (SSRF-guarded dialer) |
| `http.Get/Post/NewRequest` | 12 | LLM clients, MCP client, notify, selfupdate, enrich |
| `os.Environ()` | 2 | `server` (custom tools), `selfupdate` (smoke test, see F2) |
| `/dev/tcp`, `bash -i`, `reverse shell` | 1 | prompt guidance text in `server/assembly.go`, not a code path |
| `curl`/`wget` in `skills/` scripts | 0 | none |

### Execution

Only two `exec.Command` sites exist in the whole backend:

1. `selfupdate/bootstrap.go` — smoke test of staged binaries (see F2).
2. `server/customtool.go` `execPython` — the **custom-tools runner**:
   operator-defined Python tools are written to a temp file under
   `<workdir>/.tools/`, executed with a configured interpreter, params as
   JSON on stdin plus `TOOL_<NAME>` env mirrors, timeout (default 120 s),
   output captured. This is declared functionality (user-defined tools),
   i.e. code execution by design for whoever may author custom tools.
   The authorization boundary for tool authoring is verified in the auth
   unit (next). Minor notes: child inherits the server environment plus
   session proxy env; combined output is uncapped in memory.

Agent shell tools (`shell_open` etc.) are not implemented via
`os/exec` in this codebase; they route through the injected tool context
assembled in `server` (with `guard`/`intercept` involvement). Tracing
that routing and its sandboxing is part of the execution-surface deep
read that follows the auth unit.

### Egress (production hosts in non-test code)

- `github.com` / `api.github.com` / `*.githubusercontent.com` —
  self-update only, allowlisted (see selfupdate section).
- `api.telegram.org` — Telegram notifications (`notify/telegram.go`).
- DingTalk (`oapi.dingtalk.com`), Feishu (`open.feishu.cn`), WeCom
  (`qyapi.weixin.qq.com`) — notification channels in `notify/`, using
  operator-configured webhooks; the dialer in `notify/http.go`
  (`blockInternalDial`) blocks internal addresses (SSRF guard; tests
  cover `169.254.169.254` metadata-IP blocking).
- LLM providers — operator-configured base URLs via `llmpool`/`llmrec`/
  `mcphttp` clients; defaults are `https://api.openai.com/v1` and
  `https://api.anthropic.com` when unconfigured (`server/server_mgmt.go`).
  Prompts/task data going to the configured provider is the product's
  declared function.
- `traffic/` proxying forwards to operator-scoped target hosts — the
  tool's purpose, gated by the same auth as the rest of the server.

Everything else in host/IP greps is test fixtures: `example.com`,
`evil.com` negative tests, RFC 5737 documentation IPs
(`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), and loopback.

### Findings

- **E1 (info hygiene) — real-looking IP in tool schema:**
  `traffic/traffic.go` uses `107.172.96.177` as the example host in
  `traffic_search` parameter descriptions (3 occurrences). No traffic is
  sent to it by the code; it is likely the author's own test-host example
  leaking into prompts/schema. Replace with an RFC 5737 example.
- **E2 (by-design, verify authz) — custom-tools Python runner** executes
  operator-authored code with the server's privileges and environment.
  Acceptable for a single-operator pentest platform *iff* tool authoring
  and execution are restricted to the authenticated administrator; the
  auth unit verifies this before release.
- **E3 (note) — egress breadth is configuration-driven.** Beyond the
  hard-coded notification/update hosts above, destinations come from
  operator settings (LLM base URLs, webhooks, MCP servers). Defaults in
  DB seeds, if any, are checked in the dependencies/config pass.

Verdict for the surface map: **no hidden channels found**. Production
egress is confined to declared product functions with operator-supplied
destinations; execution is confined to the smoke test and the declared
custom-tools runner.

## Auth surface

Files read: `server/auth.go` and `server/update.go` in full; routing and
CORS in `server/server.go`; token handling in `web/src/lib/api.ts` /
`auth.ts`.

### Model

Single-operator application: one fixed username (`ARTEX`), one password
(bcrypt hash in DB settings), HS256 JWT (7-day TTL) as the only credential.
`Handler()` wraps the **entire API mux** in `cors(requireAuth(mux))`;
exemptions are `/api/auth/*` and `/api/health` only. The SPA shell/static
assets are served publicly at `/` (standard; enforcement is server-side
on `/api/`).

Consequences verified:

- `/api/update/apply` and `/api/update/rollback` require a valid JWT;
  apply additionally re-checks version comparability and serializes via a
  409-guarded single-flight hub. SSE progress stream sits behind the same
  middleware (using `?token=` because `EventSource` cannot set headers).
- Custom-tools authoring/execution endpoints — and notify, workspace,
  intercept, tasks, settings — are behind the same JWT. **Finding E2 is
  therefore resolved as designed**: in this single-user model, holding
  the token *is* the operator, and code execution via custom tools is
  the operator's own privilege. There is no role separation (no
  read-only viewer exists), which matches the product shape.
- JWT verification pins the HMAC family (`*jwt.SigningMethodHMAC` type
  assertion in the keyfunc — `none`/RS256 confusion rejected), library
  exp validation applies. Signing key: 32 random characters from
  `crypto/rand`, file mode `0600`, stored in the project base dir — with
  an explicit migration moving legacy keys out of the browsable workspace.
- Password flows fail **closed**: DB read failures return 503 (never
  treated as "unset"), first-time setup uses
  `INSERT ... ON CONFLICT DO NOTHING` so concurrent init cannot overwrite
  an existing password, password policy is enforced server-side
  (8–72 bytes, matching bcrypt's limit), and `change-password` validates
  both the JWT and the current password.

### Findings

- **A1 (medium) — no login throttling.** `authLogin` has no delay,
  counter, or lockout; the username is fixed and known. Online guessing
  is slowed only by bcrypt's cost. Add progressive delay/lockout,
  especially if port 8787 is reachable beyond localhost.
- **A2 (medium-low) — tokens survive password change.** Changing the
  password does not rotate `jwt.key` or version tokens, so a stolen JWT
  remains valid for up to 7 days regardless of rotation. Consider key
  rotation on password change.
- **A3 (low) — token transport tradeoffs.** `?token=` query credentials
  for SSE leak into logs/history; the `artex_token` cookie is JS-set
  (`SameSite=Lax`, no `Secure`) and a copy lives in `localStorage`, so
  any future XSS in the SPA escalates to full operator access. Acceptable
  for a localhost single-operator tool; revisit for hosted deployments.
- **A4 (low) — permissive CORS.** `Access-Control-Allow-Origin: *`
  without credentials, and `Authorization` is not an allowed header, so
  browsers cannot call the API cross-origin with a token; residual risk
  is low but origins should be pinned when the server is exposed beyond
  localhost. (`PATCH` is also missing from `Allow-Methods` — functional
  only, no same-origin impact.)

Verdict for auth: **no backdoor or bypass found**. The wrap-everything
middleware, fail-closed password flows, and alg-pinned verification are
solid for a single-operator tool; A1/A2 are the priority hardening items.

## Dependencies

### Go (`go.mod` / `go.sum`, go 1.26.3)

Static review of the full module graph (12 direct, ~40 indirect):

- **No `replace` directives** — no local-path or fork replacements hiding
  behind familiar names. All modules resolve through the public proxy
  with sumdb verification (`build.sh` pins `GOSUMDB=sum.golang.org`).
- Direct dependencies are mainstream or declared-function libraries:
  `golang-jwt/jwt/v5`, `jackc/pgx/v5` (Postgres), `google/uuid`,
  `klauspost/compress`, `miekg/dns`, `projectdiscovery/dnsx` (recon),
  `lqqyt2423/go-mitmproxy` (traffic capture — the product's declared MITM
  feature), `modernc.org/sqlite`, `golang.org/x/{crypto,net,text}`.
- **D1 (structural) — `github.com/Autumn-27/norma v0.4.3`**, the original
  author's own agent-framework library, imported by **79 files** across
  `agent/`, `server/`, `llmpool/`, `llmrec/`, `mcphttp/`, `sidequestion/`,
  `traffic/`, and `guard/`. It is the execution core of the tool, and it
  lives outside this repository: our grep-level assurance covers the
  code here, not `norma`'s internals. Auditing `norma` itself (exec/net
  surface, release integrity) is a required follow-up before treating
  this fork as fully audited.
- Versions are recent across the graph; nothing is pinned to an abandoned
  or typosquat-looking name. `modernc.org/sqlite` brings a large
  transpiled-libc dependency tree — supply-chain weight worth noting,
  versions pinned by `go.sum`.

`govulncheck` was **not** run: the audit environment has no Go toolchain
(go 1.26.3 required). Recorded as a pre-release action: install the
toolchain in an isolated environment, run `govulncheck ./...` (compiles,
does not execute the program) and `go vet ./...`, attach output here.

### Web (`web/package.json` / `package-lock.json`)

- All 36 production + 12 dev direct dependencies are mainstream packages
  (Next 16, React 19, Radix, TanStack, Biome, …) with caret ranges;
  installs use `npm ci`, honoring the lockfile's integrity hashes.
- Lockfile provenance verified: **772/772 `resolved` URLs are
  `registry.npmjs.org`** — no git/tarball/private-registry dependencies.
- The `prepare: husky` hook runs `.husky/pre-commit` on contributor
  machines only; its content is benign (theme-preset generation +
  lint-staged).
- **`npm audit --omit=dev` (lockfile-only): 26 vulnerabilities —
  3 critical, 15 high, 8 moderate** over 772 packages. Criticals include
  `next`, `cross-spawn`, and `proxy-addr`; highs include
  `@modelcontextprotocol/sdk`, `body-parser`, `sharp`, `undici`, `qs`,
  `js-yaml`. Almost all are transitive pins inside the declared ranges,
  so a lockfile refresh in the improvements phase should clear most.
  Until then: hygiene debt, not backdoor evidence — but do not expose
  the Next dev server publicly (dev.sh binds locally by design).

Verdict for dependencies: **no typosquats, no rogue sources, no replace
tricks**. Structural caveat is D1 (`norma` trust delegation); actionable
debt is the npm lockfile refresh and the pending Go vulnerability scan.

## Docker

Files read: `Dockerfile`, `docker-compose.yml`, `docker-compose.bench.yml`,
`.dockerignore`.

### Production image/compose

- Image design: slim Python base + recon toolset (ripgrep, nmap, whois,
  dnsutils, netcat, …) + Node 20 + Playwright/Chromium, then a
  **precompiled** artex binary copied from the build context
  (`dist/${TARGETARCH}/artex`, built by CI outside the image). The image
  build itself compiles no project code — good supply-chain hygiene.
- Compose positives: Postgres password is **mandatory**
  (`${POSTGRES_PASSWORD:?...}` — stack refuses to start without it),
  `postgres:16-alpine` pinned, healthcheck-gated startup, the MITM proxy
  port 8788 bound to `127.0.0.1` only, no Docker socket mount, no
  `privileged`/`cap_add`. `.dockerignore` excludes `.env`-style secrets,
  data, and transcripts from the context.

### Findings

- **K1 (medium) — container runs as root.** No `USER` directive; the
  process (with its agent shell tools, inside this container as the
  sandbox) runs as root, and `./data` / `./skills` bind-mount host
  directories. A container escape or agent-tool abuse lands as
  root-in-container with host-writable mounts. A non-root user plus
  dropped caps is the standard hardening (some recon tools want raw
  sockets — grant `NET_RAW` narrowly if needed).
- **K2 (low) — build-time `curl | bash`.** Node 20 comes from
  `curl -fsSL https://deb.nodesource.com/setup_20.x | bash -` (official
  source, build-time only, same pattern as S1 in `install.sh`). Pin or
  checksum for reproducibility.
- **K3 (low-medium) — unpinned `@latest` global installs.**
  `@playwright/mcp@latest @playwright/cli@latest playwright@latest` plus
  `playwright install --with-deps chromium`: every image rebuild
  silently absorbs whatever `@latest` means that day, including a
  compromised release. Pin exact versions.
- **K4 (low) — mutable default image tag.** Compose defaults to
  `autumn27/artex:latest`; deployments should pin `ARTEX_TAG` (and, for
  this fork, the image coordinates follow the F1 repoint decision).
- **K5 (medium-low) — UI/API port published on all interfaces.**
  `8787:8787` binds `0.0.0.0` while the proxy correctly stays on
  localhost. Combined with A1 (no login throttling), a host-exposed
  deployment invites online password guessing. Document localhost /
  reverse-proxy binding as the default posture.
- **K6 (info) — bench compose is inert in base 0.3.15.**
  `docker-compose.bench.yml` references `Dockerfile.bench` and
  `bench/.env`, neither of which exists in the imported tree (verified
  via `git ls-tree`; `.dockerignore` lists `bench/scheduler.py`,
  `bench/entrypoint_v2.sh` etc., i.e. the benchmark harness was never
  shipped). Its `network_mode: host` therefore has no effect today;
  if the harness is ever restored, re-audit this file first.

Verdict for Docker: **no planted backdoor mechanisms** (no extra
entrypoints, no socket mounts, no privileged mode); risks are the
standard container-hardening set (K1/K5) and build reproducibility
(K2/K3/K4).

## Execution surface

Question: where do the agent's shell tools (`Bash`, `shell_open`,
`shell_send`, …) actually run, and what confines them?

### Trace (in-repo boundary)

- **No `os/exec` in agent code** (surface map) and **zero hits for
  "sandbox"** across all Go sources. Tool *implementations* are
  `CoreTool`s from the external library
  `github.com/Autumn-27/norma/tool` (`actool`), including `Bash` and
  `actool.ShellSessionTools()`.
- `server/assembly.go` (`wireTools`/`ToolResolve`) is the policy layer:
  tools are filtered by the DB tools table (enabled + bound to the
  agent), wrapped with metering/decorators, and domain tools are
  injected per binding. DB rows of `kind="shell"` are **inert hints**
  appended to Bash's description — not callable (verified in code).
- Interactive shell sessions are **opt-in per agent**
  (`agents.interactive_shell` flag in DB) and additionally behind
  `actool.InteractiveShellDisabled()` (single call site,
  `assembly.go:312`; definition lives in `norma`, likely an env kill
  switch — unverifiable from this repo).
- Pre-execution controls in-repo: `guard` extracts Bash/`shell_open`/
  `shell_send` commands into the audit log, and `intercept.Judge`
  evaluates DB-configured rules for Bash, `shell_open`, `shell_send`,
  WebFetch, web_search, Write/Edit/MultiEdit by default; `Ask`
  verdicts block on human approval through a pending-approval manager,
  with a configured fail action. All configuration surfaces sit behind
  the operator JWT (auth section).
- Indirect dependencies `creack/pty` + `hinshun/vt10x` in `go.mod`
  strongly suggest `norma` implements shell sessions over a PTY —
  inference only, not verified (see X2).

### Findings

- **X1 (design) — no in-process sandbox; confinement is the
  deployment.** Commands execute with the privileges of the artex
  process itself: on bare metal, the operator's OS user on the host;
  in Docker, root inside the container (K1). This is coherent for a
  single-operator pentesting agent — the shell *is* the product — but
  it means deployment choice is the security boundary: container or
  dedicated lab host, never a daily-driver machine holding unrelated
  credentials. Document this explicitly for fork users.
- **X2 (medium, linked to D1) — execution internals are external.**
  The repo-level trace ends at the ToolResolve/guard/intercept
  boundary; how `norma` spawns, PTY-allocates, times out, and cleans
  up shell processes cannot be verified from this repository.
  Auditing `norma` (pinned v0.4.3) with the same method as this
  report is required to fully close the execution surface.

Verdict for execution: **no hidden execution paths in this codebase** —
the only in-repo process spawns remain the selfupdate smoke test and
the operator-authored custom-tools Python runner (surface map), and
agent shell access is policy-gated, audit-logged, and intercept-checked
before it reaches the external tool library.

## Obfuscation checks

- `unsafe` package: **0 imports** in Go sources (surface map).
  `//go:linkname`: **0 hits** across all `.go` files (this unit) — no
  runtime-linkage tricks to reach unexported symbols.
- Base64: only 5 files, all legitimate webhook/signing use in
  `notify/` and `db/` (surface map); no decode-and-execute pattern
  exists anywhere (no `exec` sink other than the two declared sites).
- Long string literals (>400 chars): 24 occurrences, all concentrated
  in prompt-bearing files (`agent/tools.go`, `finding_workflow.go`,
  `worker.go`, `wrapup.go`, `planner.go`, …) — system-prompt text, the
  expected shape for this codebase, not encoded payloads.
- Hardcoded IPs/domains: egress map (surface map) found only declared
  service endpoints (GitHub, Telegram, LLM/MCP base URLs from operator
  config, operator webhooks), test fixtures, and finding **E1** (a
  realistic IP used as example text in schema descriptions).
- Environment variables: `os.Environ()` passthroughs are the two
  already-flagged sites (selfupdate smoke test F2, custom-tools runner
  E2 context); `TOOL_*` vars of the custom-tools runner are declared
  inputs from the operator's own tool definitions.
- Reflection was not exhaustively swept line-by-line; with no
  `linkname`/`unsafe` and no hidden exec sink, residual obfuscation
  risk is assessed low. Honest limitation, recorded.

Verdict: **no obfuscation layer found** — the code we ship is plain,
readable Go/TypeScript whose behaviors match their names.

## `screenshots/wx.png` divergence

The one unexplained binary change in the cousins' translation commit
(`f457a6d5`) is now explained visually. Both versions extracted and
compared (SHA-256, sizes, direct visual inspection):

| version | bytes | SHA-256 (prefix) | content |
|---|---|---|---|
| ancestor `e6ec5699` (kept in this fork) | 127,851 | `b2e69faa…` | QR code + SecSentry logo; header “微信搜一搜” (WeChat Search) over a green “SecSentry” search bar |
| `artex_acheong08` HEAD | 103,416 | `cd37e699…` | **Same QR code and SecSentry bar**; header re-rendered in English pixel font: “FIND SECSENTRY ON WECHAT” |

Assessment: a marketing banner for the SecSentry WeChat public account.
The QR pattern is visually identical between versions (payload not
machine-decoded in this audit — visual comparison only); the change is
the translation commit re-rendering the banner text into English and
recompressing. **Benign — no hidden data apparent.** Decision for the
improvements phase: keep the ancestor asset, adopt the English
re-render (more consistent with the integral-translation goal), or
drop the third-party promo from this fork's README entirely.

## Consolidated verdict

Scope: the translated base v0.3.15 code in this repository
(`luizrabelo/artex`), static review only — nothing imported was
executed during the audit.

**No backdoor found.** No hidden execution, no covert egress, no
auth bypass, no obfuscation, no rogue dependencies. The update
mechanism is well-built but trusts unsigned upstream releases (F1);
shell/custom-tool execution is operator-privileged by design and
policy-gated (auth/execution sections); supply-chain hygiene items
remain (npm lockfile, unpinned `@latest` installs, `norma`).

Ship-blocking decisions before any public release of this fork:

1. **F1** — repoint selfupdate `Repo` to `luizrabelo/artex` (precedent:
   the Hinln fork) and decide on release signing; until then our
   binaries would update to unsigned upstream builds.
2. **A1 + A2** — login throttling and JWT revocation/rotation on
   password change.
3. **`norma` audit (D1/X2)** — the external same-author library that
   implements agent tool execution; without it the execution surface
   is traced only to the library boundary.
4. **Pre-release scans** — `govulncheck`/`go vet` under Go 1.26.3 and
   an npm lockfile refresh (26 production vulns, mostly transitive).

Everything else (S1–S5, E1–E3, A3–A4, K1–K6, X1) is hardening and
documentation debt tracked for the improvements phase. The RuoJi6
v0.3.39 lineage is explicitly out of scope here and scheduled as a
separate analysis.
