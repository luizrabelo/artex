# Analysis of the RuoJi6 lineage (v0.3.39)

Characterization of `RuoJi6/ARTEX` at HEAD `c556195` (2026-12-09,
"fix(deploy): auto-backup and overwrite conflicting deploy scripts on
git pull"), relative to the shared upstream ancestor `e6ec5699`
(v0.3.15) that this fork is built on. Static reading/grep only —
nothing was built or executed. This is a structural and
security-posture analysis, **not** a line-by-line audit of his delta;
subsystems flagged below would each need a full audit before any part
of them is adopted.

## Scale of the delta

- `git diff e6ec5699..c556195`: **561 files, +119,207 / −8,636 lines**
  (327 added, 234 modified, 0 deleted); ~832 commits of independent
  evolution on top of the ancestor.
- Added files concentrate in `web/` (103), `server/` (89),
  `internal/` (30, new package tree), `db/` (23), `traffic/` (22),
  `agent/` (21), `intercept/` (15), `cmd/` (7).
- Dependencies: Go 1.26.10; new direct deps `gvisor.dev/gvisor`
  (netstack/TUN) and `mvdan.cc/sh/v3` (shell parsing), `x/sys`
  promoted to direct, `go-mitmproxy` bumped. The `norma` pin is
  unchanged (v0.4.3) and the module path is still
  `github.com/Autumn-27/artex`.
- Self-update source repointed to his own repo
  (`selfupdate/github.go:18`: `Repo = "RuoJi6/ARTEX"`) — the same F1
  pattern this fork applies.
- **Translation state:** 467 files still contain Han characters
  (base 0.3.15 had 345). Chinese-first README with an English
  translation (`README_EN.md`); code/UI overwhelmingly Chinese.
  Adopting anything substantive from this lineage is a
  re-translation project of base-code scale.

## On the "original version" question

In-tree evidence does **not** support independent/original authorship,
whatever may have been said externally: git ancestry descends
continuously from `e6ec5699` (merge-base verified during
`docs/ARCHAEOLOGY.md`), the module path and GPL-3.0 `LICENSE` are the
upstream ones, and a full-text search for 原创 ("original") across all
Markdown returns **zero hits** — the tree makes no originality claim.
For this fork the practical consequence is nil: both lineages are
GPL-3.0 derivatives of the same ancestor, attribution chain intact
either way.

## What he built (architecture deltas)

1. **Dual-edition deployment** ("standalone" vs "sandbox", commit
   `07309e4`): `Dockerfile.gateway` + `Dockerfile.sandbox`,
   `cmd/artex-gateway`, and `internal/{sandbox,dockerproxy,
   httpidentity,toolguard,webfetch}` + `llmhttp/`.
2. **Sandboxed agent execution** (`9c43e69`, `978c3e3`): worker/chat
   tool execution isolated inside Docker containers, managed through
   a hardened **docker-socket-proxy** (token auth, sandbox policy,
   internal-network isolation) — his answer to this fork's finding
   X1 (no in-process sandbox). Bash execution moved in-repo:
   `internal/toolguard/{bash,background}.go` are now the `exec` sites
   (routing into the sandbox), replacing the norma-side path.
3. **TUN/netstack transparent gateway** (`d786de9`, `gvisor` dep):
   `cmd/artex-gateway` programs `iptables`/`ip rule` (the only new
   `exec` family: networking setup, root-only by nature) and enforces
   egress controls with `CAP_NET_RAW` hardening.
4. **HTTP BasicAuth gate** (`server/basic_auth.go`): an optional
   additional gate in front of the API, with cookie sessions.
   Exemptions: `/api/internal/*` (gateway↔core service routes) and
   `/api/internal/gateway/*` is also exempt from the JWT
   `requireAuth` (`server/auth.go:123`). The internal-path check uses
   `path.Clean` anti-traversal (`basic_auth.go:130-134`) and commits
   pin internal networks so `:8787` is never published via the sandbox
   bridge (`ffd4dc9`). **Flag:** the internal API's trust rests
   entirely on network isolation; if the sandbox/gateway network is
   ever miswired, those routes are unauthenticated RPC. Needs a deep
   audit before adoption.
5. **Aggressive self-updating deploy scripts.** His `update.sh`
   (~250 lines) auto-backs-up (`umask 077`, `cp -Rp`) and **overwrites
   conflicting local deploy scripts/configs** when they block
   `git pull --ff-only` (lines 30, 83–112), then **re-executes the
   just-pulled `update.sh`** (`exec bash ./update.sh`,
   `ARTEX_UPDATE_REEXEC=1`, line 162). Coherent for a single-maintainer
   self-hosted deployment, but the trust anchor is "whatever the git
   remote tip contains, run as the operator next update". **Do not
   adopt this pattern in this fork** — it removes the human review
   step our base `update.sh` keeps.
6. **Product features:** ScopeSentry asset sync (interop with
   Autumn-27's other project), AegisHook-style approval-detail UI,
   release-triggered mock-demo deployment to Vercel
   (`NEXT_PUBLIC_MOCK`, his infra), outbound-HTTP browser-UA
   randomization / removal of tool identifiers in request headers
   (`171db40`, `17c2fc5` — recon fingerprint management; consistent
   with the product's purpose, dual-use by nature).

## Execution map at his HEAD (non-test `exec` sites)

Beyond the inherited sites (selfupdate smoke test, custom-tools
Python runner — both still present), the delta adds: gateway
networking (`iptables`/`ip`, `cmd/artex-gateway`), in-repo tool
execution (`internal/toolguard`, incl. `/bin/ps` process accounting
and Windows `taskkill`), and in-repo MCP stdio spawning
(`server/mcpstdio.go:140`). No covert or unexplained sinks were
evident at grep level; the risk profile is concentrated in the
*privileged* nature of the new surfaces (root networking, docker
socket mediation, unauthenticated internal RPC), not in hidden code
paths.

## Security posture vs our base (summary)

| area | his v0.3.39 | our translated base |
|---|---|---|
| agent execution confinement | Docker sandbox via socket-proxy (stronger, if correct) | process privileges; deployment is the boundary (X1) |
| auth | JWT + optional BasicAuth gate; internal routes exempt (network-trust) | JWT single-operator; A1/A2 now fixed in this fork |
| updater | git-pull self-modifying scripts (re-exec + overwrite) | ask-first ff-pull; signed-release downloads (F1 noted) |
| egress | TUN gateway w/ controls (new root surface) | config-directed; notify dialer anti-SSRF |
| translation | Chinese-first (467 Han files) | integral EN (gate-verified) |

## Verdict and recommendations

Serious, large engineering effort — and a legitimate GPL descendant —
but **not a drop-in upgrade path**. If specific subsystems are ever
to be ported, the candidates in rough value order are: (1) the
sandbox execution model (`internal/sandbox` + `internal/dockerproxy`
policy), (2) the BasicAuth gate, (3) shell-parse-based guarding
(`mvdan/sh` in `toolguard`), (4) gateway egress controls. Each is
security-critical, each is currently entangled with the dual-edition
deployment machinery and Chinese-language code, and each requires its
own line-level audit (in the style of `docs/SECURITY-AUDIT.md` +
`docs/NORMA-AUDIT.md`) before adoption. Explicitly **not** to port:
the self-modifying `update.sh` pattern and the unauthenticated
`/api/internal/*` trust model as-is.

No backdoor evidence was found at characterization level. A full
anti-backdoor audit of the 561-file delta remains future work,
triggered only if porting of a subsystem is actually undertaken.
