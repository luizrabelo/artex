# Archaeology of the three cousin repos

Snapshot taken 2026-12-12 via the GitHub API. All three are forks of the
same project (original author: **Autumn-27**). Stack: **Go** backend +
**Next.js** frontend (`web/`) + Postgres + Docker deployment.

## The three cousins

| Repo | HEAD | Date | Version | Unique delta over the ancestor |
|---|---|---|---|---|
| `ARTEX_RuoJi6` | `c5561957` | 2026-12-09 | v0.3.39 | Independent evolution: ~24 releases past v0.3.15. Adds `internal/`, `llmhttp/`, `Dockerfile.gateway`, `Dockerfile.sandbox`, `HTTP_USER_AGENT.md`, `README_EN.md`; much larger `docker-compose.yml` (9.0 KB vs 1.6 KB) and `.env.example` (3.3 KB vs 0.4 KB). Author: ji ruo / RuoJi6. |
| `artex_acheong08` | `f457a6d5` | 2026-10-09 | v0.3.15 + translation | One mega-commit: "Translate UI and documentation to English (#1)" (Copilot SWE agent + acheong08). **This is our translation asset** — but it targets the old v0.3.15 strings only. |
| `ARTEX_hinln` | `f3e3f54b` | 2026-10-08 | v0.3.15 + 1 fix | One commit: "fix: use Hinln/ARTEX for authenticated release updates" — repoints the **self-update release source**. Audit evidence, not code to port. |

Shared ancestor: Autumn-27, `docs(changelog): 定版 0.3.15` (`e6ec5699`,
2026-10-07) — present in the history of both `hinln` and `acheong08`
(identical SHA in both), confirming the common base.

## Structural evidence

- Identical root layout in all three: `agent/ cmd/ config/ db/ docs/
  enrich/ evidence/ guard/ intercept/ llmpool/ llmrec/ mcphttp/ notify/
  report/ screenshots/ selfupdate/ server/ sidequestion/ skills/ traffic/
  web/` plus `install.sh`, `update.sh`, `build.sh`, `start.sh/.bat`,
  `reset-password.sh`, `go.mod`.
- `go.mod` blob is identical in `acheong08` and `hinln`
  (`ae5052e06c2f...`) but differs in `RuoJi6` (`d74a23ab4c90...`) —
  consistent with an independent dependency evolution.
- Root `LICENSE` blob is identical in all three (`be3f7b28...`, 34,523
  bytes — GPL-3.0 text). `web/LICENSE` differs (1,076 bytes, frontend
  template license) and must be handled separately.
- `web/` is a Next.js app (`next.config.mjs`, `package-lock.json`,
  `web/src/`). `package.json` differs between RuoJi6 (2,928 B) and
  acheong08 (2,332 B): newer frontend deps in RuoJi6.
- RuoJi6's `selfupdate/` is larger, with `bootstrap.go`, `stage.go`,
  `github.go` and tests; its latest commit reworks `update.sh` to
  auto-backup and overwrite deploy scripts on `git pull` — audit priority.

## Audit hotspots (backdoor hunt)

1. `selfupdate/` — downloads and stages release binaries (which repo?
   checksum/signature verification? proxy handling?).
2. `install.sh`, `update.sh`, `build.sh`, `reset-password.sh` —
   `curl | sh` patterns, overwrites on pull, credential handling.
3. `agent/`, `intercept/`, `sidequestion/`, `skills/` — command execution
   surface (this is, by design, an offensive/defensive automation tool:
   the audit must map *intended* exec vs *hidden* exec).
4. `notify/` — outbound webhooks (DingTalk/Feishu/WeCom/SMTP): where can
   data leave the machine?
5. `llmpool/`, `llmrec/`, `llmhttp/`, `mcphttp/` — LLM endpoints, keys,
   telemetry.
6. `Dockerfile*`, `docker-compose*.yml` — images, mounts (docker socket?),
   ports, `sandbox/` escape surface.
7. Dependencies: `go.mod/go.sum` and `web/package-lock.json` vs
   `govulncheck` / `npm audit`; look for typosquatted or private modules.
8. Obfuscation checks: base64 blobs, `unsafe`, `plugin`, reflection,
   hardcoded IPs/domains, strange env vars.

## Proposed strategy

- **Trunk:** RuoJi6 @ `c5561957` (v0.3.39).
- **Translation asset:** diff acheong08's translation commit against the
  v0.3.15 Chinese original → ZH→EN glossary; apply where RuoJi6 strings
  are unchanged; translate the v0.3.16→v0.3.39 deltas fresh.
- **Hinln:** do not port its release URL. Our `selfupdate` must point to
  `luizrabelo/artex` releases — or be disabled by default — after audit.
- **Unknowns for the local phase:** exact Han-character inventory per
  directory/file type; residual Chinese in acheong08; whether RuoJi6's
  UI strings are still Chinese despite `README_EN.md`.
