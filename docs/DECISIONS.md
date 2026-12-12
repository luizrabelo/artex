# Decisions

## 2026-12-12 — Base version: v0.3.15 (original)

- **Base:** the v0.3.15 originals — shared ancestor `e6ec56999175...`
  (Autumn-27, 2026-10-07), the last version released by the original author.
  Verified present, as merge-base, in all three cousin clones:
  `ARTEX_RuoJi6` @ `c556195` (832 commits, 927 files),
  `artex_acheong08` @ `f457a6d` (458 commits, 600 files),
  `ARTEX_hinln` @ `f3e3f54` (458 commits, 601 files).
- **Not the base:** RuoJi6 v0.3.39. Its code will be analysed *later*
  (diff against the v0.3.15 ancestor), including verifying the claim that
  it was promised as an original version.
- **Audit scope:** our resulting code — imported from the v0.3.15 originals
  plus our translation and edits — not the cousins' later code.
- **Hinln delta excluded:** its self-update repoint to `Hinln/ARTEX`
  releases is audit evidence only; nothing is ported from it.
- **acheong08 translation:** used as a reference glossary/asset during the
  translation slices, not merged blindly.
- **Translation:** in small, reviewable slices (docs, web UI, backend
  strings, scripts, comments), each slice auditable on its own.

## Translation slice notes

Protocol strings changed by the adopted translation (behavior-affecting,
flagged for the audit / improvements discussion):

- `server` slice (3a): `chatMentionPattern` mention labels changed from
  Chinese category names (漏洞/资产/企业/接口/应用/域名/子域名/服务) to English
  (Finding/Asset/Company/Endpoint/App/Domain/Subdomain/Service). Stored
  mentions carrying Chinese labels will no longer match. Consider a
  bilingual pattern as an improvement.
- Web slice (2c): `UPLOAD_MARKER` changed from `【上传文件（绝对路径）】` to
  `[Uploaded files (absolute paths)]`. Previously appended blocks in stored
  task descriptions will no longer be recognized by the matcher. Consider
  accepting both markers as an improvement.
- **Publishing:** changes land via branches/PRs (reviewable slices), not
  direct pushes to `main`.

## Post-audit compile/test gate (2026-12-12)

First real `go build ./...` + `go vet ./...` + `go test ./...` run
(Go 1.26.3, isolated caches in scratch space):

- **Build:** one inherited compile error in the translated tree
  (`server/finding_retests.go`: a `return actool.Errorf(...)` lost its
  `, nil` during the ZH->EN slice) — fixed in `fix/compile-fixes`.
- **`go vet ./...`:** clean.
- **Tests:** 36 failures classified and addressed in `fix/compile-fixes`:
  translation regressions fixed in code (quota markers incl. restored
  Chinese substrings 余额不足/额度不足/额度已用尽/欠费 plus the English
  balance phrasings; ICP scope detection regained 备案 alongside
  icp/filing; `skillRelPath` returns slash-normalized paths; terminal
  summary default stage no longer doubles "during"); AbortCause short
  texts shortened to the ≤40-rune invariant the tests enforce;
  test-expectation alignments (terminal wording, ICP normalized forms
  per the strip-all `NormalizeICP` design, Telegram footer substring,
  sidequestion estimator fixture size). PG-dependent server fixtures
  (finding-traffic/workflow/notify) now `Skipf` when no database is
  configured, matching the repo convention.
- **Known pre-existing:** 4 sidequestion bounded-compaction tests fail
  identically on the ancestor tree (blame: import commit) — upstream
  tests were never CI-gated. Documented rather than recalibrated
  blindly; compaction-semantics review is separate future work.
- **New unit tests:** login throttler + client IP
  (`server/auth_throttle_test.go`), smoke-test env scrub
  (`selfupdate/smoke_env_test.go`).
- **PG-backed subset** (throwaway `postgres:16-alpine`, `ARTEX_PG_DSN`):
  the full `./server` suite passes after a Windows portability fix in
  the evidence store (directory fsync is unsupported on Windows;
  `evidence/store.go` now skips the dir sync there) and test-string
  alignments to the canonical code messages (`cannot be read from the
  current task`, deepen-intent summary, deleted-conversation error,
  `task_ids count` validation).
- **Docker smoke:** image builds with the pinned layers; container
  runs as uid 10001 (`artex`); compose stack (Postgres + artex) serves
  `/api/health` and the auth init/login flow, with the A1 login
  throttle observed live (5×401 → 429 + `Retry-After`).
- **govulncheck** (Dec 2026 DB): 9 reachable module vulnerabilities
  fixed by upgrading `golang.org/x/net` v0.58.0 → v0.64.0 and
  `github.com/klauspost/compress` v1.18.6 → v1.20.2. The remaining
  reachable findings are Go stdlib issues fixed in go1.26.12; the
  release CI floats `setup-go` "1.26" to the latest patch.
- **Web build:** static export (`next build` with `NEXT_EXPORT=1`)
  passes with all routes prerendered, and the `embedui` binary
  builds/runs with `web/out` staged into `server/webui/dist` (the
  release step).
