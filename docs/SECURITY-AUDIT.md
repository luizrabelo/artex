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
- [ ] Shell scripts: `install.sh`, `update.sh`, `build.sh`, `start.sh/.bat`,
      `reset-password.sh`, `dev.sh`
- [ ] Execution surface: `agent/`, `intercept/`, `sidequestion/`, `skills/`,
      sandbox/Docker
- [ ] Network egress map: `notify/` webhooks, `llmpool/`, `llmrec/`,
      `llmhttp`-equivalents, `mcphttp/`, `traffic/`, update-check callers
- [ ] Auth surface: `/api/update/*` and other privileged endpoints
- [ ] Dependencies: `go.mod/go.sum`, `web/package-lock.json`
      (`govulncheck` / `npm audit`, typosquat review)
- [ ] Obfuscation checks: base64 blobs, `unsafe`, reflection, hardcoded
      IPs/domains, suspicious env vars
- [ ] `screenshots/wx.png` divergence (binary changed in the cousins'
      translation commit; we kept the ancestor binary)
- [ ] Docker: `Dockerfile`, `docker-compose*.yml` (images, mounts, ports)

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
