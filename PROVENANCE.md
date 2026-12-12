# ARTEX

> **Provenance — read this first.**
> This repository is the result of a code archaeology of three cousin forks,
> followed by a full Chinese-to-English translation and a security audit:
> [ARTEX_RuoJi6](https://github.com/luizrabelo/ARTEX_RuoJi6),
> [artex_acheong08](https://github.com/luizrabelo/artex_acheong08) and
> [ARTEX_hinln](https://github.com/luizrabelo/ARTEX_hinln).
> It is **not** a GitHub fork of any of them: history starts here, on purpose,
> so that translated and audited code can be reviewed commit by commit.
> Full archaeology notes: [docs/ARCHAEOLOGY.md](docs/ARCHAEOLOGY.md).

## Status

**Skeleton phase.** No application code has been imported yet. The work plan:

1. **Archaeology** — map the lineage of the three cousin repos (done, see docs).
2. **Inventory** — count every Chinese string: web UI, Go backend, scripts, docs.
3. **Security audit** — hunt for backdoors *before* running anything.
4. **Translation ZH→EN** — in small, reviewable slices (docs, UI, backend, scripts).
5. **Improvements** — discussed on top of the translated, audited base.

## Lineage (summary)

```
Autumn-27 ARTEX v0.3.15  (2026-10-07, shared ancestor)
├── ARTEX_hinln        +1 commit: release updates pointed to Hinln/ARTEX
├── artex_acheong08    +1 commit: "Translate UI and documentation to English"
└── ARTEX_RuoJi6       evolved independently to v0.3.39 (2026-12-09)
        └── artex (this repo): archaeology + translation + audit
```

Working hypothesis: **RuoJi6 v0.3.39 is the trunk** (most evolved), the
acheong08 translation is reused as a glossary/asset where strings are
unchanged, and the Hinln fork contributes audit evidence (its divergence is
in the self-update path). To be confirmed by the local inventory.

## Security posture

⚠️ **Do not run `install.sh` / `update.sh` / `build.sh` from the source forks.**
Those scripts — and the `selfupdate/` package, which downloads binaries from
GitHub releases — are the first targets of the audit. Nothing inherited will
be executed until the audit report is published in `docs/`.

## License

The three source repos ship an identical `LICENSE` file (GPL-3.0 text).
This project keeps GPL-3.0 and credits the original authors
(Autumn-27, RuoJi6, Hinln, acheong08). See `docs/ARCHAEOLOGY.md`.
