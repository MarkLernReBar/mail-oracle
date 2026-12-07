# Changelog

All notable changes to `mail-oracle` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-03

### Added

- **DNS mail topology** (`dns_topology.py`): async RFC 1035 UDP/TCP fingerprinting
  with the RFC 7766 TCP length-prefixed fallback, a stdlib DNS-over-HTTPS JSON
  fallback, SPF/DMARC/MX provider detection, and the RFC 7505 Null-MX
  **fail-open** invariant (transient errors return `regime="unknown"` and are
  never cached).
- **4-tier pattern lattice** (`pattern_oracle.py`): provenance-ranked pattern
  inference with an abstaining tie rule and the **Rosetta Stone** cross-source
  person↔email pair synthesis.
- **Company alias graph** (`alias_arbiter.py`): normalized `exact_aliases`,
  `distinctive_stems` and `domains` from legal/DBA/alternate names, plus
  deterministic LinkedIn discovery pre-gates (`green` / `amber` / `red`).
- **Catch-all waterfall** (`catchall_waterfall.py`): primary/secondary verifier
  waterfall enforcing the **`fv=0`** zero-false-verified invariant.
- **Sealed receipts** (`receipts.py`): immutable, verbatim, hash-sealed
  verification receipts (`mail_oracle_receipt_v1`) that refuse — never truncate
  or repair — unusable payloads.
- **QA hard gates** (`qa_guards.py`): zero-dependency LinkedIn profile URL
  validation, person-name plausibility, split web-vs-mail domain verification,
  and webmail/role classification.
- **CLI** (`cli.py`): `dns`, `infer-pattern` and `audit` subcommands.
- Offline demo (`examples/demo.py`) and an independent test suite covering the
  lattice, alias arbitration, DNS topology, catch-all waterfall, receipts and QA
  gates.

### Guarantees

- The core is **standard-library only**; `pytest`, `ruff` and `mypy` are the only
  development extras.
- Everything fails open: a flaky resolver or an unusable payload degrades to an
  explicit `unknown` / refusal rather than inventing a verified result.

[0.1.0]: https://github.com/MarkLernReBar/mail-oracle/releases/tag/v0.1.0
