# mail-oracle

**Stop blind email guessing that burns sender domains on catch-all MX hosts and misattributed employers.**
`mail-oracle` pairs pure-Python async RFC 1035 DNS and RFC 7505 Null-MX fingerprinting with a 4-tier Rosetta Stone pattern lattice (`>=2` coworker corroboration), a DBA company-alias arbiter, and zero-false-verified (`fv=0`) hash-sealed receipts using only the Python 3.11+ standard library.

[![CI](https://github.com/MarkLernReBar/mail-oracle/actions/workflows/ci.yml/badge.svg)](https://github.com/MarkLernReBar/mail-oracle/actions/workflows/ci.yml)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)
![Tests: 128 passed](https://img.shields.io/badge/tests-128%20passed-brightgreen)
![Deps: stdlib only](https://img.shields.io/badge/deps-stdlib%20only-brightgreen)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

![mail-oracle demo](assets/demo.gif)

[Watch full-resolution MP4](assets/demo.mp4)

## Why standard approaches break

Email enrichment invents addresses whenever weak signals, flaky DNS resolvers, and catch-all hosts are collapsed into a single `valid` bit.

| Failure mode | What naive setups do | What mail-oracle guarantees mechanically |
| --- | --- | --- |
| Blind email pattern guessing | Assume most companies use `first.last` and send into bounced mailboxes that burn sender reputation. | `pattern_oracle.py` ranks evidence across a 4-tier provenance lattice plus Rosetta Stone cross-source pairing, requiring `>=2` corroborating examples (`MIN_PATTERN_CORROBORATION = 2`) and abstaining on ties. |
| Catch-all MX conflation | Mark every guessed address `verified` on an accept-everything host after a primary verifier returns `valid` or `risky`. | `catchall_waterfall.py` enforces `fv=0`. Only an explicit high-confidence secondary `deliverable` or `safe_to_send` verdict (not disposable and not role-based) promotes to `verified`, backed by a SHA-256 sealed receipt. |
| Flaky DNS treated as dead mail | Reject a live domain after a transient `SERVFAIL` or UDP truncation. | `dns_topology.py` runs raw RFC 1035 UDP/TCP with DoH fallback and fails open on transient errors, emitting `has_mx=False` only on authoritative RFC 7505 Null-MX (`0 .`), `NXDOMAIN`, or empty MX plus empty A and AAAA. |
| DBA and LinkedIn identity drift | Match generic brand words or former-employer LinkedIn rows, attaching contacts to unrelated organizations. | `build_company_alias_set` compiles legal, DBA, and alternate names while excluding common brand words, and `evaluate_linkedin_discovery_row` gates profile URLs, surname-in-slug checks, and ended dates into `green`, `amber`, and `red`. |
| Split web-vs-mail domain errors | Reject valid corporate mail domains (`brand-mail.example` vs `brand.example`) or admit webmail hosts through loose allowlists. | `verify_split_mail_domain` verifies on-page `mailto:` links, SPF cross-references, MX tenant slugs, or opted-in brand tokens while blocking free webmail, disposable, and relay hosts even if allowlisted. |

## Verify in 30 seconds

Install the package, run all 128 tests, and run the self-contained offline demo with zero API keys and zero external network calls:

```console
pip install -e ".[dev]"
pytest -q
PYTHONPATH=src python3 examples/demo.py
```

Add `--live-dns example.com` to test live RFC 1035 resolution against a real domain:

```console
PYTHONPATH=src python3 examples/demo.py --live-dns example.com
```

Excerpt from running `PYTHONPATH=src python3 examples/demo.py`:

```text
Discovery pre-gates -> band='green' reason='green_alias_or_domain_match' person='Dana Okafor'

2. Known colleagues -> Tier-1 pattern lattice
{
  "email": "marcus.bell@northstarjoinery.example",
  "template": "{first}.{last}",
  "tier": 1,
  "support": 2
}

3. Rosetta Stone cross-source pairing (R x U)
  dana okafor    -> dana.okafor@northstarjoinery.example  (template={first}.{last}, class=team_page)
  priya raman    -> priya.raman@northstarjoinery.example  (template={first}.{last}, class=team_page)
  domain pattern votes: {'{first}.{last}': 2}
  collision bindings (expected empty): {}

4. Catch-all waterfall (fv=0) with mock verifiers + sealed receipt
  state=verified proof=secondary:mock-specialist
  "raw_payload_sha256": "f695178bf1bb5234e6ab2270d76a885834669464d02f9f5d02df298e264eefc7",

5. Strict QA hard-gate audit
  [PASS] Dana Okafor    -> clean
  [REJECT] info           -> ['person_name:placeholder_name', 'linkedin:company_page_not_person']
  [REJECT] Acme Roofing   -> ['person_name:company_or_role_token']

Pattern lattice summary
  Tier-1 colleague pattern -> marcus.bell@northstarjoinery.example
  Tier-2 Rosetta pattern   -> marcus.bell@northstarjoinery.example (tier 2)
Demo complete.
```

## Architecture and core mechanics

Each stage runs as a pure, dependency-free Python module. Evidence moves strictly forward from identity aliases through DNS fingerprinting, tiered pattern inference, catch-all verification, receipt sealing, and final QA gates.

```mermaid
flowchart LR
    A["CompanyAliasSet<br/>legal / DBA / alternate names + domains"]
    B["DNS Mail Topology<br/>RFC 1035 UDP/TCP + DoH, RFC 7505 Null-MX fail-open"]
    C["4-Tier Pattern Lattice<br/>provenance tiers + Rosetta Stone pairing"]
    D["Catch-All Waterfall<br/>fv=0 primary to secondary verifiers"]
    E["Sealed Receipts<br/>verbatim JSON + canonical SHA-256"]
    F["QA Hard Gates<br/>LinkedIn / name / split-domain / role"]

    A --> B --> C --> D --> E --> F
```

### Module guide

| Module | Responsibility |
| --- | --- |
| `dns_topology.py` | Async RFC 1035 UDP/TCP wire fingerprinting with a stdlib DoH fallback, SPF/DMARC/MX provider detection, and the RFC 7505 Null-MX fail-open invariant. |
| `pattern_oracle.py` | Strict 4-tier provenance lattice plus Rosetta Stone cross-source pair synthesis with `MIN_PATTERN_CORROBORATION = 2`. |
| `alias_arbiter.py` | Company alias graph built from legal, DBA, and alternate names plus deterministic LinkedIn discovery pre-gates. |
| `catchall_waterfall.py` | Pluggable primary and secondary verifier waterfall enforcing the `fv=0` zero-false-verified invariant. |
| `receipts.py` | Immutable, verbatim, canonical SHA-256 hash-sealed verification receipts. |
| `qa_guards.py` | Zero-dependency hard gates for LinkedIn profile URLs, person-name plausibility, split web-vs-mail domain binding, and webmail or role classification. |

### Zero-false-verified guarantee (`fv=0`)

A mailbox promotes to `verified` only when a secondary verifier returns an explicit high-confidence `deliverable` or `safe_to_send` verdict and does not flag the address as disposable or role-based. Every other outcome (`risky`, `catch_all`, `unknown`, `unavailable`, transport error, or timeout) never promotes. A clean non-catch-all primary verdict skips the paid secondary call, and a secondary `undeliverable` verdict stops immediately. `catchall_waterfall.py` enforces this invariant and `tests/test_catchall_waterfall.py` tests every boundary case.

### 4-tier pattern lattice and Rosetta Stone pairing

Instead of blending weak signals into one flat vote, `pattern_oracle.py` ranks evidence by provenance and consults a lower tier only when every higher tier produced no winner:

1. **Tier 1 first-party colleague pairs.** A `(person, email)` pair observed on the target domain is ground truth from the company's own server. This tier is the only one that can adopt a two-component pattern from a single example.
2. **Tier 2 collision-free Rosetta Stone votes.** Verified human names `R` cross-join against unbound corporate emails `U` on allowed domains. Direct bindings emit only for unique 1:1 two-component templates, and any email matching two people is held.
3. **Tier 3 corroborated format disclosures and structural local parts.** Poison-proof `@domain` scanning (stripping directory and webmail hosts first), masked-template tables, anchored prose, and unambiguous two-part local parts vote inside this tier. An exact tie abstains instead of guessing.
4. **Tier 4 evidence-backed historical patterns.** A learned domain pattern with a recorded support count supplies the fallback vote.
5. **Tier 5 fallback `{first}@domain`.** This template applies only when Tiers 1 through 4 are empty and the domain has zero competing two-component templates.

Every non-first-party pattern and every ambiguous single-token template (`{first}`, `{last}`) requires at least two independent corroborating examples (`MIN_PATTERN_CORROBORATION = 2`). A vote-count tie within any tier abstains.

### RFC 1035 async DNS and RFC 7505 Null-MX

`dns_topology.py` encodes and decodes raw DNS wire messages directly over UDP, switches to length-prefixed TCP on truncation, and falls back to a stdlib DNS-over-HTTPS JSON query on transient failure.

Authoritative Null-MX (`has_mx=False`) emits only for three cases:

- An explicit RFC 7505 Null MX record (`0 .`).
- An authoritative `NXDOMAIN` response (RCODE 3).
- An authoritative `NOERROR` with empty MX answers and authoritative empty A and AAAA answers.

Any transient error returns `regime="unknown"` with `has_mx=None` and is never cached. Callers fail open to live mailbox verification instead of discarding a real domain during a resolver outage.

### Company alias graph

`build_company_alias_set` collects every published name form (canonical name, legal name, DBA, alternate name, parent organization, and official domains) into normalized `exact_aliases`, `distinctive_stems`, and `domains`. Common single brand words such as `"Summit"`, `"Premier"`, and `"United"` are excluded from stems so a company never binds to an unrelated firm or city resident. `evaluate_linkedin_discovery_row` then checks three deterministic pre-gates (a valid profile URL, a plausible human name whose surname appears in the slug and is not matched only inside the person's own name, and no former-employment cue or ended date range) and assigns `green`, `amber`, or `red`. `amber` is a routing signal and never an admission.

### Split web-vs-mail domain verification

`verify_split_mail_domain` decides whether a mail domain legitimately belongs to a web domain. It accepts exact matches, same-registrable-domain subdomains, explicit corroborated allowlists, custom predicates, and explicit split-domain evidence including on-page `mailto:` links, SPF cross-references, MX corroboration (including Microsoft 365 dashed tenant slugs), and opted-in brand-token or acronym corroboration. Free webmail, disposable, and third-party relay or site-host domains never pass as corporate mail domains, even when accidentally allowlisted.

### Exact verification receipts

`receipts.py` binds one exact mailbox to the verbatim JSON returned by a provider, alongside gateway-observed timestamps and a canonical SHA-256 digest of that JSON. It refuses without truncating, normalizing, or repairing any payload containing a non-finite number (`NaN` or `Infinity`), an inverted observation window, a provider mailbox disagreeing with the dispatched mailbox, or an oversize body. `checked_at_lower_bound` populates only for an explicitly uncached response and equals the request start time as a conservative gateway observation rather than a provider-clock claim.

## Command line

```console
mail-oracle dns example.com                 # live mail-topology fingerprint
mail-oracle infer-pattern -i request.json   # resolve a pattern from JSON
mail-oracle audit -i contacts.json          # run QA hard gates
```

Example `request.json`:

```json
{
  "person_name": "Marcus Bell",
  "domain": "example.com",
  "example_pairs": [
    {"person_name": "Dana Okafor", "email": "dana.okafor@example.com"}
  ]
}
```

Example `contacts.json`:

```json
[
  {"name": "Dana Okafor", "email": "dana.okafor@example.com",
   "linkedin_url": "https://www.linkedin.com/in/dana-okafor", "web_domain": "example.com"}
]
```

## Development

```console
ruff check src tests examples
pytest -v
PYTHONPATH=src python3 examples/demo.py
```

See [Architecture overview](docs/architecture.md) for the provenance lattice, Rosetta Stone pairing, split-domain verification, and receipt schemas.

<!-- PORTFOLIO_STACK_START -->
## Part of the Proof-Carrying Agents stack

This repository belongs to **Layer 1. Honest perception, prospect intelligence, and grounded decisions** in Mark Lerner's open-source [Proof-Carrying Agents portfolio](https://github.com/MarkLernReBar). Every repository replaces prompt guesswork with a mechanical check you can verify offline.

| Repository | Mechanical guarantee |
| --- | --- |
| [openprospect](https://github.com/MarkLernReBar/openprospect) | Open-source, provider-agnostic B2B prospect research and enrichment plugin for Claude Code, Codex, Cursor, and Antigravity (8 skills, 10 MCP tools) |
| [domain-footprint-probe](https://github.com/MarkLernReBar/domain-footprint-probe) | Zero-LLM operational software fingerprinter, static-plus-XHR inventory counter, zero-eval recipe compiler, and public registry clients |
| [localcrawl](https://github.com/MarkLernReBar/localcrawl) | Self-hosted, SSRF-hardened Firecrawl-compatible API, CLI, Python SDK, and MCP server |
| [conformal-discovery-bandit](https://github.com/MarkLernReBar/conformal-discovery-bandit) | Cold-start conformal threshold calibrator, 4-channel SPRT discovery bandit, and ground-truth-free decision-drift ledger |
| [decision-spec](https://github.com/MarkLernReBar/decision-spec) | YAML decision compiler with selection over generation and conformal calibration |
| [evidence-web](https://github.com/MarkLernReBar/evidence-web) | SSRF DNS-pinned web fetch, HTTP 200 CAPTCHA guards, and CDP render checks |
| [quotebank](https://github.com/MarkLernReBar/quotebank) | Zero-AWS TypeScript HMAC search relays, R2 Page Bank, DO pacer, and 0ms quote verification |
| [fact-truth-spine](https://github.com/MarkLernReBar/fact-truth-spine) | Prompt-injection HTML sanitizer, exact-offset UUIDv5 fact spine, 6-stage eligibility DAG, and 9-dim supply safety |
| **mail-oracle** (this repo) | Pure-Python RFC 1035 DNS topology, 4-tier email lattice, and zero-false-verified QA |
| [measured-osint-skills](https://github.com/MarkLernReBar/measured-osint-skills) | Holdout-measured OSINT agent skills with explicit refusal contracts |
| [mobile-intel-waterfall](https://github.com/MarkLernReBar/mobile-intel-waterfall) | 4-tier early-stop mobile discovery waterfall with cached Twilio Lookup validation |

Explore all 6 layers and the complete 50-repository architecture map on the [MarkLernReBar profile](https://github.com/MarkLernReBar).
<!-- PORTFOLIO_STACK_END -->

## License

MIT License. Copyright (c) 2026 Mark Lerner. See [LICENSE](LICENSE).
