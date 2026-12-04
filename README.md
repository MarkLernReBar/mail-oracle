# mail-oracle

Deterministic email-pattern inference, RFC 1035 mail-topology fingerprinting,
company-alias arbitration and zero-false-verified contact QA gates.

The core is **standard-library only**. Nothing is required at runtime; `pytest`
and `ruff` are the only development extras.

```console
pip install -e ".[dev]"
mail-oracle dns example.com
```

---


## Demo Video

[![Watch mail-oracle demo](assets/demo-poster.png)](assets/demo.mp4)

*[Watch the 15-second interactive product demo (MP4)](assets/demo.mp4)*

## The problem

Email enrichment is where a pipeline quietly invents data. Four failure modes
show up again and again:

1. **Pattern guessing.** "Most companies use `first.last`" produces plausible
   addresses that bounce, because a single wrong guess is indistinguishable from
   a right one until you send.
2. **Flaky resolvers treated as fact.** A transient `SERVFAIL` becomes
   "this domain has no mail", and a real domain is rejected.
3. **Catch-all conflation.** A verifier says `valid` on an accept-everything
   domain, and every address on that domain is marked verified.
4. **Identity drift.** A company's marketing site (`brand.com`) and mail domain
   (`brand-mail.com`) differ, or a LinkedIn row names the wrong employer, and a
   contact gets attached to the wrong organisation.

`mail-oracle` encodes the guards against all four as small, deterministic,
independently testable functions.

## The solution

| Module | Responsibility |
| --- | --- |
| `dns_topology.py` | Async RFC 1035 UDP/TCP fingerprinting with a stdlib DoH fallback, SPF/DMARC/MX provider detection, and the RFC 7505 Null-MX **fail-open** invariant. |
| `pattern_oracle.py` | A strict **4-tier provenance lattice** plus **Rosetta Stone** cross-source pair synthesis. |
| `alias_arbiter.py` | A **company alias graph** from legal/DBA/alternate names + deterministic LinkedIn discovery pre-gates. |
| `catchall_waterfall.py` | A pluggable primary/secondary verifier waterfall with the **`fv=0`** zero-false-verified invariant. |
| `receipts.py` | Immutable, verbatim, hash-sealed verification receipts. |
| `qa_guards.py` | Zero-dependency hard gates: LinkedIn profile URLs, person-name plausibility, split web-vs-mail domain binding, webmail/role classification. |

## Pipeline at a glance

```mermaid
flowchart LR
    A["CompanyAliasSet<br/>legal / DBA / alternate names + domains"]
    B["DNS Mail Topology<br/>RFC 1035 UDP/TCP + DoH · RFC 7505 Null-MX fail-open"]
    C["4-Tier Pattern Lattice<br/>provenance tiers + Rosetta Stone pairing"]
    D["Catch-All Waterfall<br/>fv=0 primary → secondary verifiers"]
    E["Sealed Receipts<br/>verbatim JSON + canonical SHA-256"]
    F["QA Hard Gates<br/>LinkedIn / name / split-domain / role"]

    A --> B --> C --> D --> E --> F
```

## The zero-false-verified guarantee (`fv=0`)

A mailbox is promoted to `verified` **only** by an explicit high-confidence
`deliverable` / `safe_to_send` verdict from a secondary verifier, and only when
that verifier does not flag it disposable or role-based. Everything else —
`risky`, `catch_all`, `unknown`, `unavailable`, a transport error, a timeout —
never promotes. A clean non-catch-all primary verdict never spends a paid
secondary call. A secondary `undeliverable` verdict is a hard stop. The
guarantee is enforced by the invariants in `catchall_waterfall.py` and exercised
by `tests/test_catchall_waterfall.py`.

## The 4-tier pattern lattice

Instead of blending weak signals into one flat vote, evidence is ranked by
provenance and consumed tier by tier; a tier is only consulted when the tier
above produced no winner:

1. **Tier 1 — first-party colleague pairs.** A `(person, email)` pair observed on
   the target domain is the company's own server ground truth. This is the only
   tier that may adopt a pattern from a single example.
2. **Tier 2 — collision-free Rosetta Stone votes.** Cross-source person↔email
   bindings (see below).
3. **Tier 3 — corroborated format disclosures + structural local parts.**
   Poison-proof `@domain` scanning (directory/webmail hosts stripped first),
   masked-template tables, anchored/decoupled prose, and unambiguous two-part
   local parts. An exact tie abstains rather than guessing.
4. **Tier 4 — evidence-backed historical patterns.** A learned domain pattern
   with a recorded support count.
5. **Tier 5 — fallback `{first}@domain`,** used only when Tiers 1-4 are empty
   and the domain has zero competing two-component template.

Every adopted pattern is **corroborated**: an ambiguous single-token template
(`{first}`, `{last}`) needs at least two independent examples, and a flat
vote-count tie within a tier abstains (see `MIN_PATTERN_CORROBORATION`).

## RFC 1035 async DNS + RFC 7505 Null-MX

`dns_topology.py` encodes and decodes raw DNS wire messages itself (UDP with the
TCP length-prefixed fallback on truncation), then falls back to a stdlib
DNS-over-HTTPS JSON query on transient failure.

The **fail-open invariant** is the important part: authoritative Null-MX
(`has_mx=False`) is emitted only for

* an explicit RFC 7505 Null MX (`0 .`),
* an authoritative `NXDOMAIN` (RCODE 3), or
* an authoritative `NOERROR` with empty MX answers *and* authoritative empty A
  and AAAA answers.

Any transient error returns `regime="unknown"`, `has_mx=None`, and is never
cached. Callers therefore fail open to live mailbox verification instead of
rejecting a domain on a flaky resolver.

## Company alias graph

`build_company_alias_set` collects every identity form a company publishes —
canonical name, legal name, DBA, alternate name, parent organisation and
official domains — into normalized `exact_aliases`, `distinctive_stems` and
`domains`. Single common brand words ("Summit", "Premier", "United") are
excluded from stems so a company never matches an unrelated resident of a city
with the same name. `evaluate_linkedin_discovery_row` then applies three
deterministic pre-gates (valid profile URL; plausible human name whose surname
appears in the slug, and which is not matched only inside the person's own name;
no former-employment cue or ended date range) and bands the row
`green` / `amber` / `red`. `amber` is a routing signal, never an admission.

## Split web-vs-mail domain verification

`verify_split_mail_domain` decides whether a mail domain legitimately belongs to
a web domain. It accepts exact matches, same-registrable-domain subdomains,
explicit corroborated allowlists, custom predicates and explicit split-domain
evidence: on-page `mailto:` domains, SPF cross-references, MX corroboration
(including the Microsoft-365 dashed tenant-slug form) and opted-in brand-token /
acronym corroboration. Free webmail, disposable and third-party relay/site-host
domains are never accepted as corporate mail domains, even when accidentally
allowlisted.

## Exact verification receipts

`receipts.py` pins one exact mailbox to the verbatim JSON a provider returned,
with gateway-observed timestamps and a canonical SHA-256 over that JSON. It
refuses — never truncates, normalizes or repairs — a payload containing a
non-finite number (`NaN`/`Infinity`), an inverted observation window, a
provider mailbox that disagrees with the dispatched mailbox, or an oversize
payload. `checked_at_lower_bound` is populated only for an explicitly uncached
response and equals the request start time: a conservative gateway observation,
never a provider-clock claim.

## CLI

```console
mail-oracle dns example.com                 # live mail-topology fingerprint
mail-oracle infer-pattern -i request.json   # resolve a pattern from JSON
mail-oracle audit -i contacts.json          # run QA hard gates
```

`request.json`:

```json
{
  "person_name": "Marcus Bell",
  "domain": "example.com",
  "example_pairs": [
    {"person_name": "Dana Okafor", "email": "dana.okafor@example.com"}
  ]
}
```

`contacts.json`:

```json
[
  {"name": "Dana Okafor", "email": "dana.okafor@example.com",
   "linkedin_url": "https://www.linkedin.com/in/dana-okafor", "web_domain": "example.com"}
]
```

## Offline demo

```console
PYTHONPATH=src python3 examples/demo.py
PYTHONPATH=src python3 examples/demo.py --live-dns example.com
```

The demo is self-contained: synthetic aliases, known colleague emails → lattice
learning, Rosetta Stone pairing, a mocked catch-all waterfall with a sealed
receipt, and a QA audit. Only `--live-dns` touches the network.

## Architecture

See [`docs/architecture.md`](docs/architecture.md) for the provenance lattice,
Rosetta Stone pairing, split-domain verification and receipt design.

## Development

```console
ruff check src tests examples
pytest -v
```

## License

MIT © 2026 Mark Lerner.
