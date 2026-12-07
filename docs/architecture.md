# Architecture

`mail-oracle` is a collection of small, deterministic, independently testable
functions that answer one question well: *is this contact real, and can we prove
it later?* This document explains the four ideas that carry the design.

- [1. The provenance lattice](#1-the-provenance-lattice)
- [2. Rosetta Stone cross-source pairing](#2-rosetta-stone-cross-source-pairing)
- [3. Split web-vs-mail domain verification](#3-split-web-vs-mail-domain-verification)
- [4. Exact verification receipts](#4-exact-verification-receipts)
- [5. Two invariants that hold across modules](#5-two-invariants-that-hold-across-modules)

```text
                    ┌──────────────────────────────────────────────┐
   pure, offline    │  qa_guards        alias_arbiter              │
   hard gates  ───▶ │  - linkedin url   - alias graph              │
                    │  - person name    - discovery pre-gates      │
                    │  - split domain   - bands green/amber/red    │
                    └───────────────┬──────────────────────────────┘
                                    │
                    ┌───────────────▼──────────────────────────────┐
   evidence         │  pattern_oracle                              │
   ranking   ───▶   │  4-tier lattice  +  Rosetta Stone pairing    │
                    └───────────────┬──────────────────────────────┘
                                    │
                    ┌───────────────▼──────────────────────────────┐
   live/pluggable   │  dns_topology     catchall_waterfall         │
                    │  RFC 1035 + DoH   primary → secondary, fv=0  │
                    │  RFC 7505 NullMX  receipts (verbatim, sealed)│
                    └──────────────────────────────────────────────┘
```

## 1. The provenance lattice

The central mistake in email-pattern inference is **flat vote blending**: a
`first.last` guess from a scraped format directory is counted the same as a
`first.last` observed on the company's own contact page. The lattice replaces
that with strict provenance ranking. Evidence is bucketed by where it came from,
and the buckets are consumed in order; a lower tier is only consulted when every
tier above it produced no winner.

```text
tier 1  first-party colleague (person, email) pairs on the domain
tier 2  collision-free Rosetta Stone cross-source votes
tier 3  corroborated format disclosures + structural local parts
tier 4  evidence-backed historical domain patterns
tier 5  {first}@domain fallback (only if 1-4 are empty and unambiguous)
```

Two rules keep the lattice honest:

**Corroboration.** An ambiguous single-token template (`{first}`, `{last}`,
`{f}{l}`) is adopted only with at least `MIN_PATTERN_CORROBORATION` independent
examples. Two-component templates are unambiguous structure and may stand on one
example. Tier 1 is exempt because a first-party pair *is* the ground truth.

**Abstention on a flat tie.** `_pick_tier_winner` sorts by support count, then by
the canonical `ORACLE_TEMPLATE_ORDER`, and only then by the template string. Two
candidates with equal support do not produce a coin flip that looks like
confidence — the lattice resolves deterministically, and a genuine inability to
distinguish produces `tier=0` rather than a guessed address.

Tier 3 is the most security-sensitive tier, because its inputs are
attacker-controllable web snippets. It is **poison-proof** by construction:

- Directory, webmail and platform hosts are stripped from `@domain` scans before
  the snippet is tested for belonging exclusively to the target domain, so a
  snippet that mentions `@other.example` cannot read as a target-domain
  disclosure.
- Masked local parts are parsed by an exact table (`j***.d***` → `{first}.{last}`),
  and a single unpunctuated masked token is rejected outright.
- Structural local parts are matched by anchored full-match regexes, never by
  loose substring containment. A bare alpha local part such as `carlos@` is not
  treated as evidence on its own; it becomes a Tier-2 signal only through the
  Rosetta Stone path.

## 2. Rosetta Stone cross-source pairing

Pattern inference and identity binding are different problems. A pattern says
"this domain formats addresses as `first.last`"; a binding says "this exact
address belongs to this exact person". The Rosetta Stone step computes the
bindings first, then feeds only collision-free results back into the lattice as
Tier-2 votes.

The input is two sets:

- `R` — verified human names (official team pages, registries, confirmed
  profiles).
- `U` — unbound, non-role, non-webmail corporate emails on allowed domains.

The join is deliberately conservative:

1. **Two-component templates bind 1:1.** An email that matches exactly one
   distinct person in `R` produces a direct binding. An email that matches two or
   more people is **never** bound — this is the collision case, e.g. `rob.smith@`
   matching both `Robert Smith` and `Rob Smith`.
2. **Single-token templates never cross pages.** `{first}` and `{last}` are not
   attributed to a person across sources. A `{first}@domain` address is bound
   only when published on the *same* official page as the person, and becomes a
   domain-level Tier-2 vote only when two or more distinct people match cleanly
   with zero competing two-component template. Surnames are treated as
   especially collision-prone (family businesses), so `{last}` is bound only on
   the same page.

Each binding carries its provenance: `source_class="team_page"` for official
pages and `source_class="directory"` for directories, plus the source URL and a
bounded verbatim quote. A direct binding is a claim you can audit, not an
opaque similarity score.

## 3. Split web-vs-mail domain verification

Companies frequently run a marketing site on one domain and mail on another
(`brand.com` vs `brand-mail.com`), or route mail through a Microsoft-365 tenant
slug. Treating every mismatch as fraud loses real contacts; treating every
mismatch as legitimate leaks contacts across organisations. `verify_split_mail_domain`
resolves this with an ordered decision, and returns the **basis** for its verdict:

```text
exact_domain_match            mail domain equals web domain
subdomain_match               shared registrable domain
explicit_allowlist            caller-supplied corroborated allowlist
custom_predicate              caller-supplied predicate
on_page_mailto                mail domain seen in on-page mailto: links
spf_corroborated              SPF include:/redirect=/a:/mx: cross-reference
mx_corroborated               MX points into the mail domain (or shared custom MX,
                              incl. <tenant>.mail.protection.outlook.com)
brand_token_corroborated      opted-in brand-token / acronym evidence
uncorroborated_mismatch       rejected — no evidence ties the domains together
```

Refusals happen *before* any allowance, and there is no allowlist that overrides
them: disposable domains, free webmail and third-party relay/site-host domains
are rejected even if a caller lists them. This ordering matters — it is the
difference between a corroborated allowance and an accidental one.

## 4. Exact verification receipts

A verdict that cannot be reproduced is not evidence. `receipts.py` produces
`mail_oracle_receipt_v1`, an immutable record that pins one exact mailbox to the
verbatim provider payload:

```text
email                     the dispatched, normalized mailbox
provider / request_id     copied verbatim from the payload
request_started_at        gateway observation, timezone-aware UTC
response_received_at      gateway observation, timezone-aware UTC
checked_at_lower_bound    == request_started_at, ONLY when cached is False
freshness_basis           which of the three freshness bases applies
raw_payload               verbatim decoded JSON, bounded
raw_payload_sha256        SHA-256 over the canonical serialization
raw_payload_bytes         byte length of the canonical serialization
```

The receipt is **refused, never repaired**, when:

- the payload contains `NaN` / `Infinity` (canonicalization would diverge from
  what a strict JSON parser reads back),
- `response_received_at < request_started_at` (a clock defect — no time is
  fabricated or reordered; equal stamps are allowed),
- the payload's own mailbox disagrees with the dispatched mailbox,
- the payload is not a JSON object, its `request_id` is missing/malformed, or it
  exceeds the size bound.

`checked_at_lower_bound` is populated only for an explicitly uncached response.
A cached response, or a missing/ambiguous `cached` flag, gets no refresh-qualified
check time, because no observed envelope carries the provider's original check
timestamp. That distinction — *observed at this gateway* versus *claimed by the
provider* — is preserved rather than smoothed over.

## 5. Two invariants that hold across modules

**Fail open on transient DNS.** `dns_topology` emits authoritative Null-MX
(`has_mx=False`) only for an explicit RFC 7505 `0 .`, an authoritative
`NXDOMAIN`, or an authoritative `NOERROR` with empty MX, A and AAAA. Everything
else is `regime="unknown"` and is never cached. A flaky resolver can delay a
decision; it can never reject a domain.

**`fv=0` — zero false-verified.** In `catchall_waterfall`, a mailbox is promoted
only by an explicit high-confidence secondary verdict that is neither disposable
nor role-based. `risky`, `catch_all`, `unknown`, `unavailable` and transport
errors never promote; a secondary `undeliverable` is a hard stop. Optional SMB
role-inbox fallback (`info@`, `office@`, `contact@`) is off by default and,
when enabled, tags itself transparently so the personal-email invariant is
untouched.

Both invariants are expressed as code paths with tests that fail if the ordering
is reversed — see `tests/test_dns_topology.py` and
`tests/test_catchall_waterfall.py`.
