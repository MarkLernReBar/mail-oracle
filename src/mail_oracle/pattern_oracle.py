"""Domain email-pattern oracle and Rosetta Stone cross-source pair synthesiser.

Two mechanisms, both pure and deterministic:

**Mechanism 1 — the strict 4-tier provenance lattice.**
Rather than blending every weak signal into one flat vote, evidence is ranked by
provenance and consumed tier by tier:

1. *Tier 1* — first-party/public colleague ``DomainExamplePair``s on the target
   domain (the company's own server is ground truth).
2. *Tier 2* — collision-free Rosetta Stone cross-source votes (see below).
3. *Tier 3* — corroborated public email-format disclosures (poison-proof
   ``@domain`` scanning, masked-template tables, anchored/decoupled prose) plus
   unambiguous two-part structural local parts.
4. *Tier 4* — evidence-backed historical patterns from a domain memory store.
5. *Tier 5* — fallback ``{first}@domain`` only when Tiers 1-4 are empty and the
   domain has zero competing two-component template.

A tier is only consulted when the one above it produced no winner, and a winner
is only adopted when it is *corroborated*: an ambiguous single-token template
(``{first}``/``{last}``) or a non-first-party pattern needs at least
``MIN_PATTERN_CORROBORATION`` supporting examples. A flat vote-count tie inside a
tier abstains rather than guessing.

**Mechanism 2 — Rosetta Stone cross-source pairing.**
Verified human names ``R`` are cross-joined against unbound corporate emails
``U`` on the allowed domains. A direct person<->email binding is emitted only for
a uniquely 1:1 two-component template; an email that matches two or more distinct
people is never bound. Single-token local parts are never attributed across
pages — ``{first}`` becomes a Tier-2 domain signal only when two or more distinct
people match cleanly and no competing two-component template exists.
"""

from __future__ import annotations

import re
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Literal
from urllib.parse import urlsplit

from ._normalize import (
    FREE_WEBMAIL_DOMAINS,
    ORACLE_TEMPLATE_ORDER,
    ROSETTA_SPECIFICITY_ORDER,
    TWO_COMPONENT_TEMPLATES,
    alpha_stem,
    clean_domain,
    clean_email,
    infer_template_from_name_email,
    is_generic_email,
    normalize_email,
    render_template,
    split_first_last,
)

__all__ = [
    "MIN_PATTERN_CORROBORATION",
    "PatternOracleResult",
    "RosettaBinding",
    "RosettaEmail",
    "RosettaPerson",
    "RosettaResult",
    "extract_non_directory_at_domains",
    "infer_template_strict",
    "is_format_directory_url",
    "is_placeholder_example_email",
    "normalize_snippet_email_spacing",
    "parse_masked_email_template",
    "render_oracle_template",
    "resolve_domain_pattern",
    "synthesize_rosetta_stone_pairs",
]

# A pattern must be supported by at least this many examples before it is
# adopted, unless it is Tier-1 first-party ground truth or a unique 1:1 pairing.
MIN_PATTERN_CORROBORATION = 2

# Directory / platform / webmail / press hosts stripped from ``@domain`` snippet
# scans before deciding whether the snippet belongs exclusively to the target.
DIRECTORY_HOST_BLOCKLIST: frozenset[str] = frozenset(
    {
        *FREE_WEBMAIL_DOMAINS,
        "theorg.com",
        "glassdoor.com",
        "indeed.com",
        "prnewswire.com",
        "businesswire.com",
        "globenewswire.com",
        "bizapedia.com",
        "corporationwiki.com",
        "alignable.com",
        "houzz.com",
        "rocketreach.co",
        "rocketreach.com",
        "zoominfo.com",
        "zoominfo.co",
        "signalhire.com",
        "lusha.com",
        "lusha.co",
        "apollo.io",
        "apollo.com",
        "linkedin.com",
        "bbb.org",
        "bbb.com",
        "contactout.com",
        "leadiq.com",
        "kaspr.io",
        "hunter.io",
        "hunter.com",
        "emailhunter.co",
        "snov.io",
        "seamless.ai",
        "clearbit.com",
        "adapt.io",
        "owler.com",
        "crunchbase.com",
        "dnb.com",
        "manta.com",
        "yelp.com",
        "facebook.com",
        "twitter.com",
        "x.com",
        "instagram.com",
        "google.com",
        "youtube.com",
        "email-format.com",
        "aeroleads.com",
        "skrapp.io",
        "wiza.co",
        "lead411.com",
        "findymail.com",
        "salesql.com",
        "getprospect.com",
        "tomba.io",
        "anymailfinder.com",
        "voilanorbert.com",
        "prospeo.io",
        "dropcontact.com",
        "leadgibbon.com",
        "neverbounce.com",
        "zerobounce.net",
        "bookyourdata.com",
        "datanyze.com",
        "kendoemailapp.com",
        "getemail.io",
        "example.com",
        "domain.com",
        "company.com",
        "email.com",
    }
)

_FORMAT_DIRECTORY_HOSTS: frozenset[str] = frozenset(
    {
        "rocketreach.co",
        "rocketreach.com",
        "leadiq.com",
        "neverbounce.com",
        "seamless.ai",
        "prospeo.io",
        "contactout.com",
        "signalhire.com",
        "email-format.com",
        "hunter.io",
        "hunter.com",
        "apollo.io",
        "apollo.com",
        "lusha.com",
        "lusha.co",
        "zoominfo.com",
        "zoominfo.co",
        "wiza.co",
        "kaspr.io",
        "snov.io",
        "skrapp.io",
        "tomba.io",
        "findymail.com",
        "anymailfinder.com",
    }
)

_PLACEHOLDER_EXAMPLE_LOCALS: frozenset[str] = frozenset(
    {
        "jane.doe",
        "john.doe",
        "jane_doe",
        "john_doe",
        "jane-doe",
        "john-doe",
        "doe.jane",
        "doe_jane",
        "doe-jane",
        "doe.john",
        "doe_john",
        "doe-john",
        "janedoe",
        "johndoe",
        "jdoe",
        "j.doe",
        "j_doe",
        "j-doe",
        "jane.smith",
        "john.smith",
        "jane_smith",
        "john_smith",
        "jane-smith",
        "john-smith",
        "smith.jane",
        "smith_jane",
        "smith-jane",
        "smith.john",
        "smith_john",
        "smith-john",
        "janesmith",
        "johnsmith",
        "jsmith",
        "j.smith",
        "first.last",
        "first_last",
        "first-last",
        "firstlast",
        "flast",
        "f.last",
        "f_last",
        "f-last",
        "firstl",
        "first.l",
        "first_l",
        "first-l",
        "last.first",
        "last_first",
        "last-first",
        "first",
        "last",
        "firstname",
        "lastname",
        "firstname.lastname",
        "firstname_lastname",
        "first_name",
        "last_name",
        "yourname",
        "your.name",
        "your_name",
        "example",
        "sample",
        "doe",
        "smith",
    }
)

_NON_PERSON_STRUCTURAL_PARTS: frozenset[str] = frozenset(
    {
        "sales",
        "info",
        "support",
        "service",
        "services",
        "customer",
        "customers",
        "client",
        "clients",
        "office",
        "admin",
        "administrator",
        "billing",
        "accounts",
        "account",
        "accounting",
        "dispatch",
        "estimate",
        "estimates",
        "quotes",
        "quote",
        "orders",
        "order",
        "parts",
        "fleet",
        "shop",
        "maintenance",
        "repair",
        "careers",
        "career",
        "jobs",
        "job",
        "hr",
        "human",
        "resources",
        "marketing",
        "media",
        "press",
        "news",
        "events",
        "legal",
        "privacy",
        "security",
        "compliance",
        "safety",
        "quality",
        "operations",
        "ops",
        "projects",
        "project",
        "team",
        "staff",
        "people",
        "contact",
        "contacts",
        "hello",
        "mail",
        "email",
        "web",
        "webmaster",
        "tech",
        "help",
        "desk",
        "front",
        "guest",
        "guests",
        "owner",
        "owners",
        "rental",
        "rentals",
        "booking",
        "reservations",
        "property",
        "properties",
        "leasing",
        "concierge",
        "general",
        "inquiry",
        "inquiries",
        "finance",
        "payroll",
        "purchasing",
        "vendor",
        "vendors",
        "partner",
        "partners",
        "noreply",
        "reply",
        "group",
        "management",
        "mgmt",
        "solutions",
        "systems",
        "corp",
        "inc",
        "llc",
        "commercial",
        "residential",
        "industrial",
        "moving",
        "storage",
        "freight",
        "trucking",
        "logistics",
        "hospitality",
        "hotel",
        "resort",
        "vacation",
        "vacations",
        "warranty",
        "claims",
        "shipping",
        "receiving",
        "warehouse",
        "design",
        "engineering",
        "construction",
        "install",
        "installation",
        "supply",
        "supplies",
    }
)

_KNOWN_TLDS: frozenset[str] = frozenset(
    {
        "com",
        "net",
        "org",
        "io",
        "co",
        "us",
        "ca",
        "uk",
        "au",
        "nz",
        "biz",
        "info",
        "edu",
        "gov",
        "ai",
        "app",
        "dev",
        "me",
        "tv",
        "de",
        "fr",
        "nl",
        "es",
        "it",
        "ch",
        "se",
        "no",
        "ie",
        "sg",
        "hk",
        "jp",
        "in",
        "mx",
        "br",
        "za",
        "pro",
        "xyz",
        "agency",
        "group",
        "tech",
        "cloud",
        "systems",
        "solutions",
        "services",
        "email",
        "example",
    }
)

_STOP_BEFORE_AT_TOKENS: frozenset[str] = frozenset(
    {
        "at",
        "email",
        "emails",
        "mail",
        "contact",
        "send",
        "to",
        "us",
        "or",
        "and",
        "the",
        "is",
        "are",
        "for",
        "from",
        "via",
        "format",
        "formats",
        "pattern",
        "address",
        "addresses",
        "ex",
        "eg",
        "like",
        "example",
        "examples",
        "with",
    }
)


def normalize_snippet_email_spacing(text: str) -> str:
    """Repair spaces search engines insert around ``@``, ``.`` and format tokens."""
    if not text:
        return ""
    s = re.sub(
        r"(@[A-Za-z0-9.-]+\.(?:com|net|org|io|co|us|ca|uk|au|biz|info|edu|gov|ai|eu|es|de|fr|nl|nz))(?=[A-Z])",
        r"\1 ",
        str(text),
    )

    def _collapse_bracket(m: re.Match[str]) -> str:
        inner = re.sub(r"\s+", " ", m.group(1)).strip()
        return "[" + inner + "]"

    def _collapse_brace(m: re.Match[str]) -> str:
        inner = re.sub(r"\s+", " ", m.group(1)).strip()
        return "{" + inner + "}"

    s = re.sub(
        r"\[\s*([A-Za-z][A-Za-z0-9 _.-]{0,24}?)\s*\]",
        _collapse_bracket,
        s,
    )
    s = re.sub(
        r"\{\s*([A-Za-z][A-Za-z0-9 _.-]{0,24}?)\s*\}",
        _collapse_brace,
        s,
    )
    s = re.sub(r"(\][._-])\s+(\[)", r"\1\2", s)
    s = re.sub(r"(\}[._-])\s+(\{)", r"\1\2", s)
    s = re.sub(
        r"@\s*([A-Za-z0-9-]+(?:\s*\.\s*[A-Za-z0-9-]+){1,4})\b",
        lambda m: "@" + re.sub(r"\s*\.\s*", ".", m.group(1)),
        s,
    )

    def _glue_before_at(m: re.Match[str]) -> str:
        tok = m.group(1)
        if tok.lower().strip("[](){}") in _STOP_BEFORE_AT_TOKENS:
            return m.group(0)
        return f"{tok}@{m.group(2)}"

    return re.sub(
        r"(?<![A-Za-z0-9._%+-])([A-Za-z0-9*\]\)}][A-Za-z0-9._%+\-*\[\](){}]{0,40})\s+@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)",
        _glue_before_at,
        s,
    )


def _is_directory_or_platform_host(host: str) -> bool:
    h = clean_domain(host)
    if not h:
        return True
    return any(h == blk or h.endswith("." + blk) for blk in DIRECTORY_HOST_BLOCKLIST)


_AT_DOMAIN_RE = re.compile(r"@([a-z0-9.-]+\.[a-z]{2,15})")
_LOCAL_DELIM_RE = re.compile(r"[._-]+")
_SNIPPET_CLAUSE_SPLIT_RE = re.compile(r"(?<=[.!?])\s+|[;\n]+")
_PCT_RE = re.compile(r"(\d{1,3}(?:\.\d+)?)\s*%")


def extract_non_directory_at_domains(snippet: str) -> set[str]:
    """Extract ``@domain`` hosts from ``snippet`` with directory/platform hosts stripped."""
    norm = normalize_snippet_email_spacing(snippet).lower()
    raw = {clean_domain(m) for m in _AT_DOMAIN_RE.findall(norm)}
    return {d for d in raw if d and not _is_directory_or_platform_host(d)}


def is_format_directory_url(url: str) -> bool:
    """True when ``url`` is an email-format directory that publishes templates, not staff."""
    raw_host = (urlsplit(url or "").netloc or "").split("@")[-1].split(":")[0].lower()
    if raw_host.startswith("www."):
        raw_host = raw_host[4:]
    if not raw_host:
        return False
    return any(raw_host == h or raw_host.endswith("." + h) for h in _FORMAT_DIRECTORY_HOSTS)


def is_placeholder_example_email(email: str) -> bool:
    """True when ``email`` uses a synthetic example/template local part."""
    cleaned = normalize_email(email)
    if not cleaned or "@" not in cleaned:
        return False
    return cleaned.split("@", 1)[0] in _PLACEHOLDER_EXAMPLE_LOCALS


def parse_masked_email_template(local_part: str) -> str | None:
    """Parse an exact masked local part into a template, or ``None``.

    ``j***.d***`` -> ``{first}.{last}``; ``j.d***`` -> ``{f}.{last}``;
    ``john.d***`` -> ``{first}.{last}``; ``j***_d***`` -> ``{first}_{last}``;
    a single unpunctuated masked token (``j***``) is rejected.
    """
    loc = (local_part or "").strip().lower()
    if not loc or "*" not in loc:
        return None
    if re.fullmatch(r"[a-z]\*{2,}", loc) or re.fullmatch(r"[a-z]{2,}\*{1,}", loc):
        return None
    if re.fullmatch(r"[a-z]\*+\.[a-z]\*+", loc):
        return "{first}.{last}"
    if re.fullmatch(r"[a-z]\.[a-z]\*+", loc):
        return "{f}.{last}"
    if re.fullmatch(r"[a-z]{2,}\.[a-z]\*+", loc):
        return "{first}.{last}"
    if re.fullmatch(r"[a-z]\*+_[a-z]\*+", loc) or re.fullmatch(r"[a-z]{2,}_[a-z*]{2,20}", loc):
        return "{first}_{last}"
    if re.fullmatch(r"[a-z]_[a-z*]{2,20}", loc):
        return "{f}_{last}"
    if re.fullmatch(r"[a-z]\*+-[a-z]\*+", loc) or re.fullmatch(r"[a-z]{2,}-[a-z*]{2,20}", loc):
        return "{first}-{last}"
    if re.fullmatch(r"[a-z]-[a-z*]{2,20}", loc):
        return "{f}-{last}"
    if re.fullmatch(r"[a-z]\*+\.[a-z]", loc):
        return "{first}.{l}"
    if re.fullmatch(r"[a-z]\*+_[a-z]", loc):
        return "{first}_{l}"
    if re.fullmatch(r"[a-z]\*+-[a-z]", loc):
        return "{first}-{l}"
    return None


def infer_template_strict(first_name: str, last_name: str, email: str) -> str | None:
    """Strictly infer an exact local-part template, including ``{f}``/``{l}`` and nicknames."""
    return infer_template_from_name_email(first_name, last_name, email)


def render_oracle_template(first_name: str, last_name: str, domain: str, template: str) -> str | None:
    """Render an oracle template for a person at a domain."""
    return render_template(first_name, last_name, domain, template)


# ── Mechanism 2: Rosetta Stone cross-source pair synthesis ───────────────────


@dataclass(frozen=True)
class RosettaPerson:
    """A verified human person in the name set ``R``."""

    name: str
    source_urls: tuple[str, ...] = ()
    is_official: bool = False


@dataclass(frozen=True)
class RosettaEmail:
    """An unbound non-role, non-webmail corporate email in the email set ``U``."""

    email: str
    source_url: str
    quote: str
    is_official_page: bool = False


@dataclass(frozen=True)
class RosettaBinding:
    """A collision-free Rosetta Stone person-to-email binding."""

    person_name: str
    email: str
    domain: str
    template: str
    source_url: str
    quote: str
    source_class: Literal["team_page", "directory"]
    is_official_page: bool

    @property
    def reason_tag(self) -> str:
        return f" [rosetta: {self.person_name}]"


@dataclass(frozen=True)
class RosettaResult:
    """Output of Rosetta Stone ``R x U`` synthesis."""

    direct_bindings_by_person: dict[str, RosettaBinding] = field(default_factory=dict)
    pattern_pairs: tuple[RosettaBinding, ...] = ()
    tier2_template_votes: dict[str, dict[str, int]] = field(default_factory=dict)
    fallback_official_first_domains: frozenset[str] = frozenset()


def _is_valid_two_component_binding(first: str, last: str, template: str) -> bool:
    if template not in TWO_COMPONENT_TEMPLATES:
        return False
    f_stem = alpha_stem(first)
    l_stem = alpha_stem(last)
    if template in {"{f}{last}", "{f}_{last}", "{f}-{last}", "{last}{f}"} and len(l_stem) < 3:
        return False
    if template in {"{first}{l}", "{first}.{l}", "{first}_{l}", "{first}-{l}"} and len(f_stem) < 3:
        return False
    return len(f_stem) >= 2 and len(l_stem) >= 2


def synthesize_rosetta_stone_pairs(
    people: Sequence[RosettaPerson],
    unbound_emails: Sequence[RosettaEmail],
    *,
    allowed_domains: Collection[str],
) -> RosettaResult:
    """Cross-join verified names ``R`` against unbound corporate emails ``U``.

    Enforces strict 1:1 uniqueness for two-component direct bindings and blocks
    cross-page single-token attribution.
    """
    dom_set = {clean_domain(d) for d in allowed_domains if clean_domain(d)}
    if not dom_set or not people or not unbound_emails:
        return RosettaResult()

    dedup_people: dict[str, tuple[RosettaPerson, str, str]] = {}
    for p in people:
        fn, ln = split_first_last(p.name)
        if len(alpha_stem(fn)) < 2 or len(alpha_stem(ln)) < 2:
            continue
        pkey = p.name.strip().casefold()
        if pkey not in dedup_people:
            dedup_people[pkey] = (p, fn, ln)
        else:
            prev_p, pfn, pln = dedup_people[pkey]
            merged = tuple(dict.fromkeys([*prev_p.source_urls, *p.source_urls]))
            dedup_people[pkey] = (
                RosettaPerson(name=prev_p.name, source_urls=merged, is_official=prev_p.is_official or p.is_official),
                pfn,
                pln,
            )

    clean_emails: dict[str, RosettaEmail] = {}
    for ue in unbound_emails:
        em = normalize_email(ue.email)
        if not em or "@" not in em or is_generic_email(em):
            continue
        local, em_dom = em.split("@", 1)
        if len(local) < 3 or em_dom not in dom_set:
            continue
        if em not in clean_emails or (ue.is_official_page and not clean_emails[em].is_official_page):
            clean_emails[em] = RosettaEmail(
                email=em, source_url=ue.source_url, quote=ue.quote or em, is_official_page=ue.is_official_page
            )

    if not dedup_people or not clean_emails:
        return RosettaResult()

    two_comp_by_email: dict[str, list[tuple[str, RosettaPerson, str, RosettaEmail]]] = {}
    single_by_email: dict[str, list[tuple[str, RosettaPerson, str, RosettaEmail]]] = {}
    for em, ue in clean_emails.items():
        for pkey, (person, fn, ln) in dedup_people.items():
            tmpl = infer_template_strict(fn, ln, em)
            if not tmpl:
                continue
            if _is_valid_two_component_binding(fn, ln, tmpl):
                two_comp_by_email.setdefault(em, []).append((pkey, person, tmpl, ue))
            elif tmpl in {"{first}", "{last}"}:
                single_by_email.setdefault(em, []).append((pkey, person, tmpl, ue))

    spec_rank = {t: i for i, t in enumerate(ROSETTA_SPECIFICITY_ORDER)}
    candidates_by_person: dict[str, list[RosettaBinding]] = {}
    for em, matches in two_comp_by_email.items():
        if len(matches) != 1:
            continue  # collides across >=2 people -> never directly bind
        pkey, person, tmpl, ue = matches[0]
        em_dom = em.split("@", 1)[1]
        candidates_by_person.setdefault(pkey, []).append(
            RosettaBinding(
                person_name=person.name,
                email=em,
                domain=em_dom,
                template=tmpl,
                source_url=ue.source_url,
                quote=ue.quote[:400],
                source_class="team_page" if ue.is_official_page else "directory",
                is_official_page=ue.is_official_page,
            )
        )

    direct_bindings: dict[str, RosettaBinding] = {}
    pattern_pairs: list[RosettaBinding] = []
    tier2_votes: dict[str, dict[str, int]] = {}
    for pkey, cands in candidates_by_person.items():
        cands.sort(key=lambda b: (spec_rank.get(b.template, 99), 0 if b.is_official_page else 1, b.email))
        chosen = cands[0]
        direct_bindings[pkey] = chosen
        pattern_pairs.append(chosen)
        tier2_votes.setdefault(chosen.domain, {})
        tier2_votes[chosen.domain][chosen.template] = tier2_votes[chosen.domain].get(chosen.template, 0) + 1

    # Single-token safety: bind {first}/{last} only on the *same* official page.
    first_only_persons_by_dom: dict[str, set[str]] = {}
    fallback_first_doms: set[str] = set()
    for em, matches in single_by_email.items():
        if em in two_comp_by_email or len(matches) != 1:
            continue
        pkey, person, tmpl, ue = matches[0]
        em_dom = em.split("@", 1)[1]
        if tmpl == "{first}":
            first_only_persons_by_dom.setdefault(em_dom, set()).add(pkey)
        person_norm_urls = {u.rstrip("/") for u in person.source_urls if u}
        same_official_page = bool(
            ue.is_official_page and ue.source_url and ue.source_url.rstrip("/") in person_norm_urls
        )
        if same_official_page and pkey not in direct_bindings:
            binding = RosettaBinding(
                person_name=person.name,
                email=em,
                domain=em_dom,
                template=tmpl,
                source_url=ue.source_url,
                quote=ue.quote[:400],
                source_class="team_page",
                is_official_page=True,
            )
            direct_bindings[pkey] = binding
            pattern_pairs.append(binding)
        elif tmpl == "{first}" and ue.is_official_page and len(alpha_stem(split_first_last(person.name)[0])) >= 3:
            existing_two_comp = {t for t in (tier2_votes.get(em_dom) or {}) if t != "{first}"}
            if not existing_two_comp and pkey not in direct_bindings:
                fallback_first_doms.add(em_dom)

    for dom, pkeys in first_only_persons_by_dom.items():
        existing_dom_votes = tier2_votes.get(dom) or {}
        if len(pkeys) >= 2 and not existing_dom_votes:
            tier2_votes.setdefault(dom, {})["{first}"] = len(pkeys)

    return RosettaResult(
        direct_bindings_by_person=direct_bindings,
        pattern_pairs=tuple(pattern_pairs),
        tier2_template_votes=tier2_votes,
        fallback_official_first_domains=frozenset(fallback_first_doms),
    )


# ── Mechanism 1: strict 4-tier provenance lattice ────────────────────────────


@dataclass(frozen=True)
class PatternOracleResult:
    """Result of strict 4-tier provenance-lattice pattern resolution."""

    email: str | None
    template: str
    tier: int  # 1..5, or 0 if abstained
    support_count: int
    source: str
    disclosure_pct: int = 0


def _pick_tier_winner(votes: Mapping[str, int]) -> tuple[str | None, int]:
    """Select a winner within one tier, abstaining on an exact tie."""
    clean = {t: int(c) for t, c in votes.items() if t and int(c) > 0}
    if not clean:
        return None, 0
    order_rank = {t: i for i, t in enumerate(ORACLE_TEMPLATE_ORDER)}
    ranked = sorted(clean.items(), key=lambda kv: (-kv[1], order_rank.get(kv[0], 999), kv[0]))
    if len(ranked) >= 2:
        (t0, c0), (t1, c1) = ranked[0], ranked[1]
        if c0 == c1 and order_rank.get(t0, 999) == order_rank.get(t1, 999):
            return None, 0
    return ranked[0][0], ranked[0][1]


def _meets_corroboration(template: str, support: int) -> bool:
    """Adopt a template only when it is corroborated.

    A two-component template is unambiguous structure and may stand on a single
    example; an ambiguous single-token template needs ``MIN_PATTERN_CORROBORATION``.
    """
    if template in {"{first}", "{last}", "{f}{l}"}:
        return support >= MIN_PATTERN_CORROBORATION
    return support >= 1


def _is_official_personal_delimited_local(local: str) -> bool:
    """True when ``local`` is a two-token local whose tokens look like name parts."""
    parts = [p for p in _LOCAL_DELIM_RE.split(local) if p]
    if len(parts) != 2:
        return False
    a, b = parts
    if a in _NON_PERSON_STRUCTURAL_PARTS or b in _NON_PERSON_STRUCTURAL_PARTS:
        return False
    return True


_ANCHORED_DISCLOSURES: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "{first}.{last}",
        re.compile(
            r"(?:\[first(?: name)?\]|\{first(?: ?name)?\}|first)\s*\.\s*"
            r"(?:\[last(?: name)?\]|\{last(?: ?name)?\}|last)",
            re.I,
        ),
    ),
    (
        "{f}.{last}",
        re.compile(r"(?:first initial|\[f\]|\{f\}|\bf)\s*\.\s*(?:\[last(?: name)?\]|\{last(?: ?name)?\}|last)", re.I),
    ),
    ("{first}.{l}", re.compile(r"first(?: name)?\s*\.\s*(?:last initial|\[l\]|\{l\})", re.I)),
    ("{first}_{last}", re.compile(r"first(?: name)?\s*_\s*last(?: name)?", re.I)),
    ("{f}_{last}", re.compile(r"(?:first initial|f)\s*_\s*last(?: name)?", re.I)),
    ("{first}-{last}", re.compile(r"first(?: name)?\s*-\s*last(?: name)?", re.I)),
    ("{f}-{last}", re.compile(r"(?:first initial|f)\s*-\s*last(?: name)?", re.I)),
    ("{first}{last}", re.compile(r"first(?: ?name)?\s*(?:\+|and)\s*last(?: ?name)?", re.I)),
    ("{f}{last}", re.compile(r"(?:first initial|flast|f)\s*(?:\+|and)?\s*last(?: ?name)?", re.I)),
    ("{last}.{first}", re.compile(r"last(?: name)?\s*\.\s*first(?: name)?", re.I)),
    (
        "{first}",
        re.compile(r"(?:\[first(?: ?name)?\]|\{first(?: ?name)?\}|\bfirst)\s*(?:@|only\b)|first\s+name\s+only", re.I),
    ),
    (
        "{last}",
        re.compile(r"(?:\[last(?: ?name)?\]|\{last(?: ?name)?\}|\blast)\s*(?:@|only\b)|last\s+name\s+only", re.I),
    ),
)


def _structural_votes_from_local(local: str) -> str | None:
    if re.fullmatch(r"[a-z]{2,16}\.[a-z]{2,20}", local):
        return "{first}.{last}"
    if re.fullmatch(r"[a-z]\.[a-z]{2,20}", local):
        return "{f}.{last}"
    if re.fullmatch(r"[a-z]{3,16}\.[a-z]", local):
        return "{first}.{l}"
    if re.fullmatch(r"[a-z]{2,16}_[a-z]{2,20}", local):
        return "{first}_{last}"
    if re.fullmatch(r"[a-z]_[a-z]{3,20}", local):
        return "{f}_{last}"
    if re.fullmatch(r"[a-z]{3,16}_[a-z]", local):
        return "{first}_{l}"
    if re.fullmatch(r"[a-z]{2,16}-[a-z]{2,20}", local):
        return "{first}-{last}"
    if re.fullmatch(r"[a-z]-[a-z]{3,20}", local):
        return "{f}-{last}"
    if re.fullmatch(r"[a-z]{3,16}-[a-z]", local):
        return "{first}-{l}"
    return None


def _extract_tier3_votes(
    dom_low: str,
    observed_emails: Mapping[str, tuple[str, str]] | Sequence[str],
    format_snippets: Sequence[str] | None,
    *,
    official_emails: Collection[str] = (),
) -> tuple[dict[str, int], int]:
    """Tier 3: structural local parts on the domain plus corroborated format disclosures."""
    votes: dict[str, int] = {}
    max_disclosure_pct = 0
    off_norm = {normalize_email(str(e or "")) for e in (official_emails or ()) if e}

    email_iter = observed_emails.keys() if isinstance(observed_emails, Mapping) else observed_emails
    for raw_em in email_iter:
        em = normalize_email(str(raw_em or ""))
        if not em or "@" not in em or is_generic_email(em) or is_placeholder_example_email(em):
            continue
        local, odom = em.split("@", 1)
        if odom != dom_low:
            continue
        tmpl = _structural_votes_from_local(local)
        if not tmpl:
            continue
        weight = 2 if (em in off_norm and _is_official_personal_delimited_local(local)) else 1
        votes[tmpl] = votes.get(tmpl, 0) + weight

    if format_snippets:
        dom_esc = re.escape(dom_low)
        dom_boundary_re = re.compile(r"(?<![a-z0-9-])" + dom_esc + r"(?![a-z0-9-])", re.I)
        dom_at_re = re.compile(r"@" + dom_esc + r"(?![a-z0-9-])")
        local_at_dom_re = re.compile(
            r"(?<![a-z0-9._-])([a-z][a-z0-9._*-]{1,28})@" + dom_esc + r"(?![a-z0-9-])"
        )
        for raw_snip in format_snippets:
            norm = normalize_snippet_email_spacing(raw_snip or "")
            s_low = norm.lower()
            if not s_low or not dom_boundary_re.search(s_low):
                continue
            at_doms = extract_non_directory_at_domains(s_low)
            if at_doms and dom_low not in at_doms:
                continue
            clause_tmpl: str | None = None
            clause_pct = 0.0
            for clause in _SNIPPET_CLAUSE_SPLIT_RE.split(norm):
                cl = clause.strip()
                cl_low = cl.lower()
                cl_doms = extract_non_directory_at_domains(cl_low)
                if cl_doms and dom_low not in cl_doms:
                    continue
                if not dom_at_re.search(cl_low) and not any(
                    p.search(cl_low) for _, p in _ANCHORED_DISCLOSURES
                ):
                    continue
                pct_m = _PCT_RE.search(cl_low)
                cl_pct = float(pct_m.group(1)) if pct_m else 0.0
                if cl_pct > 100.0:
                    cl_pct = 0.0
                found = None
                for pname, preg in _ANCHORED_DISCLOSURES:
                    if preg.search(cl):
                        found = pname
                        break
                if not found:
                    for m in local_at_dom_re.finditer(cl_low):
                        loc = m.group(1)
                        if loc in _NON_PERSON_STRUCTURAL_PARTS:
                            continue
                        if "*" in loc:
                            found = parse_masked_email_template(loc)
                        else:
                            found = _structural_votes_from_local(loc)
                        if found:
                            break
                if found and (clause_tmpl is None or cl_pct > clause_pct):
                    clause_tmpl, clause_pct = found, cl_pct
            if clause_tmpl:
                weight = 2 if clause_pct >= 60.0 else 1
                votes[clause_tmpl] = votes.get(clause_tmpl, 0) + weight
                max_disclosure_pct = max(max_disclosure_pct, int(round(clause_pct)))

    return votes, max_disclosure_pct


def resolve_domain_pattern(
    person_name: str,
    domain: str,
    *,
    example_pairs: Sequence[Any] = (),
    rosetta_votes: Mapping[str, int] | None = None,
    observed_emails: Mapping[str, tuple[str, str]] | Sequence[str] = (),
    format_snippets: Sequence[str] | None = None,
    learned_patterns: Sequence[Mapping[str, Any]] | None = None,
    fallback_first_domains: Collection[str] | None = None,
    official_emails: Collection[str] = (),
) -> PatternOracleResult:
    """Resolve an email for ``person_name`` at ``domain`` via the 4-tier lattice.

    Tier 1 (first-party colleague pairs) is the only tier that may adopt a
    pattern from a single example; every other adopted pattern needs
    ``MIN_PATTERN_CORROBORATION`` examples, and an exact vote tie abstains.
    """
    first, last = split_first_last(person_name)
    dom_low = clean_domain(domain)
    if len(alpha_stem(first)) < 2 or len(alpha_stem(last)) < 2 or not dom_low:
        return PatternOracleResult(email=None, template="", tier=0, support_count=0, source="invalid_input")

    # Tier 1: explicit colleague (person, email) example pairs on the target domain.
    tier1_votes: dict[str, int] = {}
    seen_t1: set[tuple[str, str]] = set()
    for pair in example_pairs or ():
        op_name = str(
            getattr(pair, "person_name", "") or (pair.get("person_name", "") if isinstance(pair, Mapping) else "")
        )
        oem = normalize_email(
            str(getattr(pair, "email", "") or (pair.get("email", "") if isinstance(pair, Mapping) else ""))
        )
        if not oem or "@" not in oem or is_generic_email(oem):
            continue
        _, odom = oem.split("@", 1)
        if odom != dom_low:
            continue
        pkey = (op_name.strip().casefold(), oem)
        if pkey in seen_t1:
            continue
        seen_t1.add(pkey)
        of, ol = split_first_last(op_name)
        tmpl = infer_template_strict(of, ol, oem)
        if tmpl:
            tier1_votes[tmpl] = tier1_votes.get(tmpl, 0) + 1

    # Tier 2: collision-free Rosetta Stone domain votes.
    tier2_votes = {str(t): int(c) for t, c in (rosetta_votes or {}).items() if t and int(c) > 0}

    # Tier 3: corroborated format disclosures + structural local parts.
    tier3_votes, tier3_max_pct = _extract_tier3_votes(
        dom_low, observed_emails, format_snippets, official_emails=official_emails
    )

    # Tier 4: evidence-backed historical patterns.
    tier4_votes: dict[str, int] = {}
    for pat_row in learned_patterns or ():
        tmpl = str(pat_row.get("template") or "").strip()
        sup = int(pat_row.get("support_count") or 0)
        if tmpl and sup >= 1:
            tier4_votes[tmpl] = tier4_votes.get(tmpl, 0) + sup

    # Tier 5: fallback {first}@domain only when Tiers 1-4 are empty.
    tier5_votes: dict[str, int] = {}
    if fallback_first_domains and dom_low in {clean_domain(d) for d in fallback_first_domains if d}:
        tier5_votes["{first}"] = MIN_PATTERN_CORROBORATION

    strong_tier3 = bool(tier3_votes) and (
        max(tier3_votes.values(), default=0) >= MIN_PATTERN_CORROBORATION or tier3_max_pct >= 60
    )
    mid_tiers: tuple[tuple[int, str, dict[str, int]], ...] = (
        ((3, "tier3_format_or_structural", tier3_votes), (4, "tier4_domain_memory", tier4_votes))
        if (strong_tier3 or not tier4_votes)
        else ((4, "tier4_domain_memory", tier4_votes), (3, "tier3_format_or_structural", tier3_votes))
    )
    tiers: tuple[tuple[int, str, dict[str, int]], ...] = (
        (1, "tier1_colleague_pairs", tier1_votes),
        (2, "tier2_rosetta_stone", tier2_votes),
        *mid_tiers,
        (5, "tier5_official_first_fallback", tier5_votes),
    )

    for tier_num, src_name, tvotes in tiers:
        if not tvotes:
            continue
        winner, sup = _pick_tier_winner(tvotes)
        if not winner:
            return PatternOracleResult(
                email=None, template="", tier=0, support_count=0, source=f"{src_name}_tie_abstain"
            )
        # Tier 1 is first-party ground truth; every other tier needs corroboration.
        if tier_num != 1 and not _meets_corroboration(winner, sup):
            return PatternOracleResult(
                email=None, template="", tier=0, support_count=sup, source=f"{src_name}_insufficient_corroboration"
            )
        rendered = render_oracle_template(first, last, dom_low, winner)
        if not rendered or is_generic_email(rendered):
            return PatternOracleResult(
                email=None, template="", tier=0, support_count=0, source="rendered_generic_rejected"
            )
        return PatternOracleResult(
            email=rendered,
            template=winner,
            tier=tier_num,
            support_count=sup,
            source=src_name,
            disclosure_pct=tier3_max_pct if tier_num == 3 else 0,
        )

    return PatternOracleResult(email=None, template="", tier=0, support_count=0, source="no_evidence")


def _clean_email_safe(value: object) -> str:
    """Internal helper kept for callers that hand us untyped values."""
    return clean_email(value)
