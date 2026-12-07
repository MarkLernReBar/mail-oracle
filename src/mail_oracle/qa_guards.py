"""Zero-dependency contact QA hard gates.

Pure Python standard library. No network calls, no third-party imports. The
gates here are deterministic and typed so they can run in a validation pass,
a pipeline pre-flight, or a test:

1. Strict LinkedIn **personal profile** URL validation.
2. Person-name plausibility (rejects placeholders, emails, URLs, nav fragments,
   street addresses, family-group names and sentence fragments).
3. Split web-vs-mail **domain binding** with corroborated allowance for
   companies whose marketing site and mail domain differ.
4. Free-webmail, disposable, role-mailbox and third-party-relay classification.
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Callable, Collection, Sequence
from dataclasses import dataclass
from typing import Literal
from urllib.parse import quote, unquote, urlsplit

from ._normalize import (
    DISPOSABLE_EMAIL_DOMAINS,
    FREE_WEBMAIL_DOMAINS,
    GENERIC_ENTITY_TOKENS,
    NON_CORPORATE_RELAY_EMAIL_DOMAINS,
    ROLE_MAILBOX_LOCAL_PARTS,
    SITE_HOST_EMAIL_DOMAINS,
    clean_domain,
    clean_email,
    registrable_domain,
)

__all__ = [
    "DISPOSABLE_EMAIL_DOMAINS",
    "FREE_WEBMAIL_DOMAINS",
    "NON_CORPORATE_RELAY_EMAIL_DOMAINS",
    "ROLE_MAILBOX_LOCAL_PARTS",
    "SITE_HOST_EMAIL_DOMAINS",
    "LinkedInValidationResult",
    "PersonNameValidationResult",
    "SplitDomainEvidence",
    "SplitDomainVerdict",
    "is_free_webmail_domain",
    "is_non_corporate_mail_domain",
    "is_role_mailbox",
    "validate_contact_person_name",
    "validate_linkedin_profile_url",
    "verify_split_mail_domain",
]

# Re-exported helpers so downstream code has one obvious import surface.
_clean_domain = clean_domain
_registrable_domain = registrable_domain
_clean_email = clean_email


def _fold_ascii(text: object) -> str:
    return unicodedata.normalize("NFKD", str(text or "")).encode("ascii", "ignore").decode("ascii")


# ── 1. Strict LinkedIn personal profile URL validation ───────────────────────

LinkedInRejectReason = Literal[
    "malformed_url",
    "non_linkedin_host",
    "company_page_not_person",
    "non_profile_linkedin_path",
]

_LINKEDIN_COMPANY_PREFIXES: frozenset[str] = frozenset({"company", "school", "showcase", "organization"})
_LINKEDIN_DISALLOWED_SUBDOMAINS: frozenset[str] = frozenset(
    {
        "help",
        "business",
        "about",
        "press",
        "learning",
        "developer",
        "developers",
        "careers",
        "engineering",
        "safety",
        "legal",
        "brand",
        "news",
        "blog",
        "ads",
        "marketing",
        "talent",
        "sales",
    }
)
_LINKEDIN_RESERVED_SLUGS: frozenset[str] = frozenset(
    {
        "dir",
        "search",
        "login",
        "signin",
        "signup",
        "join",
        "unavailable",
        "null",
        "undefined",
        "none",
        "404",
        "me",
        "home",
        "feed",
        "help",
    }
)
_LINKEDIN_SLUG_RE = re.compile(r"^[\w.%-]{2,140}$", re.UNICODE)
_LINKEDIN_PUB_SEG_RE = re.compile(r"^[A-Za-z0-9]{1,12}$")


@dataclass(frozen=True)
class LinkedInValidationResult:
    """Typed outcome of :func:`validate_linkedin_profile_url`."""

    valid: bool
    normalized_url: str | None = None
    slug: str | None = None
    reason: LinkedInRejectReason | None = None
    detail: str = ""


def validate_linkedin_profile_url(url: str | None) -> LinkedInValidationResult:
    """Validate and normalize a LinkedIn *personal profile* URL.

    Accepts only ``https://[www.|xx.]linkedin.com/in/<slug>`` and
    ``https://[www.|xx.]linkedin.com/pub/<slug>[/a/b/c]`` (upgrading ``http`` to
    ``https`` and stripping tracking query/fragment). Rejects company/school
    pages, non-LinkedIn hosts, LinkedIn help/search/directory/feed pages and any
    malformed URL.
    """
    if not isinstance(url, str):
        return LinkedInValidationResult(valid=False, reason="malformed_url", detail="URL is missing or not a string.")
    raw = url.strip()
    if not raw or any(ch.isspace() for ch in raw) or any(ord(ch) < 32 for ch in raw):
        return LinkedInValidationResult(
            valid=False, reason="malformed_url", detail="URL is empty or contains whitespace/control characters."
        )
    try:
        parsed = urlsplit(raw)
    except ValueError:
        return LinkedInValidationResult(valid=False, reason="malformed_url", detail="URL failed RFC parsing.")

    if parsed.scheme.lower() not in {"http", "https"}:
        return LinkedInValidationResult(valid=False, reason="malformed_url", detail="Unsupported URL scheme.")
    if parsed.username is not None or parsed.password is not None:
        return LinkedInValidationResult(valid=False, reason="malformed_url", detail="URL must not contain credentials.")
    try:
        port = parsed.port
    except ValueError:
        return LinkedInValidationResult(valid=False, reason="malformed_url", detail="Invalid port in URL.")
    if port is not None and port not in {80, 443}:
        return LinkedInValidationResult(valid=False, reason="malformed_url", detail="Non-standard port in URL.")

    host = (parsed.hostname or "").lower().rstrip(".")
    if not host or "." not in host:
        return LinkedInValidationResult(valid=False, reason="malformed_url", detail="Missing hostname.")
    is_root = host == "linkedin.com"
    is_sub = host.endswith(".linkedin.com")
    if not (is_root or is_sub):
        return LinkedInValidationResult(
            valid=False, reason="non_linkedin_host", detail=f"Host {host!r} is not linkedin.com."
        )
    if is_sub:
        subdomain = host[: -len(".linkedin.com")]
        if "." in subdomain:
            reason: LinkedInRejectReason = (
                "non_profile_linkedin_path"
                if subdomain.split(".")[-1] in _LINKEDIN_DISALLOWED_SUBDOMAINS
                else "malformed_url"
            )
            return LinkedInValidationResult(
                valid=False, reason=reason, detail=f"Nested LinkedIn subdomain {subdomain!r}."
            )
        if subdomain in _LINKEDIN_DISALLOWED_SUBDOMAINS:
            return LinkedInValidationResult(
                valid=False,
                reason="non_profile_linkedin_path",
                detail=f"Subdomain {subdomain!r} is not a profile host.",
            )
        if subdomain != "www" and not re.fullmatch(r"[a-z]{2}", subdomain):
            return LinkedInValidationResult(
                valid=False, reason="malformed_url", detail=f"Unrecognized LinkedIn subdomain {subdomain!r}."
            )

    segments = [seg for seg in parsed.path.split("/") if seg]
    if not segments:
        return LinkedInValidationResult(
            valid=False, reason="non_profile_linkedin_path", detail="LinkedIn root URL is not a personal profile."
        )
    first = segments[0].lower()
    if first in _LINKEDIN_COMPANY_PREFIXES:
        return LinkedInValidationResult(
            valid=False, reason="company_page_not_person", detail=f"LinkedIn /{first}/ is an organization page."
        )

    if first == "in":
        if len(segments) < 2:
            return LinkedInValidationResult(
                valid=False, reason="malformed_url", detail="Missing profile slug after /in/."
            )
        if len(segments) > 2:
            if not (len(segments) == 3 and re.fullmatch(r"[a-z]{2}(?:-[a-z]{2})?", segments[2].lower())):
                return LinkedInValidationResult(
                    valid=False, reason="non_profile_linkedin_path", detail="Non-profile subresource under /in/."
                )
        raw_slug = segments[1]
        decoded = unquote(raw_slug).strip()
        if any(ord(ch) > 127 for ch in raw_slug):
            raw_slug = quote(decoded, safe="-_.~")
        if (
            not decoded
            or decoded.lower() in _LINKEDIN_RESERVED_SLUGS
            or not _LINKEDIN_SLUG_RE.fullmatch(raw_slug)
            or "/" in decoded
            or any(ch.isspace() for ch in decoded)
        ):
            return LinkedInValidationResult(
                valid=False, reason="malformed_url", detail=f"Invalid LinkedIn /in/ slug: {raw_slug!r}."
            )
        return LinkedInValidationResult(
            valid=True, normalized_url=f"https://www.linkedin.com/in/{raw_slug}", slug=decoded
        )

    if first == "pub":
        if len(segments) < 2:
            return LinkedInValidationResult(
                valid=False, reason="malformed_url", detail="Missing profile slug after /pub/."
            )
        raw_slug = segments[1]
        decoded = unquote(raw_slug).strip()
        if decoded.lower() == "dir":
            return LinkedInValidationResult(
                valid=False, reason="non_profile_linkedin_path", detail="LinkedIn /pub/dir/ is a directory search page."
            )
        if (
            not decoded
            or decoded.lower() in _LINKEDIN_RESERVED_SLUGS
            or not _LINKEDIN_SLUG_RE.fullmatch(raw_slug)
            or len(segments) > 5
        ):
            return LinkedInValidationResult(
                valid=False, reason="malformed_url", detail=f"Invalid LinkedIn /pub/ slug: {raw_slug!r}."
            )
        extra = segments[2:]
        if any(not _LINKEDIN_PUB_SEG_RE.fullmatch(s) for s in extra):
            return LinkedInValidationResult(
                valid=False, reason="malformed_url", detail="Invalid trailing /pub/ identifier segments."
            )
        return LinkedInValidationResult(
            valid=True, normalized_url=f"https://www.linkedin.com/pub/{'/'.join([raw_slug, *extra])}", slug=decoded
        )

    return LinkedInValidationResult(
        valid=False,
        reason="non_profile_linkedin_path",
        detail=f"LinkedIn path /{first}/ is not a personal profile route.",
    )


# ── 2. Person-name plausibility ─────────────────────────────────────────────

PersonNameRejectReason = Literal[
    "empty_name",
    "placeholder_name",
    "single_token_name",
    "family_group_name",
    "street_address",
    "url_or_platform_keyword",
    "sentence_or_nav_fragment",
    "invalid_characters_or_digits",
    "excessive_tokens",
    "company_or_role_token",
]

_PLACEHOLDER_EXACT: frozenset[str] = frozenset(
    {
        "na",
        "n a",
        "n/a",
        "none",
        "null",
        "nil",
        "unknown",
        "tbd",
        "tba",
        "pending",
        "redacted",
        "anonymous",
        "confidential",
        "private",
        "undisclosed",
        "unlisted",
        "not listed",
        "not available",
        "not publicly listed",
        "not published",
        "not disclosed",
        "not specified",
        "not found",
        "no contact",
        "no name",
        "missing",
        "blank",
        "empty",
        "unassigned",
        "first last",
        "first name",
        "last name",
        "firstname lastname",
        "full name",
        "your name",
        "contact name",
        "name here",
        "enter name",
        "test user",
        "test contact",
        "test account",
        "test person",
        "test name",
        "sample user",
        "sample contact",
        "demo user",
        "dummy user",
        "placeholder user",
        "admin user",
        "default user",
        "foo bar",
        "contact",
        "contact us",
        "owner",
        "owners",
        "manager",
        "founder",
        "president",
        "ceo",
        "director",
        "sales",
        "info",
        "office",
        "staff",
        "team",
        "reception",
        "support",
        "billing",
        "hr",
        "admin",
        "webmaster",
        "site admin",
        "general manager",
        "office manager",
        "business owner",
        "managing partner",
        "customer service",
        "sales team",
        "management team",
        "leadership team",
        "front desk",
        "human resources",
        "accounts payable",
        "accounts receivable",
        "information center",
        "information hotline",
        "help desk",
        "call center",
        "support center",
        "service center",
        "dispatch center",
        "main office",
        "corporate office",
        "head office",
        "press office",
        "media relations",
        "public relations",
        "investor relations",
    }
)

_PLATFORM_KEYWORDS: frozenset[str] = frozenset(
    {
        "linkedin",
        "facebook",
        "instagram",
        "twitter",
        "tiktok",
        "youtube",
        "yelp",
        "glassdoor",
        "indeed",
        "crunchbase",
        "zoominfo",
        "apollo",
        "wikipedia",
        "bbb",
        "google",
        "houzz",
        "angieslist",
        "thumbtack",
        "yellowpages",
        "mapquest",
        "pinterest",
        "reddit",
        "whatsapp",
    }
)

_NAME_PARTICLES: frozenset[str] = frozenset(
    {
        "al",
        "bin",
        "da",
        "de",
        "del",
        "den",
        "der",
        "di",
        "dos",
        "du",
        "el",
        "ibn",
        "la",
        "le",
        "op",
        "st",
        "st.",
        "ter",
        "ten",
        "van",
        "von",
        "y",
        "zu",
    }
)
_HONORIFIC_PREFIXES: frozenset[str] = frozenset({"dr", "mr", "mrs", "ms", "miss", "prof", "rev", "hon"})
_NAME_SUFFIXES: frozenset[str] = frozenset(
    {
        "jr",
        "sr",
        "ii",
        "iii",
        "iv",
        "v",
        "phd",
        "md",
        "esq",
        "cpa",
        "pe",
        "mba",
        "dds",
        "dvm",
        "rn",
        "jd",
        "pmp",
    }
)
_FAMILY_GROUP_TOKENS: frozenset[str] = frozenset(
    {
        "family",
        "families",
        "ownership",
        "owners",
        "brothers",
        "sisters",
        "sons",
        "daughters",
        "heirs",
        "estate",
        "trust",
        "holdings",
        "group",
    }
)
_UNAMBIGUOUS_STREET_SUFFIXES: frozenset[str] = frozenset(
    {
        "st",
        "street",
        "rd",
        "road",
        "ave",
        "avenue",
        "blvd",
        "boulevard",
        "dr",
        "drive",
        "ln",
        "ct",
        "cir",
        "circle",
        "pkwy",
        "parkway",
        "hwy",
        "highway",
        "trl",
        "trail",
        "ter",
        "terrace",
        "expy",
        "fwy",
        "freeway",
        "tpke",
        "turnpike",
        "pike",
        "cres",
        "crescent",
        "pde",
        "parade",
        "esplanade",
        "plz",
        "plaza",
        "sq",
        "square",
        "loop",
    }
)
_CTA_LEAD_WORDS: frozenset[str] = frozenset(
    {
        "about",
        "apply",
        "available",
        "back",
        "begin",
        "book",
        "browse",
        "buy",
        "call",
        "careers",
        "chat",
        "check",
        "click",
        "close",
        "contact",
        "copyright",
        "discover",
        "download",
        "email",
        "explore",
        "find",
        "follow",
        "free",
        "get",
        "help",
        "hire",
        "home",
        "how",
        "join",
        "learn",
        "led",
        "log",
        "login",
        "meet",
        "menu",
        "more",
        "new",
        "now",
        "open",
        "order",
        "our",
        "privacy",
        "read",
        "request",
        "schedule",
        "search",
        "see",
        "send",
        "share",
        "shop",
        "sign",
        "skip",
        "start",
        "submit",
        "subscribe",
        "terms",
        "the",
        "today",
        "top",
        "view",
        "visit",
        "watch",
        "we",
        "welcome",
        "what",
        "when",
        "where",
        "why",
        "your",
    }
)
_CONTRACTION_RE = re.compile(
    r"(?i)\b(?:i['\u2019]m|i['\u2019]ve|i['\u2019]ll|i['\u2019]d|"
    r"(?:we|you|they)['\u2019](?:re|ve|ll|d)|"
    r"(?:it|that|there|here|what|who|where|when|let|he|she)['\u2019]s|[a-z]+n['\u2019]t)\b"
)
_POSSESSIVE_RE = re.compile(r"[A-Za-z]{2,}['\u2019]s\b")
_WHITESPACE_SPLIT_RE = re.compile(r"\s+")
_DIGIT_RE = re.compile(r"\d")
_NAME_CORE_RE = re.compile(r"[A-Za-z][A-Za-z'’.\-]*")
_SPF_DOMAIN_RE = re.compile(r"(?:include:|redirect=|a:|mx:)([a-z0-9._-]+\.[a-z]{2,})")
_NON_ALNUM_RE = re.compile(r"[^a-z0-9]")
_NON_ALNUM_SPLIT_RE = re.compile(r"[^a-z0-9]+")
_COMPANY_WORD_SPLIT_RE = re.compile(r"[\s\-/&]+")
_URL_TLD_SUFFIXES: tuple[str, ...] = (
    ".com",
    ".net",
    ".org",
    ".io",
    ".co",
    ".gov",
    ".edu",
    ".biz",
    ".info",
    ".au",
    ".ca",
    ".nz",
    ".uk",
    ".us",
    ".example",
)


@dataclass(frozen=True)
class PersonNameValidationResult:
    """Typed outcome of :func:`validate_contact_person_name`."""

    valid: bool
    normalized_name: str = ""
    reason: PersonNameRejectReason | None = None
    detail: str = ""


def _strip_token_punct(tok: str) -> str:
    return tok.strip(".,;:-|\"'()[]{}•·")


def validate_contact_person_name(name: str | None) -> PersonNameValidationResult:
    """Validate that ``name`` plausibly names one human being.

    Rejects empty/placeholder values, single tokens, family-group names, street
    addresses, URLs/platform keywords, nav/CTA fragments, embedded digits or
    invalid characters, and absurdly long token runs.
    """
    raw = str(name or "").strip()
    if not raw:
        return PersonNameValidationResult(valid=False, reason="empty_name", detail="Name is empty.")
    lowered = re.sub(r"\s+", " ", raw.lower())
    if lowered in _PLACEHOLDER_EXACT:
        return PersonNameValidationResult(valid=False, reason="placeholder_name", detail="Name is a placeholder.")
    if _CONTRACTION_RE.search(raw):
        return PersonNameValidationResult(
            valid=False, reason="sentence_or_nav_fragment", detail="Name contains a contraction."
        )
    if _POSSESSIVE_RE.search(raw) and len(raw.split()) <= 2:
        return PersonNameValidationResult(
            valid=False, reason="sentence_or_nav_fragment", detail="Name reads as a possessive phrase."
        )

    tokens_raw = [t for t in _WHITESPACE_SPLIT_RE.split(raw) if t]
    tokens = [_strip_token_punct(t) for t in tokens_raw]
    tokens = [t for t in tokens if t]
    if len(tokens) > 6:
        return PersonNameValidationResult(valid=False, reason="excessive_tokens", detail="Name has too many tokens.")
    if any(_DIGIT_RE.search(t) for t in tokens):
        return PersonNameValidationResult(
            valid=False, reason="invalid_characters_or_digits", detail="Name contains digits."
        )
    if any("@" in t for t in tokens_raw):
        return PersonNameValidationResult(
            valid=False, reason="url_or_platform_keyword", detail="Name contains an email address."
        )
    low_joined = raw.lower()
    if "://" in low_joined or any(suf in low_joined for suf in _URL_TLD_SUFFIXES):
        return PersonNameValidationResult(
            valid=False, reason="url_or_platform_keyword", detail="Name contains a URL or domain."
        )
    if any(t.lower() in _PLATFORM_KEYWORDS for t in tokens):
        return PersonNameValidationResult(
            valid=False, reason="url_or_platform_keyword", detail="Name contains a platform keyword."
        )

    core = [t for t in tokens if t.lower() not in _NAME_PARTICLES and t.lower() not in _HONORIFIC_PREFIXES]
    core = [t for t in core if t.lower() not in _NAME_SUFFIXES]
    if len(core) < 2:
        return PersonNameValidationResult(
            valid=False, reason="single_token_name", detail="Name has fewer than two name tokens."
        )
    if all(t.lower() in _FAMILY_GROUP_TOKENS for t in core[1:]):
        return PersonNameValidationResult(
            valid=False, reason="family_group_name", detail="Name is a family/group label."
        )
    if len(core[-1]) >= 4 and core[-1].lower() in GENERIC_ENTITY_TOKENS:
        return PersonNameValidationResult(
            valid=False, reason="company_or_role_token", detail="Name ends in a business/industry token."
        )
    if core[-1].lower() in _UNAMBIGUOUS_STREET_SUFFIXES:
        return PersonNameValidationResult(valid=False, reason="street_address", detail="Name ends in a street suffix.")
    lead = core[0].lower()
    if lead in _CTA_LEAD_WORDS and len(core) >= 2:
        return PersonNameValidationResult(
            valid=False, reason="sentence_or_nav_fragment", detail="Name leads with a nav/CTA word."
        )
    if any(not _NAME_CORE_RE.fullmatch(t) for t in core):
        return PersonNameValidationResult(
            valid=False, reason="invalid_characters_or_digits", detail="Name contains invalid characters."
        )
    normalized = " ".join(tokens)
    return PersonNameValidationResult(valid=True, normalized_name=normalized)


# ── 3. Mail-domain classification ───────────────────────────────────────────


def is_free_webmail_domain(email_or_domain: str | None) -> bool:
    """True when the address/domain is on a free consumer webmail provider."""
    dom = _clean_domain(email_or_domain)
    if not dom:
        return False
    return dom in FREE_WEBMAIL_DOMAINS or _registrable_domain(dom) in FREE_WEBMAIL_DOMAINS


def _is_relay_or_sitehost_domain(dom: str) -> bool:
    reg = _registrable_domain(dom)
    return any(
        dom == d or dom.endswith(f".{d}") or reg == d
        for d in (*NON_CORPORATE_RELAY_EMAIL_DOMAINS, *SITE_HOST_EMAIL_DOMAINS)
    )


def is_non_corporate_mail_domain(email_or_domain: str | None) -> bool:
    """True for webmail, disposable, site-host, or third-party relay domains."""
    dom = _clean_domain(email_or_domain)
    if not dom:
        return False
    if dom in DISPOSABLE_EMAIL_DOMAINS or _registrable_domain(dom) in DISPOSABLE_EMAIL_DOMAINS:
        return True
    return is_free_webmail_domain(dom) or _is_relay_or_sitehost_domain(dom)


def is_role_mailbox(email: str | None) -> bool:
    """True when the local part is a shared role/functional mailbox."""
    cleaned = _clean_email(email)
    if not cleaned:
        return False
    local = cleaned.split("@", 1)[0]
    if local in ROLE_MAILBOX_LOCAL_PARTS:
        return True
    base_num = re.sub(r"[0-9._-]+$", "", local)
    if base_num and base_num in ROLE_MAILBOX_LOCAL_PARTS:
        return True
    first_seg = re.split(r"[._-]", local, maxsplit=1)[0]
    if first_seg in {"info", "sales", "rfq", "office", "dispatch", "admin", "support", "contact", "noreply"} and len(
        local
    ) > len(first_seg):
        second_seg = local[len(first_seg) + 1 :]
        if (
            second_seg
            in {
                "desk",
                "team",
                "us",
                "ca",
                "au",
                "nz",
                "uk",
                "hq",
                "dept",
                "inbox",
                "box",
                "mail",
                "group",
                "line",
                "general",
                "service",
                "services",
                "center",
            }
            or second_seg.isdigit()
        ):
            return True
    return False


# ── 4. Split web-vs-mail domain binding ─────────────────────────────────────

_SHARED_MAIL_PROVIDER_MX_SUFFIXES: tuple[str, ...] = (
    "google.com",
    "googlemail.com",
    "outlook.com",
    "protection.outlook.com",
    "secureserver.net",
    "emailsrvr.com",
    "zoho.com",
    "messagingengine.com",
    "pphosted.com",
    "mimecast.com",
    "barracudanetworks.com",
    "iphmx.com",
    "messagingengine.com",
    "fastmail.com",
)
_BRAND_STOP_WORDS: frozenset[str] = frozenset(
    {
        "the",
        "and",
        "of",
        "for",
        "with",
        "inc",
        "llc",
        "llp",
        "ltd",
        "pty",
        "corp",
        "co",
        "group",
        "holdings",
        "services",
        "service",
        "solutions",
        "systems",
        "company",
        "management",
        "partners",
        "associates",
    }
)


@dataclass(frozen=True)
class SplitDomainEvidence:
    """Corroborating evidence that a mail domain legitimately belongs to a web domain."""

    web_domain: str = ""
    allowed_mail_domains: Collection[str] = ()
    on_page_mailto_domains: Collection[str] = ()
    spf_records: Sequence[str] = ()
    mail_domain_spf_records: Sequence[str] = ()
    mx_hosts: Sequence[str] = ()
    mail_domain_mx_hosts: Sequence[str] = ()
    brand_tokens: Sequence[str] = ()
    allow_brand_token_match: bool = False
    company_name: str | None = None


@dataclass(frozen=True)
class SplitDomainVerdict:
    """Typed outcome of :func:`verify_split_mail_domain`."""

    allowed: bool
    web_domain: str
    mail_domain: str
    is_split: bool
    basis: str
    detail: str = ""


def _extract_spf_domains(spf_records: Sequence[str]) -> set[str]:
    found: set[str] = set()
    for rec in spf_records:
        text = str(rec or "").lower()
        for match in _SPF_DOMAIN_RE.finditer(text):
            labels = match.group(1).strip(".").split(".")
            while len(labels) > 2 and labels[0].startswith("_"):
                labels.pop(0)
            dom = _clean_domain(".".join(labels))
            if dom:
                found.add(dom)
                reg = _registrable_domain(dom)
                if reg:
                    found.add(reg)
    return found


def _mx_corroborates(web_dom: str, mail_dom: str, web_mx: Sequence[str], mail_mx: Sequence[str]) -> bool:
    web_reg = _registrable_domain(web_dom)
    mail_reg = _registrable_domain(mail_dom)
    clean_web = [_clean_domain(h) for h in web_mx if _clean_domain(h)]
    clean_mail = [_clean_domain(h) for h in mail_mx if _clean_domain(h)]

    for host in clean_web:
        if host == mail_dom or host.endswith(f".{mail_dom}") or _registrable_domain(host) == mail_reg:
            return True
        if host.endswith(".mail.protection.outlook.com"):
            prefix = host[: -len(".mail.protection.outlook.com")]
            if prefix in {mail_dom.replace(".", "-"), mail_reg.replace(".", "-")}:
                return True
    for host in clean_mail:
        if host == web_dom or host.endswith(f".{web_dom}") or _registrable_domain(host) == web_reg:
            return True
        if host.endswith(".mail.protection.outlook.com"):
            prefix = host[: -len(".mail.protection.outlook.com")]
            if prefix in {web_dom.replace(".", "-"), web_reg.replace(".", "-")}:
                return True

    def _is_shared(h: str) -> bool:
        return any(h == s or h.endswith(f".{s}") for s in _SHARED_MAIL_PROVIDER_MX_SUFFIXES)

    return bool({h for h in clean_web if not _is_shared(h)} & {h for h in clean_mail if not _is_shared(h)})


def _brand_tokens_corroborate(
    web_dom: str,
    mail_dom: str,
    *,
    company_name: str | None = None,
    explicit_brand_tokens: Sequence[str] = (),
) -> bool:
    mail_label = _registrable_domain(mail_dom).split(".", 1)[0]
    web_label = _registrable_domain(web_dom).split(".", 1)[0]
    if not mail_label or not web_label:
        return False
    mail_alnum = _NON_ALNUM_RE.sub("", mail_label)
    web_alnum = _NON_ALNUM_RE.sub("", web_label)
    mail_parts = [p for p in _NON_ALNUM_SPLIT_RE.split(mail_label) if p]

    if len(web_alnum) >= 8 and mail_alnum == web_alnum:
        return True
    for tok in explicit_brand_tokens:
        clean_tok = _NON_ALNUM_RE.sub("", _fold_ascii(tok).lower())
        if len(clean_tok) >= 3 and clean_tok not in _BRAND_STOP_WORDS:
            if clean_tok in mail_parts or mail_alnum.startswith(clean_tok) or clean_tok == mail_alnum:
                return True
    if company_name:
        words = [_NON_ALNUM_RE.sub("", _fold_ascii(w).lower()) for w in _COMPANY_WORD_SPLIT_RE.split(company_name)]
        words = [w for w in words if w and w not in _BRAND_STOP_WORDS]
        if len(words) >= 3:
            acronym = "".join(w[0] for w in words)
            if len(acronym) >= 3 and (acronym in mail_parts or mail_alnum == acronym):
                return True
        concat = "".join(words)
        if len(concat) >= 8 and mail_alnum == concat:
            return True
    return False


def verify_split_mail_domain(
    *,
    web_domain: str | None,
    mail_domain: str | None,
    allowed_mail_domains: Collection[str] = (),
    evidence: SplitDomainEvidence | None = None,
    predicate: Callable[[str, str], bool] | None = None,
) -> SplitDomainVerdict:
    """Decide whether ``mail_domain`` is legitimately bound to ``web_domain``.

    Accepts exact matches, same-registrable-domain subdomains, explicit
    corroborated allowlists, custom predicates and explicit split-domain
    evidence (on-page ``mailto:`` domains, SPF cross-references, MX
    corroboration, or opted-in brand-token/acronym corroboration). Free webmail,
    disposable and relay/site-host domains are never accepted as corporate mail
    domains, even when accidentally allowlisted.
    """
    web_dom = _clean_domain(web_domain)
    mail_dom = _clean_domain(mail_domain)
    if not web_dom or not mail_dom:
        return SplitDomainVerdict(
            allowed=False,
            web_domain=web_dom,
            mail_domain=mail_dom,
            is_split=False,
            basis="invalid_domain",
            detail="Missing or invalid web_domain or mail_domain.",
        )
    if mail_dom in DISPOSABLE_EMAIL_DOMAINS or _registrable_domain(mail_dom) in DISPOSABLE_EMAIL_DOMAINS:
        return SplitDomainVerdict(
            allowed=False,
            web_domain=web_dom,
            mail_domain=mail_dom,
            is_split=True,
            basis="disposable_disallowed",
            detail=f"Mail domain {mail_dom!r} is disposable.",
        )
    if is_free_webmail_domain(mail_dom):
        return SplitDomainVerdict(
            allowed=False,
            web_domain=web_dom,
            mail_domain=mail_dom,
            is_split=True,
            basis="webmail_disallowed",
            detail=f"Mail domain {mail_dom!r} is a free webmail provider.",
        )
    if _is_relay_or_sitehost_domain(mail_dom):
        return SplitDomainVerdict(
            allowed=False,
            web_domain=web_dom,
            mail_domain=mail_dom,
            is_split=True,
            basis="relay_or_sitehost_disallowed",
            detail=f"Mail domain {mail_dom!r} is a third-party relay or site host.",
        )
    if mail_dom == web_dom:
        return SplitDomainVerdict(
            allowed=True,
            web_domain=web_dom,
            mail_domain=mail_dom,
            is_split=False,
            basis="exact_domain_match",
        )

    web_reg = _registrable_domain(web_dom)
    mail_reg = _registrable_domain(mail_dom)
    if mail_dom.endswith(f".{web_dom}") or web_dom.endswith(f".{mail_dom}") or (web_reg and web_reg == mail_reg):
        return SplitDomainVerdict(
            allowed=True,
            web_domain=web_dom,
            mail_domain=mail_dom,
            is_split=False,
            basis="subdomain_match",
            detail=f"Shared organizational root domain {web_reg!r}.",
        )

    normalized_allow: set[str] = {_clean_domain(d) for d in allowed_mail_domains if _clean_domain(d)}
    if evidence is not None:
        normalized_allow.update(_clean_domain(d) for d in evidence.allowed_mail_domains if _clean_domain(d))
    if mail_dom in normalized_allow or mail_reg in normalized_allow:
        return SplitDomainVerdict(
            allowed=True,
            web_domain=web_dom,
            mail_domain=mail_dom,
            is_split=True,
            basis="explicit_allowlist",
            detail=f"Mail domain {mail_dom!r} is allowlisted.",
        )
    if predicate is not None and bool(predicate(web_dom, mail_dom)):
        return SplitDomainVerdict(
            allowed=True,
            web_domain=web_dom,
            mail_domain=mail_dom,
            is_split=True,
            basis="custom_predicate",
            detail=f"Mail domain {mail_dom!r} approved by predicate.",
        )

    if evidence is not None:
        ev_web = _clean_domain(evidence.web_domain)
        if not ev_web or ev_web == web_dom or _registrable_domain(ev_web) == web_reg:
            mailto_doms = {_clean_domain(d) for d in evidence.on_page_mailto_domains if _clean_domain(d)}
            if mail_dom in mailto_doms or mail_reg in {_registrable_domain(d) for d in mailto_doms}:
                return SplitDomainVerdict(
                    allowed=True,
                    web_domain=web_dom,
                    mail_domain=mail_dom,
                    is_split=True,
                    basis="on_page_mailto",
                    detail=f"{mail_dom!r} seen in on-page mailto: links.",
                )
            web_spf = _extract_spf_domains(evidence.spf_records)
            mail_spf = _extract_spf_domains(evidence.mail_domain_spf_records)
            if mail_dom in web_spf or mail_reg in web_spf or web_dom in mail_spf or web_reg in mail_spf:
                return SplitDomainVerdict(
                    allowed=True,
                    web_domain=web_dom,
                    mail_domain=mail_dom,
                    is_split=True,
                    basis="spf_corroborated",
                    detail=f"SPF records corroborate {web_dom!r} <-> {mail_dom!r}.",
                )
            if _mx_corroborates(web_dom, mail_dom, evidence.mx_hosts, evidence.mail_domain_mx_hosts):
                return SplitDomainVerdict(
                    allowed=True,
                    web_domain=web_dom,
                    mail_domain=mail_dom,
                    is_split=True,
                    basis="mx_corroborated",
                    detail=f"MX records corroborate {web_dom!r} <-> {mail_dom!r}.",
                )
            if (evidence.brand_tokens or evidence.allow_brand_token_match) and _brand_tokens_corroborate(
                web_dom, mail_dom, company_name=evidence.company_name, explicit_brand_tokens=evidence.brand_tokens
            ):
                return SplitDomainVerdict(
                    allowed=True,
                    web_domain=web_dom,
                    mail_domain=mail_dom,
                    is_split=True,
                    basis="brand_token_corroborated",
                    detail=f"Brand/acronym evidence corroborates {mail_dom!r}.",
                )

    return SplitDomainVerdict(
        allowed=False,
        web_domain=web_dom,
        mail_domain=mail_dom,
        is_split=True,
        basis="uncorroborated_mismatch",
        detail=f"Mail domain {mail_dom!r} does not match {web_dom!r} and lacks split-domain corroboration.",
    )
