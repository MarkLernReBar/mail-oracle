"""Shared normalization primitives and constant tables for mail-oracle.

Pure Python standard library. No network, no third-party imports.

Everything in this module is deterministic and side-effect free so it can be
imported by the DNS topology fingerprinter, the pattern oracle, the alias
arbiter and the QA guards without creating an import cycle.
"""

from __future__ import annotations

import re
import unicodedata
from urllib.parse import urlsplit

__all__ = [
    "AMBIGUOUS_SINGLE_BRAND_WORDS",
    "DISPOSABLE_EMAIL_DOMAINS",
    "FREE_WEBMAIL_DOMAINS",
    "GENERIC_ENTITY_TOKENS",
    "MULTI_PART_PUBLIC_SUFFIXES",
    "NON_CORPORATE_RELAY_EMAIL_DOMAINS",
    "ORACLE_TEMPLATE_ORDER",
    "ROLE_MAILBOX_LOCAL_PARTS",
    "ROSETTA_SPECIFICITY_ORDER",
    "SITE_HOST_EMAIL_DOMAINS",
    "TWO_COMPONENT_TEMPLATES",
    "alpha_stem",
    "ascii_alnum",
    "clean_domain",
    "clean_email",
    "expand_first_name_variants",
    "fold_ascii",
    "infer_template_from_name_email",
    "is_generic_email",
    "normalize_domain",
    "normalize_email",
    "registrable_domain",
    "render_template",
    "split_first_last",
]

# ── Domain / address constant tables ────────────────────────────────────────

FREE_WEBMAIL_DOMAINS: frozenset[str] = frozenset(
    {
        "gmail.com",
        "googlemail.com",
        "yahoo.com",
        "yahoo.co.uk",
        "yahoo.ca",
        "yahoo.com.au",
        "ymail.com",
        "rocketmail.com",
        "aol.com",
        "aim.com",
        "outlook.com",
        "hotmail.com",
        "hotmail.co.uk",
        "hotmail.ca",
        "hotmail.com.au",
        "live.com",
        "live.ca",
        "live.com.au",
        "msn.com",
        "icloud.com",
        "me.com",
        "mac.com",
        "proton.me",
        "protonmail.com",
        "fastmail.com",
        "zoho.com",
        "gmx.com",
        "gmx.net",
        "mail.com",
        "yandex.com",
        "comcast.net",
        "verizon.net",
        "att.net",
        "sbcglobal.net",
        "bellsouth.net",
        "cox.net",
        "charter.net",
        "earthlink.net",
        "shaw.ca",
        "rogers.com",
        "telus.net",
        "bigpond.com",
        "bigpond.net.au",
        "optusnet.com.au",
        "xtra.co.nz",
    }
)

DISPOSABLE_EMAIL_DOMAINS: frozenset[str] = frozenset(
    {
        "mailinator.com",
        "guerrillamail.com",
        "10minutemail.com",
        "tempmail.com",
        "throwawaymail.com",
        "yopmail.com",
        "trashmail.com",
        "sharklasers.com",
        "getnada.com",
        "dispostable.com",
        "maildrop.cc",
    }
)

ROLE_MAILBOX_LOCAL_PARTS: frozenset[str] = frozenset(
    {
        "info",
        "sales",
        "rfq",
        "office",
        "dispatch",
        "admin",
        "support",
        "contact",
        "hello",
        "hi",
        "hey",
        "enquiries",
        "inquiries",
        "inquiry",
        "enquiry",
        "quotes",
        "quote",
        "estimates",
        "estimate",
        "estimating",
        "bids",
        "tenders",
        "billing",
        "accounts",
        "accounting",
        "ap",
        "ar",
        "finance",
        "payroll",
        "service",
        "services",
        "customerservice",
        "customer.service",
        "orders",
        "hr",
        "careers",
        "jobs",
        "recruiting",
        "marketing",
        "press",
        "pr",
        "media",
        "legal",
        "compliance",
        "privacy",
        "security",
        "abuse",
        "webmaster",
        "postmaster",
        "hostmaster",
        "noreply",
        "no-reply",
        "donotreply",
        "reception",
        "frontdesk",
        "help",
        "helpdesk",
        "team",
        "staff",
        "general",
        "mail",
        "email",
        "parts",
        "warranty",
        "scheduling",
        "bookings",
        "booking",
        "reservations",
        "concierge",
        "intake",
        "referrals",
        "clinic",
        "operations",
        "ops",
        "purchasing",
        "procurement",
        "vendor",
        "vendors",
        "suppliers",
        "secretary",
        "treasurer",
        "president",
        "chair",
        "chairman",
        "director",
        "board",
        "membership",
        "registrar",
        "coordinator",
    }
)

# Third-party relay / ESP / signature-scanner hosts that must never be treated
# as a company's own mail domain.
NON_CORPORATE_RELAY_EMAIL_DOMAINS: frozenset[str] = frozenset(
    {
        "transmail.net",
        "emailsignatures365.com",
        "sendgrid.net",
        "mailgun.org",
        "amazonses.com",
        "mandrillapp.com",
        "postmarkapp.com",
        "sparkpostmail.com",
        "mailchimp.com",
        "list-manage.com",
        "hubspotemail.net",
        "hs-inbox.com",
        "salesforce.com",
        "exacttarget.com",
        "pardot.com",
        "intercom-mail.com",
        "zendesk.com",
        "freshdesk.com",
        "freshservice.com",
        "helpscout.net",
        "exclaimer.net",
        "codetwo.com",
        "wisestamp.com",
        "constantcontact.com",
        "klaviyomail.com",
        "brevo.com",
        "sendinblue.com",
        "mailjet.com",
        "pphosted.com",
        "mimecast.com",
        "barracudanetworks.com",
        "protection.outlook.com",
        "messagingengine.com",
        "yahoodns.net",
        "emailsrvr.com",
        "cloudflare.net",
        "mailchannels.net",
        "shield.security",
        "powerspf.com",
        "jomax.net",
        "coolexample.com",
        "onsecureserver.net",
        "synxis.com",
        "vali.email",
        "easydmarc.pro",
        "easydmarc.com",
        "dmarcian.com",
        "valimail.com",
        "townsquaredigital.com",
        "openprovider.eu",
        "systemdns.com",
        "webador.com",
        "hostedemail.com",
        "spectruminc.com",
    }
)

# Website-builder / site-host domains that appear in on-page mailto links but
# are never the operating company's own corporate mail domain.
SITE_HOST_EMAIL_DOMAINS: frozenset[str] = frozenset(
    {
        "weebly.com",
        "wix.com",
        "wixsite.com",
        "squarespace.com",
        "godaddy.com",
        "secureserver.net",
        "wordpress.com",
        "shopify.com",
        "webflow.io",
        "site123.com",
        "blogspot.com",
        "yolasite.com",
        "jimdo.com",
    }
)

MULTI_PART_PUBLIC_SUFFIXES: frozenset[str] = frozenset(
    {
        "com.au",
        "net.au",
        "org.au",
        "edu.au",
        "gov.au",
        "asn.au",
        "id.au",
        "example.au",
        "co.nz",
        "net.nz",
        "org.nz",
        "govt.nz",
        "ac.nz",
        "school.nz",
        "kiwi.nz",
        "example.nz",
        "co.uk",
        "org.uk",
        "ac.uk",
        "gov.uk",
        "me.uk",
        "ltd.uk",
        "plc.uk",
        "example.uk",
        "gc.ca",
        "example.ca",
        "co.in",
        "net.in",
        "org.in",
        "gov.in",
        "ac.in",
        "co.za",
        "org.za",
        "gov.za",
        "com.br",
        "org.br",
        "gov.br",
        "com.mx",
        "org.mx",
        "gob.mx",
        "co.jp",
        "ne.jp",
        "or.jp",
        "go.jp",
        "co.kr",
        "or.kr",
        "com.sg",
        "org.sg",
        "gov.sg",
        "co.il",
        "org.il",
    }
)

# Canonical template precedence: earlier entries win a support-count tie.
ORACLE_TEMPLATE_ORDER: tuple[str, ...] = (
    "{first}.{last}",
    "{f}.{last}",
    "{first}.{l}",
    "{first}{last}",
    "{f}{last}",
    "{first}{l}",
    "{first}_{last}",
    "{f}_{last}",
    "{first}_{l}",
    "{first}-{last}",
    "{f}-{last}",
    "{first}-{l}",
    "{last}.{first}",
    "{last}{f}",
    "{first}",
    "{last}",
    "{f}{l}",
)

# Specificity order for direct 1:1 person<->email binding (most specific first).
ROSETTA_SPECIFICITY_ORDER: tuple[str, ...] = (
    "{first}.{last}",
    "{first}_{last}",
    "{first}-{last}",
    "{first}{last}",
    "{last}.{first}",
    "{f}.{last}",
    "{f}_{last}",
    "{f}-{last}",
    "{first}.{l}",
    "{first}_{l}",
    "{first}-{l}",
    "{f}{last}",
    "{first}{l}",
    "{last}{f}",
)

TWO_COMPONENT_TEMPLATES: frozenset[str] = frozenset(ROSETTA_SPECIFICITY_ORDER)

# Generic entity/trade tokens that carry no identity on their own.
GENERIC_ENTITY_TOKENS: frozenset[str] = frozenset(
    {
        "and",
        "the",
        "for",
        "with",
        "from",
        "of",
        "in",
        "at",
        "by",
        "on",
        "to",
        "llc",
        "inc",
        "incorporated",
        "ltd",
        "limited",
        "corp",
        "corporation",
        "co",
        "company",
        "companies",
        "group",
        "holdings",
        "enterprises",
        "industries",
        "solutions",
        "systems",
        "services",
        "service",
        "partners",
        "associates",
        "advisors",
        "consulting",
        "management",
        "operations",
        "international",
        "national",
        "american",
        "global",
        "usa",
        "us",
        "north",
        "south",
        "east",
        "west",
        "regional",
        "local",
        "brothers",
        "bros",
        "sons",
        "family",
        "custom",
        "pro",
        "plus",
        "tech",
        "technologies",
        "supply",
        "contracting",
        "contractors",
        "construction",
        "mechanical",
        "industrial",
        "commercial",
        "residential",
        "logistics",
        "transport",
        "transportation",
        "moving",
        "movers",
        "storage",
        "repair",
        "diesel",
        "truck",
        "trucks",
        "fleet",
        "auto",
        "automotive",
        "motors",
        "hospitality",
        "hotels",
        "hotel",
        "resorts",
        "resort",
        "lodging",
        "properties",
        "property",
        "rentals",
        "rental",
        "vacation",
        "homes",
        "realty",
        "ventures",
        "capital",
        "equity",
        "environmental",
        "restoration",
        "remediation",
        "abatement",
        "demolition",
        "plumbing",
        "heating",
        "cooling",
        "hvac",
        "electrical",
        "roofing",
        "healthcare",
        "medical",
        "dental",
        "clinic",
        "care",
        "health",
        "financial",
        "accounting",
        "insurance",
        "agency",
        "media",
        "digital",
        "studio",
        "labs",
    }
)

# Single common brand words excluded from distinctive stems so a company never
# matches an unrelated resident of a city with the same name.
AMBIGUOUS_SINGLE_BRAND_WORDS: frozenset[str] = frozenset(
    {
        "acme",
        "alpha",
        "apex",
        "atlantic",
        "atlas",
        "best",
        "blue",
        "capital",
        "central",
        "choice",
        "city",
        "classic",
        "coast",
        "coastal",
        "commercial",
        "complete",
        "consolidated",
        "continental",
        "cornerstone",
        "creative",
        "crown",
        "custom",
        "delta",
        "diamond",
        "direct",
        "dynamic",
        "eagle",
        "eastern",
        "elite",
        "empire",
        "excel",
        "express",
        "family",
        "federal",
        "first",
        "frontier",
        "gateway",
        "general",
        "global",
        "golden",
        "grand",
        "great",
        "green",
        "harbor",
        "heartland",
        "heritage",
        "horizon",
        "imperial",
        "independent",
        "industrial",
        "integrated",
        "interstate",
        "keystone",
        "legacy",
        "liberty",
        "local",
        "metro",
        "midwest",
        "modern",
        "mountain",
        "national",
        "north",
        "northern",
        "northwest",
        "pacific",
        "palmetto",
        "patriot",
        "peak",
        "pinnacle",
        "pioneer",
        "platinum",
        "premier",
        "prime",
        "priority",
        "pro",
        "professional",
        "progressive",
        "quality",
        "reliable",
        "republic",
        "river",
        "royal",
        "select",
        "silver",
        "smart",
        "south",
        "southern",
        "southwest",
        "specialty",
        "standard",
        "star",
        "state",
        "sterling",
        "summit",
        "sunbelt",
        "sunrise",
        "superior",
        "total",
        "tri",
        "trinity",
        "trust",
        "united",
        "universal",
        "valley",
        "vanguard",
        "victory",
        "vision",
        "west",
        "western",
        "world",
        "worldwide",
    }
)

_DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_EMAIL_RE = re.compile(r"^[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}$")

# ── Normalization helpers ───────────────────────────────────────────────────


def fold_ascii(text: object) -> str:
    """Fold ``text`` to a plain ASCII string, dropping combining marks."""
    norm = unicodedata.normalize("NFKD", str(text or ""))
    return norm.encode("ascii", "ignore").decode("ascii")


def ascii_alnum(text: object) -> str:
    """Lowercase ``text`` and keep only ASCII alphanumerics."""
    return re.sub(r"[^a-z0-9]", "", fold_ascii(text).lower())


def alpha_stem(token: object) -> str:
    """Lowercase ``token`` and keep only ASCII letters."""
    return re.sub(r"[^a-z]", "", fold_ascii(token).lower())


def clean_domain(value: object) -> str:
    """Normalize a URL, email address, or bare hostname into a lowercase host.

    Returns ``""`` when the value is not a syntactically valid domain.
    """
    raw = str(value or "").strip().lower()
    if not raw:
        return ""
    if "@" in raw and "://" not in raw:
        raw = raw.rsplit("@", 1)[-1]
    if "://" in raw:
        host = (urlsplit(raw).hostname or "").lower()
    else:
        host = (urlsplit(f"//{raw}").hostname or "").lower()
    host = host.rstrip(".")
    if host.startswith("www."):
        host = host[4:]
    if not host or "." not in host:
        return ""
    labels = host.split(".")
    if any(not _DOMAIN_LABEL_RE.fullmatch(lbl) for lbl in labels):
        return ""
    return host


def normalize_domain(value: object) -> str:
    """Alias of :func:`clean_domain` (the public, domain-flavoured name)."""
    return clean_domain(value)


def registrable_domain(domain: object) -> str:
    """Return the registrable domain (eTLD+1) using a multi-part suffix table."""
    dom = clean_domain(domain)
    if not dom:
        return ""
    parts = dom.split(".")
    if len(parts) <= 2:
        return dom
    tail2 = ".".join(parts[-2:])
    if tail2 in MULTI_PART_PUBLIC_SUFFIXES and len(parts) >= 3:
        return ".".join(parts[-3:])
    return tail2


def clean_email(value: object) -> str:
    """Lowercase, strip ``mailto:``, and validate a single ``local@domain`` address."""
    raw = str(value or "").strip()
    if raw.lower().startswith("mailto:"):
        raw = raw[7:].split("?", 1)[0].strip()
    raw = raw.lower()
    if not raw or not _EMAIL_RE.fullmatch(raw):
        return ""
    local, dom = raw.split("@", 1)
    return f"{local}@{dom.rstrip('.')}"


def normalize_email(value: object) -> str:
    """Alias of :func:`clean_email`."""
    return clean_email(value)


def is_generic_email(email: object) -> bool:
    """True when the local part is a shared role/functional mailbox, not a person."""
    cleaned = clean_email(email)
    if not cleaned:
        return True
    local = cleaned.split("@", 1)[0]
    if local in ROLE_MAILBOX_LOCAL_PARTS:
        return True
    base = re.sub(r"[0-9._-]+$", "", local)
    return bool(base) and base in ROLE_MAILBOX_LOCAL_PARTS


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
        "cha",
        "pmp",
        "dds",
        "dvm",
        "rn",
        "jd",
    }
)
_HONORIFICS = re.compile(r"^(?:mr|mrs|ms|miss|dr|prof|rev|hon)\.?\s+", re.I)


def split_first_last(person_name: object) -> tuple[str, str]:
    """Split a person's name into ``(first, last)``, stripping honorifics and credentials."""
    s = re.sub(r"\s+", " ", str(person_name or "")).strip()
    s = _HONORIFICS.sub("", s)
    words = [w.strip(".,;:-|\"'()[]") for w in s.split() if w.strip(".,;:-|\"'()[]")]
    while len(words) > 2 and ascii_alnum(words[-1]) in {ascii_alnum(x) for x in _NAME_SUFFIXES}:
        words.pop()
    if len(words) < 2:
        return (words[0] if words else ""), ""
    return words[0], words[-1]


# Modest English nickname table for full-variant corroboration. Never used to
# cross-match single initials.
_NICKNAMES: dict[str, tuple[str, ...]] = {
    "robert": ("rob", "bob", "bobby", "robbie"),
    "william": ("will", "bill", "billy", "liam"),
    "michael": ("mike", "mikey", "mick"),
    "james": ("jim", "jimmy", "jamie"),
    "richard": ("rick", "rich", "dick", "ricky"),
    "joseph": ("joe", "joey"),
    "thomas": ("tom", "tommy"),
    "charles": ("charlie", "chuck", "chas"),
    "christopher": ("chris", "topher"),
    "daniel": ("dan", "danny"),
    "matthew": ("matt", "matty"),
    "anthony": ("tony", "ant"),
    "donald": ("don", "donny"),
    "steven": ("steve", "stevie"),
    "stephen": ("steve", "stevie"),
    "andrew": ("andy", "drew"),
    "edward": ("ed", "eddie", "ted"),
    "benjamin": ("ben", "benny"),
    "katherine": ("kate", "katie", "kathy", "kat"),
    "elizabeth": ("liz", "beth", "betsy", "lizzie"),
    "jennifer": ("jen", "jenny"),
    "margaret": ("maggie", "meg", "peggy"),
    "patricia": ("pat", "patty", "tricia"),
    "deborah": ("deb", "debbie"),
    "rebecca": ("becca", "becky"),
    "samantha": ("sam", "sammy"),
    "alexander": ("alex", "al"),
    "nicholas": ("nick", "nicky"),
    "gregory": ("greg",),
    "timothy": ("tim", "timmy"),
    "patrick": ("pat", "paddy"),
    "raymond": ("ray",),
    "frank": ("frankie",),
    "lawrence": ("larry",),
    "peter": ("pete",),
    "jonathan": ("jon", "jonny"),
}


def expand_first_name_variants(first_name: object) -> tuple[str, ...]:
    """Return common full-length variants of ``first_name`` (including itself)."""
    stem = alpha_stem(first_name)
    if len(stem) < 2:
        return ()
    out: list[str] = [stem]
    for nick in _NICKNAMES.get(stem, ()):
        if nick not in out:
            out.append(nick)
    # Reverse direction: nickname -> formal name(s).
    for formal, nicks in _NICKNAMES.items():
        if stem in nicks and formal not in out:
            out.append(formal)
    return tuple(out)


def infer_template_from_name_email(first_name: object, last_name: object, email: object) -> str | None:
    """Infer an exact local-part template for ``(first_name, last_name, email)``.

    Returns ``None`` for role/free-webmail addresses or names too short to be
    distinctive. Never performs loose substring matching.
    """
    em = clean_email(email)
    if not em or is_generic_email(em):
        return None
    f = alpha_stem(first_name)
    ln = alpha_stem(last_name)
    if len(f) < 2 or len(ln) < 2:
        return None
    local = em.split("@", 1)[0]
    exact_map = {
        f"{f}.{ln}": "{first}.{last}",
        f"{f[0]}.{ln}": "{f}.{last}",
        f"{f}.{ln[0]}": "{first}.{l}",
        f"{f}_{ln}": "{first}_{last}",
        f"{f[0]}_{ln}": "{f}_{last}",
        f"{f}_{ln[0]}": "{first}_{l}",
        f"{f}-{ln}": "{first}-{last}",
        f"{f[0]}-{ln}": "{f}-{last}",
        f"{f}-{ln[0]}": "{first}-{l}",
        f"{f}{ln}": "{first}{last}",
        f"{ln}.{f}": "{last}.{first}",
        f"{f[0]}{ln}": "{f}{last}",
        f"{f}{ln[0]}": "{first}{l}",
        f"{ln}{f[0]}": "{last}{f}",
        f"{f}": "{first}",
        f"{ln}": "{last}",
    }
    if local in exact_map:
        return exact_map[local]
    for nick in expand_first_name_variants(f):
        if nick == f or len(nick) < 2:
            continue
        nick_map = {
            f"{nick}.{ln}": "{first}.{last}",
            f"{nick}_{ln}": "{first}_{last}",
            f"{nick}-{ln}": "{first}-{last}",
            f"{nick}.{ln[0]}": "{first}.{l}",
            f"{nick}_{ln[0]}": "{first}_{l}",
            f"{nick}-{ln[0]}": "{first}-{l}",
            f"{nick}{ln}": "{first}{last}",
            f"{ln}.{nick}": "{last}.{first}",
            f"{nick}{ln[0]}": "{first}{l}",
            f"{nick}": "{first}",
        }
        if local in nick_map:
            return nick_map[local]
    return None


def render_template(first_name: object, last_name: object, domain: object, template: str) -> str | None:
    """Render ``template`` for a person at ``domain``, or ``None`` when unrenderable."""
    f = alpha_stem(first_name)
    ln = alpha_stem(last_name)
    dom = clean_domain(domain)
    if len(f) < 2 or len(ln) < 2 or not dom:
        return None
    local_map = {
        "{first}.{last}": f"{f}.{ln}",
        "{f}.{last}": f"{f[0]}.{ln}",
        "{first}.{l}": f"{f}.{ln[0]}",
        "{first}{last}": f"{f}{ln}",
        "{f}{last}": f"{f[0]}{ln}",
        "{first}{l}": f"{f}{ln[0]}",
        "{first}_{last}": f"{f}_{ln}",
        "{f}_{last}": f"{f[0]}_{ln}",
        "{first}_{l}": f"{f}_{ln[0]}",
        "{first}-{last}": f"{f}-{ln}",
        "{f}-{last}": f"{f[0]}-{ln}",
        "{first}-{l}": f"{f}-{ln[0]}",
        "{last}.{first}": f"{ln}.{f}",
        "{last}{f}": f"{ln}{f[0]}",
        "{first}": f,
        "{last}": ln,
        "{f}{l}": f"{f[0]}{ln[0]}",
    }
    local = local_map.get(template)
    return f"{local}@{dom}" if local else None
