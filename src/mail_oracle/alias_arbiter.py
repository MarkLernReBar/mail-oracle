"""Company alias graph and deterministic LinkedIn discovery pre-gates.

A single brand token is a bad identity test: "Summit", "Premier" and "United"
appear in hundreds of unrelated companies, and a person's own name can contain
a company's stem. This module builds a :class:`CompanyAliasSet` from every
identity form a company publishes — canonical name, legal name, DBA, alternate
name, parent organisation and official domains — then applies deterministic
pre-gates to a LinkedIn discovery row.

The pre-gates are the cheap, zero-model filter that runs *before* any semantic
or paid adjudication:

* **Gate 1** — the URL is a real ``linkedin.com/in/<slug>`` profile.
* **Gate 2** — a valid human name can be extracted; its surname appears in the
  slug; and the company alias is not matched *only* inside the person's own name.
* **Gate 3** — no former-employment cue or ended date range modifies the target
  company, and no unrelated current employer is stated.

Rows that pass are banded ``green`` (exact alias/domain/stem match, no
ambiguity), ``amber`` (plausible DBA/parent/acronym requiring review) or
``red`` (rejected). ``amber`` is a routing signal, never an admission.

Pure standard library.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Literal

from ._normalize import (
    AMBIGUOUS_SINGLE_BRAND_WORDS,
    GENERIC_ENTITY_TOKENS,
    clean_domain,
)
from .qa_guards import validate_contact_person_name, validate_linkedin_profile_url

__all__ = [
    "CompanyAliasSet",
    "LinkedInGateEvaluation",
    "build_company_alias_set",
    "evaluate_linkedin_discovery_row",
]

_LEGAL_SUFFIX_RE = re.compile(
    r"\b(?:incorporated|inc|llc|l\.l\.c|ltd|limited|corp|corporation|co|company|"
    r"plc|pllc|lp|llp|pty|gmbh|s\.a\.r\.l|sarl|bv|b\.v|nv|n\.v|ag|oy|ab|as|aps)\b\.?",
    re.I,
)

_FORMER_CUE_RE = re.compile(r"\b(?:former|formerly|ex[-\s]|previously|past\b|alumnus|alumni)\b", re.I)
_ENDED_DATE_RANGE_RE = re.compile(
    r"\b(?:19|20)\d{2}\s*(?:[-–—]|to)\s*(?:19|20)\d{2}\b",
    re.I,
)
_PRESENT_CUE_RE = re.compile(r"\b(?:present|current|now)\b", re.I)
_EDUCATION_CUE_RE = re.compile(
    r"\b(?:university|college|school|bachelor|master|mba|degree|graduated|alumnus|alumni)\b", re.I
)

_ACRONYM3_STOPWORDS: frozenset[str] = frozenset(
    {
        "the",
        "and",
        "for",
        "inc",
        "llc",
        "ltd",
        "cor",
        "com",
        "net",
        "org",
        "usa",
        "int",
        "all",
        "new",
        "pro",
        "max",
        "top",
        "one",
        "air",
        "auto",
    }
)

_US_STATE_CODES: frozenset[str] = frozenset(
    {
        "AL",
        "AK",
        "AZ",
        "AR",
        "CA",
        "CO",
        "CT",
        "DE",
        "DC",
        "FL",
        "GA",
        "HI",
        "ID",
        "IL",
        "IN",
        "IA",
        "KS",
        "KY",
        "LA",
        "ME",
        "MD",
        "MA",
        "MI",
        "MN",
        "MS",
        "MO",
        "MT",
        "NE",
        "NV",
        "NH",
        "NJ",
        "NM",
        "NY",
        "NC",
        "ND",
        "OH",
        "OK",
        "OR",
        "PA",
        "RI",
        "SC",
        "SD",
        "TN",
        "TX",
        "UT",
        "VT",
        "VA",
        "WA",
        "WV",
        "WI",
        "WY",
        "AB",
        "BC",
        "MB",
        "NB",
        "NL",
        "NS",
        "ON",
        "PE",
        "QC",
        "SK",
    }
)

_LOCATION_CITY_STATE_RE = re.compile(
    r"(?:^|[,·•|\n])\s*[A-Za-z][A-Za-z .'-]{1,30},\s*(?:"
    + "|".join(sorted(_US_STATE_CODES))
    + r")\b(?:\s*,?\s*(?:United\s+States|USA|Canada|Area|Metropolitan\s+Area))?",
    re.I,
)

_TITLE_AFTER_COMMA_RE = re.compile(
    r"\b(?:ceo|cfo|coo|cto|president|owner|founder|partner|principal|director|vp|"
    r"vice\s+president|manager|controller|general\s+manager|head\s+of|chief|officer|"
    r"superintendent|estimator|broker|agent)\b",
    re.I,
)

_ALNUM_TOKEN_RE = re.compile(r"[a-z0-9]+")
_NON_ALPHA_RE = re.compile(r"[^a-z]")
_CLAUSE_SPLIT_RE = re.compile(r"[|;·•\n]+")
_STATE_CODE_FIND_RE = re.compile(r",\s*([A-Z]{2})\b(?=[\s,.;|•-]|$)")
_LOWER_NAME_TOK_RE = re.compile(r"[a-z][a-z'-]{0,24}")
_ALPHA_NAME_TOK_RE = re.compile(r"[A-Za-z'-]+")
_PAGE_ORG_NAME_RE = re.compile(r"\b(?:legalName|alternateName|parentOrganization|name)=([^;|,\n]{3,80})")
_WHITESPACE_RE = re.compile(r"\s+")


@dataclass(frozen=True)
class CompanyAliasSet:
    """Normalized identity aliases and distinctive stems for a target company."""

    canonical_name: str
    exact_aliases: tuple[str, ...]
    distinctive_stems: tuple[str, ...]
    domains: tuple[str, ...]

    def as_dict(self) -> dict[str, object]:
        """Plain-dict view for logs/tests."""
        return {
            "canonical_name": self.canonical_name,
            "exact_aliases": list(self.exact_aliases),
            "distinctive_stems": list(self.distinctive_stems),
            "domains": list(self.domains),
        }


@dataclass(frozen=True)
class LinkedInGateEvaluation:
    """Deterministic pre-gate + band classification for one LinkedIn discovery row."""

    band: Literal["green", "amber", "red"]
    reason: str
    person_name: str = ""
    employer_segment: str = ""
    normalized_url: str = ""


def _strip_legal_suffix(name: str) -> str:
    s = re.sub(r"\s*\([^)]*\)\s*", " ", str(name or ""))
    s = re.sub(r"\s+", " ", s).strip(" ,;:-|•")
    for _ in range(2):
        s = _LEGAL_SUFFIX_RE.sub("", s).strip(" ,;:-|•")
    return re.sub(r"\s+", " ", s).strip()


def _norm_alias(name: str) -> str:
    s = _strip_legal_suffix(name).lower()
    s = s.replace("&", " and ")
    s = re.sub(r"[^a-z0-9\s]", " ", s)
    return re.sub(r"\s+", " ", s).strip()


def build_company_alias_set(
    canonical_name: str,
    *,
    domains: Sequence[str] = (),
    legal_names: Sequence[str] = (),
    dba_names: Sequence[str] = (),
    alternate_names: Sequence[str] = (),
    parent_names: Sequence[str] = (),
    pages: Mapping[str, Mapping[str, object]] | None = None,
) -> CompanyAliasSet:
    """Build a :class:`CompanyAliasSet` from every published identity form.

    ``distinctive_stems`` are single tokens of length >= 5 that are neither
    ambiguous brand words nor generic entity/trade tokens, plus distinctive
    primary domain labels. A multi-word brand whose leading two words are both
    length >= 4 is added to ``exact_aliases`` as a shortened form so a LinkedIn
    employer like "Premier Coastal" matches without matching "Premier" alone.
    """
    clean_canon = _strip_legal_suffix(canonical_name) or str(canonical_name or "").strip()
    raw_aliases: list[str] = [
        canonical_name,
        clean_canon,
        *legal_names,
        *dba_names,
        *alternate_names,
        *parent_names,
        *_pages_aliases(pages),
    ]

    exact_aliases: list[str] = []
    seen_al: set[str] = set()
    for raw in raw_aliases:
        na = _norm_alias(raw)
        if len(na) >= 3 and na not in seen_al:
            seen_al.add(na)
            exact_aliases.append(na)

    norm_domains: list[str] = []
    for d in domains:
        nd = clean_domain(d)
        if nd and nd not in norm_domains:
            norm_domains.append(nd)

    stems: list[str] = []
    seen_st: set[str] = set()
    for al in exact_aliases:
        for tok in _ALNUM_TOKEN_RE.findall(al):
            if (
                len(tok) >= 5
                and not tok.isdigit()
                and tok not in AMBIGUOUS_SINGLE_BRAND_WORDS
                and tok not in GENERIC_ENTITY_TOKENS
                and tok not in seen_st
            ):
                seen_st.add(tok)
                stems.append(tok)
    for nd in norm_domains:
        lbl = nd.split(".", 1)[0]
        if (
            len(lbl) >= 6
            and lbl.isalpha()
            and lbl not in AMBIGUOUS_SINGLE_BRAND_WORDS
            and lbl not in GENERIC_ENTITY_TOKENS
            and lbl not in seen_st
        ):
            seen_st.add(lbl)
            stems.append(lbl)

    for al in list(exact_aliases[:4]):
        toks = [t for t in al.split() if len(t) >= 3 and t not in GENERIC_ENTITY_TOKENS]
        if len(toks) >= 3:
            prefix2 = f"{toks[0]} {toks[1]}"
            if (
                len(toks[0]) >= 4
                and len(toks[1]) >= 4
                and toks[0] not in seen_st
                and toks[1] not in seen_st
                and prefix2 not in seen_al
            ):
                seen_al.add(prefix2)
                exact_aliases.append(prefix2)

    return CompanyAliasSet(
        canonical_name=clean_canon,
        exact_aliases=tuple(exact_aliases[:18]),
        distinctive_stems=tuple(stems[:12]),
        domains=tuple(norm_domains[:6]),
    )


def _alias_matches_text(alias_set: CompanyAliasSet, text: str) -> tuple[bool, bool, bool]:
    """Return ``(domain_hit, exact_alias_hit, distinctive_stem_hit)`` for ``text``.

    ``City, ST`` location clauses are stripped before single stems are tested so
    a city-named brand never matches an unrelated resident of that city.
    """
    raw_low = (text or "").lower()
    norm_txt = re.sub(r"\s+", " ", re.sub(r"[^a-z0-9\s]", " ", raw_low.replace("&", " and "))).strip()
    dom_hit = any(
        bool(re.search(r"(?<![a-z0-9-])" + re.escape(d) + r"(?![a-z0-9-])", raw_low)) for d in alias_set.domains
    )
    exact_hit = any(
        bool(re.search(r"(?<![a-z0-9])" + re.escape(al) + r"(?![a-z0-9])", norm_txt))
        for al in alias_set.exact_aliases
        if len(al) >= 4
    )
    no_loc = _LOCATION_CITY_STATE_RE.sub(" ", text or "").lower()
    no_loc_norm = re.sub(r"\s+", " ", re.sub(r"[^a-z0-9\s]", " ", no_loc.replace("&", " and "))).strip()
    stem_hit = any(bool(re.search(r"\b" + re.escape(st) + r"\b", no_loc_norm)) for st in alias_set.distinctive_stems)
    return dom_hit, exact_hit, stem_hit


def _slug_matches_person_or_company(
    normalized_li_url: str, person_name: str, alias_set: CompanyAliasSet | None = None
) -> bool:
    """Check that a ``/in/<slug>`` or ``/pub/<slug>`` matches the person (or company)."""
    path = (normalized_li_url.split("?", 1)[0].split("#", 1)[0]).rstrip("/")
    segs = [s for s in path.split("/") if s]
    if "linkedin.com" not in normalized_li_url.lower():
        return False
    try:
        idx = segs.index("in") if "in" in segs else segs.index("pub")
    except ValueError:
        return False
    if idx + 1 >= len(segs):
        return False
    slug_low = _NON_ALPHA_RE.sub("", segs[idx + 1].lower())
    if not slug_low:
        return False
    words = [cleaned for w in person_name.split() if (cleaned := _NON_ALPHA_RE.sub("", w.lower()))]
    if len(words) < 2:
        return False
    first_n, surname = words[0], words[-1]
    if len(surname) >= 3 and (surname in slug_low or (len(surname) >= 5 and surname[:4] in slug_low)):
        return True
    if len(surname) < 3 and surname in slug_low:
        return True
    if len(first_n) >= 4 and f"{first_n}{surname[0]}" in slug_low:
        return True
    if alias_set is not None and any(st in slug_low for st in alias_set.distinctive_stems if len(st) >= 5):
        return True
    return False


def _matches_3char_acronym(alias_set: CompanyAliasSet, orig_text: str) -> bool:
    """Detect an exact uppercase 3-letter company acronym (routes to amber only)."""
    if not orig_text:
        return False
    cands: set[str] = set()
    for al in alias_set.exact_aliases:
        al_clean = _NON_ALPHA_RE.sub("", al)
        if len(al_clean) == 3 and al_clean.upper() not in _ACRONYM3_STOPWORDS:
            cands.add(al_clean.upper())
    canon_tok = re.sub(r"[^A-Za-z]", "", alias_set.canonical_name or "")
    if len(canon_tok) == 3 and canon_tok.isupper() and canon_tok not in _ACRONYM3_STOPWORDS:
        cands.add(canon_tok)
    return any(bool(re.search(r"\b" + re.escape(ac) + r"\b", orig_text)) for ac in cands)


def _classify_former_cue_in_text(
    text: str, alias_set: CompanyAliasSet
) -> Literal["none", "target_former", "compound_amber"]:
    """Distinguish direct former-at-target cues from compound current+former bios."""
    if not text or not _FORMER_CUE_RE.search(text):
        return "none"
    clauses = [c.strip() for c in _CLAUSE_SPLIT_RE.split(text) if c.strip()]
    has_current_target = False
    has_former_target = False
    for cl in clauses:
        d_h, e_h, s_h = _alias_matches_text(alias_set, cl)
        cl_target = d_h or e_h or s_h
        cl_former = bool(_FORMER_CUE_RE.search(cl))
        if cl_former and cl_target:
            has_former_target = True
        elif cl_target and not cl_former:
            has_current_target = True
    if has_former_target:
        return "target_former"
    if has_current_target:
        return "compound_amber"
    return "target_former"


def _has_ended_date_near_alias(text: str, alias_set: CompanyAliasSet) -> bool:
    """Reject an ended date range adjacent to an alias unless it is education or Present."""
    if not text or not _ENDED_DATE_RANGE_RE.search(text):
        return False
    t_low = text.lower()
    probes = [*alias_set.exact_aliases[:6], *alias_set.distinctive_stems[:6], *alias_set.domains[:3]]
    for m_d in _ENDED_DATE_RANGE_RE.finditer(t_low):
        pre_edu = t_low[max(0, m_d.start() - 50) : m_d.start()]
        if _EDUCATION_CUE_RE.search(pre_edu):
            continue
        win = t_low[max(0, m_d.start() - 100) : min(len(t_low), m_d.end() + 100)]
        if _PRESENT_CUE_RE.search(win):
            continue
        if any(p and p in win for p in probes):
            return True
    return False


def _detect_conflicting_state(text: str, company_state: str | None) -> bool:
    """True when ``text`` states a different US/CA state and never mentions ``company_state``."""
    cs = (company_state or "").strip().upper()
    if len(cs) != 2 or cs not in _US_STATE_CODES:
        return False
    found = {
        m.group(1).upper()
        for m in _STATE_CODE_FIND_RE.finditer(text or "")
        if m.group(1).upper() in _US_STATE_CODES
    }
    return bool(found) and cs not in found


def _clean_li_person_prefix(raw_prefix: str) -> str:
    s = re.sub(r"\s+", " ", str(raw_prefix or "")).strip(" -–—|,;:")
    s = re.sub(r"\s*\([^)]{1,24}\)\s*", " ", s)
    s = re.sub(r'\s*"[^"]{1,18}"\s*', " ", s)
    s = re.sub(r"\s+", " ", s).strip(" -–—|,;:")
    s = re.sub(r"^(?:Mr\.?|Mrs\.?|Ms\.?|Dr\.?|Prof\.?)\s+", "", s, flags=re.I)
    s = re.sub(r",\s*(?:[A-Z]{2,8}(?:[-./][A-Z0-9]{1,6})?|Ph\.?D\.?|Esq\.?|Jr\.?|Sr\.?)\s*\.?$", "", s).strip(
        " -–—|,;:"
    )
    toks = s.split()
    if 2 <= len(toks) <= 3 and s == s.lower() and all(_LOWER_NAME_TOK_RE.fullmatch(w) for w in toks):
        s = " ".join(w[0].upper() + w[1:] for w in toks)
    return s


def _extract_name_and_employer(title: str, snippet: str) -> tuple[str, str, str]:
    """Split a LinkedIn result title/snippet into ``(person_name, after_dash, employer_segment)``."""
    raw_title = str(title or "").strip()
    raw_snip = str(snippet or "").strip()
    if not raw_title and raw_snip:
        lines = [ln.strip() for ln in raw_snip.splitlines() if ln.strip()]
        if lines:
            raw_title = lines[0]
            raw_snip = "\n".join(lines[1:]) if len(lines) > 1 else ""
    t = re.sub(r"\s*\|\s*LinkedIn\s*$", "", raw_title, flags=re.I)
    parts = re.split(r"(?:\s+[-–—|•]\s+|\s+[-–—|•](?=[A-Z])|(?<=[a-z.])[-–—|•]\s+(?=[A-Z]))", t, maxsplit=1)
    if len(parts) == 1 and ":" in t:
        parts = t.split(":", 1)
    left_raw = parts[0] if parts else ""
    after_dash = parts[1].strip() if len(parts) > 1 else ""
    if "," in left_raw:
        c_left, c_right = left_raw.split(",", 1)
        if 2 <= len(c_left.strip().split()) <= 3 and _TITLE_AFTER_COMMA_RE.search(c_right):
            left_raw = c_left
            after_dash = f"{c_right.strip()} {after_dash}".strip()
    person_name = _clean_li_person_prefix(left_raw)
    employer_seg = f"{after_dash}\n{raw_snip}".strip()
    return person_name, after_dash, employer_seg


def evaluate_linkedin_discovery_row(
    *,
    url: str,
    title: str,
    snippet: str,
    alias_set: CompanyAliasSet,
    company_state: str | None = None,
) -> LinkedInGateEvaluation:
    """Apply discovery pre-gates 1-3 and return a ``green``/``amber``/``red`` band."""
    li_v = validate_linkedin_profile_url(url)
    if not li_v.valid or not li_v.normalized_url:
        return LinkedInGateEvaluation(band="red", reason="gate1_invalid_linkedin_url")

    force_amber: list[str] = []
    person_name, after_dash, employer_seg = _extract_name_and_employer(title, snippet)
    if person_name and not validate_contact_person_name(person_name).valid:
        toks_lc = person_name.split()
        if (
            2 <= len(toks_lc) <= 4
            and all(_ALPHA_NAME_TOK_RE.fullmatch(tk) for tk in toks_lc)
            and any(tk[0].islower() for tk in toks_lc)
        ):
            tc_name = " ".join(tk.capitalize() if tk[0].islower() else tk for tk in toks_lc)
            if validate_contact_person_name(tc_name).valid and _slug_matches_person_or_company(
                li_v.normalized_url, tc_name, alias_set
            ):
                person_name = tc_name
    if not person_name or not validate_contact_person_name(person_name).valid:
        return LinkedInGateEvaluation(
            band="red", reason="gate2_invalid_person_name", normalized_url=li_v.normalized_url
        )
    if not _slug_matches_person_or_company(li_v.normalized_url, person_name, alias_set):
        return LinkedInGateEvaluation(
            band="red",
            reason="gate2_slug_surname_mismatch",
            person_name=person_name,
            normalized_url=li_v.normalized_url,
        )

    dom_hit, exact_hit, stem_hit = _alias_matches_text(alias_set, employer_seg)
    acr3_hit = _matches_3char_acronym(alias_set, employer_seg)
    name_dom, name_exact, name_stem = _alias_matches_text(alias_set, person_name)
    name_collides_stem_only = False
    if name_dom or name_exact or name_stem:
        emp_without_self = re.sub(
            r"(?<![a-z0-9])" + re.escape(person_name) + r"(?![a-z0-9])", " ", employer_seg, flags=re.I
        )
        ws_dom, ws_exact, ws_stem = _alias_matches_text(alias_set, emp_without_self)
        if not (ws_dom or ws_exact or ws_stem):
            return LinkedInGateEvaluation(
                band="red",
                reason="gate2_alias_only_in_person_name",
                person_name=person_name,
                employer_segment=employer_seg,
                normalized_url=li_v.normalized_url,
            )
        if not (ws_dom or ws_exact):
            name_collides_stem_only = True
            force_amber.append("amber_family_owner_stem")

    title_after = title.split(" - ", 1)[1] if " - " in title else ""
    fc_title = _classify_former_cue_in_text(title_after, alias_set)
    fc_emp = _classify_former_cue_in_text(employer_seg, alias_set)
    if fc_title == "target_former" or fc_emp == "target_former":
        return LinkedInGateEvaluation(
            band="red",
            reason="gate3_former_employment_cue",
            person_name=person_name,
            employer_segment=employer_seg,
            normalized_url=li_v.normalized_url,
        )
    if fc_title == "compound_amber" or fc_emp == "compound_amber":
        force_amber.append("amber_compound_former_bio")
    if _has_ended_date_near_alias(employer_seg, alias_set):
        return LinkedInGateEvaluation(
            band="red",
            reason="gate3_ended_date_range",
            person_name=person_name,
            employer_segment=employer_seg,
            normalized_url=li_v.normalized_url,
        )

    brand_words_4 = {
        tok
        for al in alias_set.exact_aliases[:6]
        for tok in al.split()
        if len(tok) >= 4 and tok not in GENERIC_ENTITY_TOKENS
    }
    headline_binds_target = bool(dom_hit or exact_hit or stem_hit or acr3_hit) or any(
        re.search(r"\b" + re.escape(bw) + r"\b", after_dash.lower()) for bw in brand_words_4
    )

    if (
        headline_binds_target
        and not force_amber
        and (dom_hit or exact_hit or (stem_hit and not name_collides_stem_only))
    ):
        return LinkedInGateEvaluation(
            band="green",
            reason="green_alias_or_domain_match",
            person_name=person_name,
            employer_segment=employer_seg,
            normalized_url=li_v.normalized_url,
        )

    emp_low_norm = re.sub(r"[^a-z0-9\s]", " ", _LOCATION_CITY_STATE_RE.sub(" ", employer_seg).lower())
    has_any_brand_word = any(re.search(r"\b" + re.escape(bw) + r"\b", emp_low_norm) for bw in brand_words_4)
    if not (dom_hit or exact_hit or stem_hit or acr3_hit or has_any_brand_word) and _detect_conflicting_state(
        f"{title} {snippet}", company_state
    ):
        return LinkedInGateEvaluation(
            band="red",
            reason="red_conflicting_state_no_alias",
            person_name=person_name,
            employer_segment=employer_seg,
            normalized_url=li_v.normalized_url,
        )

    amber_reason = (
        force_amber[0] if force_amber else ("amber_3char_acronym" if acr3_hit else "amber_possible_dba_or_parent")
    )
    return LinkedInGateEvaluation(
        band="amber",
        reason=amber_reason,
        person_name=person_name,
        employer_segment=employer_seg,
        normalized_url=li_v.normalized_url,
    )


def _pages_aliases(pages: Mapping[str, Mapping[str, object]] | None) -> list[str]:
    """Best-effort harvest of organisation names from page text (JSON-LD ``name=`` lines)."""
    if not pages:
        return []
    found: list[str] = []
    for doc in pages.values():
        txt = str((doc or {}).get("text") or "")
        for m in _PAGE_ORG_NAME_RE.finditer(txt):
            clean = _WHITESPACE_RE.sub(" ", m.group(1)).strip(" .,:;-|©")
            if 3 <= len(clean) <= 80 and "=" not in clean and "http" not in clean.lower():
                found.append(clean)
    return found[:16]
