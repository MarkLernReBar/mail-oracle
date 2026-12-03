"""Company alias graph and deterministic LinkedIn discovery pre-gate tests."""

from __future__ import annotations

from mail_oracle.alias_arbiter import build_company_alias_set, evaluate_linkedin_discovery_row

ALIASES = build_company_alias_set(
    "Northstar Joinery LLC",
    domains=["northstarjoinery.example"],
    legal_names=["Northstar Joinery Incorporated"],
    dba_names=["Northstar Custom Woodworks"],
    alternate_names=["Northstar Woodworks"],
)


def test_build_alias_set_collects_legal_dba_and_domains():
    assert "northstar joinery" in ALIASES.exact_aliases
    assert "northstar custom woodworks" in ALIASES.exact_aliases
    assert "northstar woodworks" in ALIASES.exact_aliases
    assert "northstar" in ALIASES.distinctive_stems
    assert "northstarjoinery.example" in ALIASES.domains


def test_green_band_exact_alias_match():
    result = evaluate_linkedin_discovery_row(
        url="https://www.linkedin.com/in/jane-smith",
        title="Jane Smith - Controller at Northstar Joinery | LinkedIn",
        snippet="Northstar Joinery is a custom woodworking shop. Jane Smith, Controller.",
        alias_set=ALIASES,
    )
    assert result.band == "green"
    assert result.person_name == "Jane Smith"
    assert result.normalized_url == "https://www.linkedin.com/in/jane-smith"


def test_green_band_dba_match():
    result = evaluate_linkedin_discovery_row(
        url="https://www.linkedin.com/in/omar-haddad",
        title="Omar Haddad - Owner at Northstar Custom Woodworks | LinkedIn",
        snippet="Northstar Custom Woodworks.",
        alias_set=ALIASES,
    )
    assert result.band == "green"


def test_red_band_invalid_linkedin_url():
    result = evaluate_linkedin_discovery_row(
        url="https://www.linkedin.com/company/northstar",
        title="Jane Smith - Controller at Northstar Joinery",
        snippet="",
        alias_set=ALIASES,
    )
    assert result.band == "red"
    assert result.reason == "gate1_invalid_linkedin_url"


def test_red_band_slug_surname_mismatch():
    result = evaluate_linkedin_discovery_row(
        url="https://www.linkedin.com/in/bob-jones",
        title="Jane Smith - Controller at Northstar Joinery",
        snippet="",
        alias_set=ALIASES,
    )
    assert result.band == "red"
    assert result.reason == "gate2_slug_surname_mismatch"


def test_red_band_former_employment_cue():
    result = evaluate_linkedin_discovery_row(
        url="https://www.linkedin.com/in/jane-smith",
        title="Jane Smith - Former Controller at Northstar Joinery | LinkedIn",
        snippet="Formerly at Northstar Joinery.",
        alias_set=ALIASES,
    )
    assert result.band == "red"
    assert result.reason == "gate3_former_employment_cue"


def test_red_band_ended_date_range():
    result = evaluate_linkedin_discovery_row(
        url="https://www.linkedin.com/in/jane-smith",
        title="Jane Smith - Controller at Northstar Joinery | LinkedIn",
        snippet="Northstar Joinery 2018 - 2022. Controller.",
        alias_set=ALIASES,
    )
    assert result.band == "red"
    assert result.reason == "gate3_ended_date_range"


def test_red_band_alias_only_in_person_name():
    alias_set = build_company_alias_set("Northstar Joinery", domains=["northstarjoinery.example"])
    result = evaluate_linkedin_discovery_row(
        url="https://www.linkedin.com/in/northstar-joinery",
        title="Northstar Joinery",
        snippet="",
        alias_set=alias_set,
    )
    assert result.band == "red"
    assert result.reason == "gate2_alias_only_in_person_name"


def test_amber_band_three_letter_acronym():
    alias_set = build_company_alias_set("MHC", domains=["mhc-care.example"])
    result = evaluate_linkedin_discovery_row(
        url="https://www.linkedin.com/in/jane-smith",
        title="Jane Smith - Director at Managed Health | LinkedIn",
        snippet="MHC operates clinics.",
        alias_set=alias_set,
    )
    assert result.band == "amber"
    assert result.reason == "amber_3char_acronym"


def test_red_band_conflicting_state_without_alias():
    result = evaluate_linkedin_discovery_row(
        url="https://www.linkedin.com/in/jane-smith",
        title="Jane Smith - Controller at Some Unrelated Firm | LinkedIn",
        snippet="Based in Miami, FL. Controller at Some Unrelated Firm.",
        alias_set=build_company_alias_set("Northstar Joinery", domains=["northstarjoinery.example"]),
        company_state="OR",
    )
    assert result.band == "red"
    assert result.reason == "red_conflicting_state_no_alias"
