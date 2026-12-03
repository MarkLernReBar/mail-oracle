"""QA hard-gate tests: LinkedIn URLs, person names, mail-domain classification, split binding."""

from __future__ import annotations

import pytest

from mail_oracle.qa_guards import (
    SplitDomainEvidence,
    is_free_webmail_domain,
    is_non_corporate_mail_domain,
    is_role_mailbox,
    validate_contact_person_name,
    validate_linkedin_profile_url,
    verify_split_mail_domain,
)


def test_valid_personal_profile():
    result = validate_linkedin_profile_url("https://www.linkedin.com/in/jane-smith")
    assert result.valid
    assert result.normalized_url == "https://www.linkedin.com/in/jane-smith"
    assert result.slug == "jane-smith"


def test_http_upgraded_and_query_stripped():
    result = validate_linkedin_profile_url("http://linkedin.com/in/jane-smith?trk=abc#frag")
    assert result.valid
    assert result.normalized_url == "https://www.linkedin.com/in/jane-smith"


def test_pub_profile_with_trailing_ids():
    result = validate_linkedin_profile_url("https://www.linkedin.com/pub/jane-smith/12/345/678")
    assert result.valid
    assert result.slug == "jane-smith"


def test_country_subdomain_allowed():
    assert validate_linkedin_profile_url("https://uk.linkedin.com/in/jane-smith").valid


@pytest.mark.parametrize(
    "url,reason",
    [
        ("https://www.linkedin.com/company/acme", "company_page_not_person"),
        ("https://www.linkedin.com/school/acme", "company_page_not_person"),
        ("https://facebook.com/jane.smith", "non_linkedin_host"),
        ("https://www.linkedin.com/feed/", "non_profile_linkedin_path"),
        ("https://help.linkedin.com/in/jane", "non_profile_linkedin_path"),
        ("https://www.linkedin.com/in/search", "malformed_url"),
        ("ftp://www.linkedin.com/in/jane", "malformed_url"),
        ("https://www.linkedin.com/in/", "malformed_url"),
        ("not a url", "malformed_url"),
    ],
)
def test_linkedin_rejections(url, reason):
    result = validate_linkedin_profile_url(url)
    assert not result.valid
    assert result.reason == reason


def test_linkedin_rejects_credentials_and_bad_port():
    assert not validate_linkedin_profile_url("https://user:pass@www.linkedin.com/in/jane").valid
    assert not validate_linkedin_profile_url("https://www.linkedin.com:8080/in/jane").valid


@pytest.mark.parametrize(
    "name",
    ["Jane Smith", "Dr. Jane Smith", "Mary-Jane O'Brien", "Ludwig van Beethoven"],
)
def test_valid_person_names(name):
    assert validate_contact_person_name(name).valid


@pytest.mark.parametrize(
    "name,reason",
    [
        ("", "empty_name"),
        ("N/A", "placeholder_name"),
        ("info", "placeholder_name"),
        ("Jane", "single_token_name"),
        ("Smith Family Trust", "family_group_name"),
        ("123 Main Street", "invalid_characters_or_digits"),
        ("jane.smith@acme.example", "url_or_platform_keyword"),
        ("Acme Roofing", "company_or_role_token"),
        ("Contact Us", "placeholder_name"),
        ("Jane Smith Jones Adams Brown Clark Lee", "excessive_tokens"),
        ("1234", "invalid_characters_or_digits"),
    ],
)
def test_invalid_person_names(name, reason):
    result = validate_contact_person_name(name)
    assert not result.valid
    if reason:
        assert result.reason == reason


def test_role_mailbox_and_webmail_classification():
    assert is_role_mailbox("info@acme.example")
    assert is_role_mailbox("sales1@acme.example")
    assert is_role_mailbox("noreply@acme.example")
    assert not is_role_mailbox("jane.smith@acme.example")
    assert is_free_webmail_domain("jane@gmail.com")
    assert not is_free_webmail_domain("jane@acme.example")
    assert is_non_corporate_mail_domain("jane@weebly.com")
    assert is_non_corporate_mail_domain("jane@sendgrid.net")
    assert not is_non_corporate_mail_domain("jane@acme.example")


def test_split_exact_and_subdomain_match():
    exact = verify_split_mail_domain(web_domain="acme.example", mail_domain="acme.example")
    assert exact.allowed and exact.is_split is False
    sub = verify_split_mail_domain(web_domain="acme.example", mail_domain="mail.acme.example")
    assert sub.allowed and sub.basis == "subdomain_match"


def test_split_rejects_webmail_even_if_allowlisted():
    verdict = verify_split_mail_domain(
        web_domain="acme.example", mail_domain="gmail.com", allowed_mail_domains=["gmail.com"]
    )
    assert not verdict.allowed
    assert verdict.basis == "webmail_disallowed"


def test_split_allowlist_and_predicate():
    allow = verify_split_mail_domain(
        web_domain="acme.example", mail_domain="acme-mail.example", allowed_mail_domains=["acme-mail.example"]
    )
    assert allow.allowed and allow.basis == "explicit_allowlist"
    pred = verify_split_mail_domain(
        web_domain="acme.example", mail_domain="acme-mail.example", predicate=lambda w, m: m == "acme-mail.example"
    )
    assert pred.allowed and pred.basis == "custom_predicate"


def test_split_mailto_evidence():
    evidence = SplitDomainEvidence(web_domain="acme.example", on_page_mailto_domains=["acme-mail.example"])
    verdict = verify_split_mail_domain(web_domain="acme.example", mail_domain="acme-mail.example", evidence=evidence)
    assert verdict.allowed and verdict.basis == "on_page_mailto"


def test_split_spf_evidence():
    evidence = SplitDomainEvidence(
        web_domain="acme.example", spf_records=["v=spf1 include:mail.acme-mail.example ~all"]
    )
    verdict = verify_split_mail_domain(web_domain="acme.example", mail_domain="acme-mail.example", evidence=evidence)
    assert verdict.allowed and verdict.basis == "spf_corroborated"


def test_split_mx_evidence():
    evidence = SplitDomainEvidence(web_domain="acme.example", mx_hosts=["mx.acme-mail.example"])
    verdict = verify_split_mail_domain(web_domain="acme.example", mail_domain="acme-mail.example", evidence=evidence)
    assert verdict.allowed and verdict.basis == "mx_corroborated"


def test_split_brand_token_evidence():
    evidence = SplitDomainEvidence(web_domain="northstarjoinery.example", brand_tokens=["northstar"])
    verdict = verify_split_mail_domain(
        web_domain="northstarjoinery.example", mail_domain="northstar-mail.example", evidence=evidence
    )
    assert verdict.allowed and verdict.basis == "brand_token_corroborated"


def test_split_uncorroborated_mismatch():
    verdict = verify_split_mail_domain(web_domain="acme.example", mail_domain="acme-mail.example")
    assert not verdict.allowed
    assert verdict.basis == "uncorroborated_mismatch"


def test_split_invalid_domain():
    verdict = verify_split_mail_domain(web_domain="", mail_domain="acme.example")
    assert not verdict.allowed and verdict.basis == "invalid_domain"
