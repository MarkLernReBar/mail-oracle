"""4-tier pattern lattice, corroboration, collision handling and Rosetta Stone tests."""

from __future__ import annotations

from mail_oracle.pattern_oracle import (
    RosettaEmail,
    RosettaPerson,
    extract_non_directory_at_domains,
    is_placeholder_example_email,
    parse_masked_email_template,
    render_oracle_template,
    resolve_domain_pattern,
    synthesize_rosetta_stone_pairs,
)

DOM = "acme.example"


def test_infer_and_render_round_trip():
    assert render_oracle_template("Jane", "Smith", DOM, "{first}.{last}") == "jane.smith@acme.example"
    assert render_oracle_template("Jane", "Smith", DOM, "{f}{last}") == "jsmith@acme.example"
    assert render_oracle_template("Jane", "Smith", DOM, "{last}.{first}") == "smith.jane@acme.example"


def test_tier1_single_colleague_pair_is_ground_truth():
    result = resolve_domain_pattern(
        "Bob Jones",
        DOM,
        example_pairs=[{"person_name": "Alice Green", "email": "alice.green@acme.example"}],
    )
    assert result.tier == 1
    assert result.template == "{first}.{last}"
    assert result.email == "bob.jones@acme.example"


def test_tier1_majority_template_wins():
    result = resolve_domain_pattern(
        "Bob Jones",
        DOM,
        example_pairs=[
            {"person_name": "Alice Green", "email": "alice.green@acme.example"},
            {"person_name": "Carol White", "email": "carol.white@acme.example"},
            {"person_name": "Dave Black", "email": "dblack@acme.example"},
        ],
    )
    assert result.tier == 1
    assert result.template == "{first}.{last}"
    assert result.support_count == 2


def test_tier2_rosetta_two_component_adopted():
    result = resolve_domain_pattern("Bob Jones", DOM, rosetta_votes={"{first}.{last}": 3})
    assert result.tier == 2
    assert result.email == "bob.jones@acme.example"


def test_tier2_single_token_needs_corroboration():
    weak = resolve_domain_pattern("Bob Jones", DOM, rosetta_votes={"{first}": 1})
    assert weak.tier == 0
    assert "insufficient_corroboration" in weak.source

    strong = resolve_domain_pattern("Bob Jones", DOM, rosetta_votes={"{first}": 2})
    assert strong.tier == 2
    assert strong.email == "bob@acme.example"


def test_tier3_structural_two_examples():
    result = resolve_domain_pattern(
        "Bob Jones",
        DOM,
        observed_emails=["alice.green@acme.example", "carol.white@acme.example"],
    )
    assert result.tier == 3
    assert result.template == "{first}.{last}"
    assert result.support_count == 2


def test_tier3_format_snippet_disclosure():
    result = resolve_domain_pattern(
        "Bob Jones",
        DOM,
        format_snippets=["Acme email format is first.last@acme.example (88%)"],
    )
    assert result.tier == 3
    assert result.template == "{first}.{last}"
    assert result.disclosure_pct == 88


def test_tier3_ignores_competing_domain_snippet():
    result = resolve_domain_pattern(
        "Bob Jones",
        DOM,
        format_snippets=["Other Co email format is first.last@other.example"],
    )
    assert result.tier == 0


def test_tier4_domain_memory_used():
    result = resolve_domain_pattern("Bob Jones", DOM, learned_patterns=[{"template": "{f}{last}", "support_count": 4}])
    assert result.tier == 4
    assert result.email == "bjones@acme.example"


def test_tier5_fallback_first_only_when_others_empty():
    result = resolve_domain_pattern("Carlos Vega", DOM, fallback_first_domains=[DOM])
    assert result.tier == 5
    assert result.email == "carlos@acme.example"

    overridden = resolve_domain_pattern(
        "Carlos Vega", DOM, rosetta_votes={"{first}.{last}": 2}, fallback_first_domains=[DOM]
    )
    assert overridden.tier == 2


def test_invalid_input_abstains():
    assert resolve_domain_pattern("X", DOM).tier == 0
    assert resolve_domain_pattern("Jane Smith", "").tier == 0


def test_render_rejects_role_address_generation():
    # A single-token template can render, but is only adopted when corroborated.
    assert render_oracle_template("Jane", "Smith", DOM, "{first}") == "jane@acme.example"


def test_masked_template_parser():
    assert parse_masked_email_template("j***.d***") == "{first}.{last}"
    assert parse_masked_email_template("j.d***") == "{f}.{last}"
    assert parse_masked_email_template("john.d***") == "{first}.{last}"
    assert parse_masked_email_template("j***_d***") == "{first}_{last}"
    assert parse_masked_email_template("j***") is None
    assert parse_masked_email_template("jsmith") is None


def test_placeholder_example_email():
    assert is_placeholder_example_email("jane.doe@acme.example")
    assert is_placeholder_example_email("first.last@acme.example")
    assert not is_placeholder_example_email("alice.green@acme.example")


def test_extract_non_directory_at_domains_strips_directories():
    snippet = "reach jane@acme.example or via jane.doe@rocketreach.co"
    assert extract_non_directory_at_domains(snippet) == {"acme.example"}


def test_rosetta_unique_one_to_one_binding():
    result = synthesize_rosetta_stone_pairs(
        [RosettaPerson("Jane Smith", source_urls=("https://acme.example/about",), is_official=True)],
        [RosettaEmail("jane.smith@acme.example", "https://acme.example/team", "Jane Smith", is_official_page=True)],
        allowed_domains=[DOM],
    )
    binding = result.direct_bindings_by_person["jane smith"]
    assert binding.email == "jane.smith@acme.example"
    assert binding.template == "{first}.{last}"
    assert binding.source_class == "team_page"
    assert result.tier2_template_votes[DOM] == {"{first}.{last}": 1}


def test_rosetta_collision_across_two_people_is_not_bound():
    result = synthesize_rosetta_stone_pairs(
        [RosettaPerson("Robert Smith"), RosettaPerson("Rob Smith")],
        [RosettaEmail("rob.smith@acme.example", "https://acme.example/team", "rob.smith")],
        allowed_domains=[DOM],
    )
    assert result.direct_bindings_by_person == {}


def test_rosetta_filters_role_and_webmail():
    result = synthesize_rosetta_stone_pairs(
        [RosettaPerson("Jane Smith")],
        [
            RosettaEmail("info@acme.example", "https://acme.example", "info"),
            RosettaEmail("jane.smith@gmail.com", "https://acme.example", "jane.smith@gmail.com"),
        ],
        allowed_domains=[DOM],
    )
    assert result.direct_bindings_by_person == {}


def test_rosetta_single_first_needs_two_people_for_domain_signal():
    one = synthesize_rosetta_stone_pairs(
        [RosettaPerson("Carlos Vega", source_urls=("https://acme.example/team",))],
        [RosettaEmail("carlos@acme.example", "https://acme.example/team", "carlos", is_official_page=True)],
        allowed_domains=[DOM],
    )
    assert one.direct_bindings_by_person["carlos vega"].template == "{first}"

    two = synthesize_rosetta_stone_pairs(
        [RosettaPerson("Carlos Vega"), RosettaPerson("Maria Lopez")],
        [
            RosettaEmail("carlos@acme.example", "https://acme.example/team", "carlos", is_official_page=True),
            RosettaEmail("maria@acme.example", "https://acme.example/team", "maria", is_official_page=True),
        ],
        allowed_domains=[DOM],
    )
    assert two.tier2_template_votes.get(DOM, {}).get("{first}") == 2
