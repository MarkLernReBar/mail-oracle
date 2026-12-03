#!/usr/bin/env python3
"""Executable, offline demo for mail-oracle.

Runs the whole pipeline against synthetic data — no network, no credentials:

1. Build a company alias graph from legal/DBA/alternate names.
2. Learn an email pattern from known colleague emails (Tier-1 lattice).
3. Cross-source pair verified people to unbound emails (Rosetta Stone).
4. Recover a catch-all address through the ``fv=0`` waterfall with a mock
   verifier, and emit a sealed verbatim receipt.
5. Run the strict QA hard gates over a small contact list.

Pass ``--live-dns <domain>`` to additionally fingerprint a real domain's mail
topology (this is the only step that touches the network).
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from datetime import timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from mail_oracle.alias_arbiter import build_company_alias_set, evaluate_linkedin_discovery_row  # noqa: E402
from mail_oracle.catchall_waterfall import (  # noqa: E402
    MailboxProof,
    MailboxRequest,
    MailboxVerdict,
    MultiProviderCatchAllMailboxPort,
    SecondaryVerdict,
)
from mail_oracle.dns_topology import resolve_domain_mail_topology_sync  # noqa: E402
from mail_oracle.pattern_oracle import (  # noqa: E402
    RosettaEmail,
    RosettaPerson,
    resolve_domain_pattern,
    synthesize_rosetta_stone_pairs,
)
from mail_oracle.qa_guards import (  # noqa: E402
    validate_contact_person_name,
    validate_linkedin_profile_url,
    verify_split_mail_domain,
)
from mail_oracle.receipts import build_mailbox_receipt, utc_now  # noqa: E402

DOMAIN = "northstarjoinery.example"


def section(title: str) -> None:
    print(f"\n{'=' * 72}\n{title}\n{'=' * 72}")


def demo_alias_graph() -> object:
    section("1. Company alias graph (legal / DBA / alternate names)")
    alias_set = build_company_alias_set(
        "Northstar Joinery LLC",
        domains=[DOMAIN],
        legal_names=["Northstar Joinery Incorporated"],
        dba_names=["Northstar Custom Woodworks"],
        alternate_names=["Northstar Woodworks"],
    )
    print(json.dumps(alias_set.as_dict(), indent=2))

    row = evaluate_linkedin_discovery_row(
        url="https://www.linkedin.com/in/dana-okafor",
        title="Dana Okafor - Controller at Northstar Joinery | LinkedIn",
        snippet="Northstar Joinery is a custom woodworking shop.",
        alias_set=alias_set,
    )
    print(f"\nDiscovery pre-gates -> band={row.band!r} reason={row.reason!r} person={row.person_name!r}")
    return alias_set


def demo_pattern_learning() -> str:
    section("2. Known colleagues -> Tier-1 pattern lattice")
    colleagues = [
        {"person_name": "Dana Okafor", "email": "dana.okafor@northstarjoinery.example"},
        {"person_name": "Priya Raman", "email": "priya.raman@northstarjoinery.example"},
    ]
    result = resolve_domain_pattern("Marcus Bell", DOMAIN, example_pairs=colleagues)
    print(
        json.dumps(
            {"email": result.email, "template": result.template, "tier": result.tier, "support": result.support_count},
            indent=2,
        )
    )
    return result.email or ""


def demo_rosetta_stone() -> dict:
    section("3. Rosetta Stone cross-source pairing (R x U)")
    people = [
        RosettaPerson("Dana Okafor", source_urls=(f"https://{DOMAIN}/team",), is_official=True),
        RosettaPerson("Priya Raman", source_urls=(f"https://{DOMAIN}/team",), is_official=True),
    ]
    unbound = [
        RosettaEmail(f"dana.okafor@{DOMAIN}", f"https://{DOMAIN}/team", "Dana Okafor", is_official_page=True),
        RosettaEmail(f"priya.raman@{DOMAIN}", f"https://{DOMAIN}/team", "Priya Raman", is_official_page=True),
        RosettaEmail(f"info@{DOMAIN}", f"https://{DOMAIN}/contact", "info"),
    ]
    result = synthesize_rosetta_stone_pairs(people, unbound, allowed_domains=[DOMAIN])
    for person, binding in sorted(result.direct_bindings_by_person.items()):
        print(f"  {person:<14} -> {binding.email}  (template={binding.template}, class={binding.source_class})")
    print(f"  domain pattern votes: {result.tier2_template_votes.get(DOMAIN, {})}")

    # A single-token collision across two people must never be bound.
    collision = synthesize_rosetta_stone_pairs(
        [RosettaPerson("Robert Smith"), RosettaPerson("Rob Smith")],
        [RosettaEmail(f"rob.smith@{DOMAIN}", f"https://{DOMAIN}/team", "rob.smith")],
        allowed_domains=[DOMAIN],
    )
    print(f"  collision bindings (expected empty): {collision.direct_bindings_by_person}")
    return result.tier2_template_votes.get(DOMAIN, {})


def demo_waterfall() -> None:
    section("4. Catch-all waterfall (fv=0) with mock verifiers + sealed receipt")

    class MockPrimary:
        async def verify_mailbox(self, request, *, tenant, origin_run, deadline):
            return MailboxVerdict(
                email=request.email,
                state="verified",
                proof=MailboxProof(
                    verification_endpoint_result="primary:mock",
                    result="valid",
                    recommendation="risky",
                    is_valid=True,
                    is_catch_all=True,
                ),
            )

    class MockSecondary:
        name = "mock-specialist"

        async def check_email(self, email, *, domain, timeout=10.0):
            return SecondaryVerdict(provider=self.name, email=email, status="deliverable", cost_usd=0.005)

    port = MultiProviderCatchAllMailboxPort(MockPrimary(), secondary_chain=[MockSecondary()])
    verdict = asyncio.run(
        port.verify_mailbox(
            MailboxRequest(tenant="demo", email=f"marcus.bell@{DOMAIN}"),
            tenant="demo",
            origin_run="demo-run",
            deadline=1.0,
        )
    )
    print(f"  state={verdict.state} proof={verdict.proof.verification_endpoint_result if verdict.proof else None}")
    print(json.dumps({"metrics": port.metrics.__dict__}, indent=2, default=str))

    # Emit a sealed, verbatim receipt for the promoted address.
    observed = utc_now()
    payload = {
        "request_id": "mock-req-0001",
        "email": f"marcus.bell@{DOMAIN}",
        "provider": "mock-specialist",
        "cached": False,
        "is_valid": True,
        "is_catch_all": False,
    }
    receipt = build_mailbox_receipt(
        f"marcus.bell@{DOMAIN}",
        payload=payload,
        request_started_at=observed,
        response_received_at=observed + timedelta(milliseconds=250),
        provider="mock-specialist",
    )
    print("\n  sealed receipt:")
    print(json.dumps(json.loads(receipt.to_json()), indent=2))


def demo_qa_audit() -> None:
    section("5. Strict QA hard-gate audit")
    contacts = [
        {
            "name": "Dana Okafor",
            "email": f"dana.okafor@{DOMAIN}",
            "linkedin_url": "https://www.linkedin.com/in/dana-okafor",
            "web_domain": DOMAIN,
        },
        {
            "name": "info",
            "email": f"info@{DOMAIN}",
            "linkedin_url": "https://www.linkedin.com/company/northstar",
            "web_domain": DOMAIN,
        },
        {
            "name": "Acme Roofing",
            "email": f"jane@{DOMAIN}",
            "linkedin_url": "https://www.linkedin.com/in/jane-doe",
            "web_domain": DOMAIN,
        },
    ]
    for contact in contacts:
        findings: list[str] = []
        name_v = validate_contact_person_name(contact["name"])
        if not name_v.valid:
            findings.append(f"person_name:{name_v.reason}")
        li_v = validate_linkedin_profile_url(contact["linkedin_url"])
        if not li_v.valid:
            findings.append(f"linkedin:{li_v.reason}")
        mail_domain = contact["email"].rsplit("@", 1)[-1]
        sd = verify_split_mail_domain(web_domain=contact["web_domain"], mail_domain=mail_domain)
        if not sd.allowed:
            findings.append(f"domain_binding:{sd.basis}")
        status = "PASS" if not findings else "REJECT"
        print(f"  [{status}] {contact['name']:<14} -> {findings or 'clean'}")


def demo_live_dns(domain: str) -> None:
    section(f"6. Live mail-topology fingerprint: {domain}")
    topo = resolve_domain_mail_topology_sync(domain, timeout=4.0, cache=None)
    print(
        json.dumps(
            {
                "domain": topo.domain,
                "regime": topo.regime,
                "mx_provider": topo.mx_provider,
                "mx_hosts": list(topo.mx_hosts),
                "has_mx": topo.has_mx,
                "authoritative_null_mx": topo.authoritative_null_mx,
                "spf_records": list(topo.spf_records),
                "dmarc_records": list(topo.dmarc_records),
                "error": topo.error,
            },
            indent=2,
        )
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="mail-oracle offline demo")
    parser.add_argument(
        "--live-dns", metavar="DOMAIN", default=None, help="Also fingerprint this domain over live DNS."
    )
    args = parser.parse_args(argv)

    print("mail-oracle demo — synthetic, self-contained, zero credentials")
    demo_alias_graph()
    learned = demo_pattern_learning()
    rosetta_votes = demo_rosetta_stone()
    demo_waterfall()
    demo_qa_audit()

    # Show the learned Tier-1 pattern composing with Rosetta Tier-2 votes.
    section("Pattern lattice summary")
    print(f"  Tier-1 colleague pattern -> {learned}")
    combined = resolve_domain_pattern("Marcus Bell", DOMAIN, rosetta_votes=rosetta_votes)
    print(f"  Tier-2 Rosetta pattern   -> {combined.email} (tier {combined.tier})")

    if args.live_dns:
        demo_live_dns(args.live_dns)

    print("\nDemo complete.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
