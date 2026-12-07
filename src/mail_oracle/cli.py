"""Command-line entrypoint for mail-oracle.

Three subcommands, all read-only:

* ``mail-oracle dns <domain>`` — live mail-topology fingerprint.
* ``mail-oracle infer-pattern`` — resolve an email pattern from a JSON request.
* ``mail-oracle audit`` — run QA hard gates over a JSON list of contacts.
"""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any

from .dns_topology import resolve_domain_mail_topology_sync
from .pattern_oracle import resolve_domain_pattern
from .qa_guards import (
    is_role_mailbox,
    validate_contact_person_name,
    validate_linkedin_profile_url,
    verify_split_mail_domain,
)


def _load_json(path: str | None) -> Any:
    if path in {None, "-"}:
        return json.load(sys.stdin)
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def _cmd_dns(args: argparse.Namespace) -> int:
    topology = resolve_domain_mail_topology_sync(args.domain, timeout=args.timeout, cache=None)
    print(
        json.dumps(
            {
                "domain": topology.domain,
                "regime": topology.regime,
                "mx_provider": topology.mx_provider,
                "mx_hosts": list(topology.mx_hosts),
                "has_mx": topology.has_mx,
                "authoritative_null_mx": topology.authoritative_null_mx,
                "spf_records": list(topology.spf_records),
                "dmarc_records": list(topology.dmarc_records),
                "soa_rname": topology.soa_rname,
                "candidate_split_mail_domains": list(topology.candidate_split_mail_domains),
                "error": topology.error,
            },
            indent=2,
            sort_keys=True,
        )
    )
    return 0


def _cmd_infer_pattern(args: argparse.Namespace) -> int:
    request = _load_json(args.input)
    result = resolve_domain_pattern(
        request["person_name"],
        request["domain"],
        example_pairs=request.get("example_pairs", ()),
        rosetta_votes=request.get("rosetta_votes"),
        observed_emails=request.get("observed_emails", ()),
        format_snippets=request.get("format_snippets"),
        learned_patterns=request.get("learned_patterns"),
        fallback_first_domains=request.get("fallback_first_domains"),
        official_emails=request.get("official_emails", ()),
    )
    print(
        json.dumps(
            {
                "email": result.email,
                "template": result.template,
                "tier": result.tier,
                "support_count": result.support_count,
                "source": result.source,
                "disclosure_pct": result.disclosure_pct,
            },
            indent=2,
            sort_keys=True,
        )
    )
    return 0


def _audit_contact(contact: dict[str, Any]) -> dict[str, Any]:
    findings: list[str] = []
    name = str(contact.get("name") or "")
    email = str(contact.get("email") or "")
    url = str(contact.get("linkedin_url") or "")
    web_domain = contact.get("web_domain") or contact.get("domain")
    mail_domain = email.rsplit("@", 1)[-1] if "@" in email else None

    name_v = validate_contact_person_name(name)
    if not name_v.valid:
        findings.append(f"person_name:{name_v.reason}")
    if url:
        li_v = validate_linkedin_profile_url(url)
        if not li_v.valid:
            findings.append(f"linkedin:{li_v.reason}")
    if email and is_role_mailbox(email):
        findings.append("role_mailbox")
    if web_domain and mail_domain:
        sd = verify_split_mail_domain(web_domain=web_domain, mail_domain=mail_domain)
        if not sd.allowed:
            findings.append(f"domain_binding:{sd.basis}")

    return {"name": name_v.normalized_name or name, "email": email, "findings": findings}


def _cmd_audit(args: argparse.Namespace) -> int:
    payload = _load_json(args.input)
    contacts = payload.get("contacts", []) if isinstance(payload, dict) else payload
    results = [_audit_contact(c) for c in contacts]
    print(
        json.dumps(
            {
                "contacts": results,
                "invalid_count": sum(1 for r in results if r["findings"]),
                "total": len(results),
            },
            indent=2,
            sort_keys=True,
        )
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    """Build the argument parser (exposed for tests)."""
    parser = argparse.ArgumentParser(
        prog="mail-oracle", description="Deterministic email-pattern and contact-identity tooling."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    dns_p = sub.add_parser("dns", help="Fingerprint a domain's mail topology.")
    dns_p.add_argument("domain")
    dns_p.add_argument("--timeout", type=float, default=3.0)
    dns_p.set_defaults(func=_cmd_dns)

    pattern_p = sub.add_parser("infer-pattern", help="Resolve an email pattern from a JSON request.")
    pattern_p.add_argument("--input", "-i", default="-", help="JSON file path, or - for stdin.")
    pattern_p.set_defaults(func=_cmd_infer_pattern)

    audit_p = sub.add_parser("audit", help="Run QA hard gates over a JSON contact list.")
    audit_p.add_argument("--input", "-i", default="-", help="JSON file path, or - for stdin.")
    audit_p.set_defaults(func=_cmd_audit)
    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint; returns a process exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
