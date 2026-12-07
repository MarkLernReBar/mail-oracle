"""mail-oracle: deterministic email-pattern and contact-identity tooling.

Public surface
--------------
* :mod:`mail_oracle.dns_topology` — async RFC 1035 mail-topology fingerprinter.
* :mod:`mail_oracle.pattern_oracle` — 4-tier pattern lattice + Rosetta Stone synthesis.
* :mod:`mail_oracle.alias_arbiter` — company alias graph + LinkedIn discovery pre-gates.
* :mod:`mail_oracle.catchall_waterfall` — ``fv=0`` catch-all / M365 waterfall.
* :mod:`mail_oracle.receipts` — immutable verbatim verification receipts.
* :mod:`mail_oracle.qa_guards` — zero-dependency contact QA hard gates.

The whole core is standard-library only.
"""

from __future__ import annotations

from .alias_arbiter import (
    CompanyAliasSet,
    LinkedInGateEvaluation,
    build_company_alias_set,
    evaluate_linkedin_discovery_row,
)
from .catchall_waterfall import (
    CatchAllFallbackMetrics,
    MailboxPort,
    MailboxProof,
    MailboxRequest,
    MailboxVerdict,
    MultiProviderCatchAllMailboxPort,
    SecondaryVerdict,
)
from .dns_topology import (
    DomainMailTopology,
    MailTopologyCache,
    classify_mx_hosts,
    extract_split_mail_domain_candidates,
    resolve_domain_mail_topology,
    resolve_domain_mail_topology_sync,
)
from .pattern_oracle import (
    PatternOracleResult,
    RosettaBinding,
    RosettaEmail,
    RosettaPerson,
    RosettaResult,
    resolve_domain_pattern,
    synthesize_rosetta_stone_pairs,
)
from .qa_guards import (
    validate_contact_person_name,
    validate_linkedin_profile_url,
    verify_split_mail_domain,
)
from .receipts import MailboxReceipt, ReceiptRefusal, build_mailbox_receipt

__version__ = "0.1.0"

__all__ = [
    "CatchAllFallbackMetrics",
    "CompanyAliasSet",
    "DomainMailTopology",
    "LinkedInGateEvaluation",
    "MailTopologyCache",
    "MailboxPort",
    "MailboxProof",
    "MailboxReceipt",
    "MailboxRequest",
    "MailboxVerdict",
    "MultiProviderCatchAllMailboxPort",
    "PatternOracleResult",
    "ReceiptRefusal",
    "RosettaBinding",
    "RosettaEmail",
    "RosettaPerson",
    "RosettaResult",
    "SecondaryVerdict",
    "__version__",
    "build_company_alias_set",
    "build_mailbox_receipt",
    "classify_mx_hosts",
    "evaluate_linkedin_discovery_row",
    "extract_split_mail_domain_candidates",
    "resolve_domain_mail_topology",
    "resolve_domain_mail_topology_sync",
    "resolve_domain_pattern",
    "synthesize_rosetta_stone_pairs",
    "validate_contact_person_name",
    "validate_linkedin_profile_url",
    "verify_split_mail_domain",
]
