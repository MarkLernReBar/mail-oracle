"""Pluggable catch-all / M365 mailbox-verification waterfall with ``fv=0``.

Catch-all and Microsoft-365 "unknown" domains are where naive enrichment
silently invents addresses: the provider accepts *everything*, so a green
verdict means nothing. This module wraps a primary :class:`MailboxPort` and,
only when the primary verdict is genuinely ambiguous, escalates to a chain of
specialist secondary verifiers.

Zero-false-verified (``fv=0``) invariant
---------------------------------------
A mailbox is promoted to ``verified`` **only** by an explicit high-confidence
``deliverable``/``safe_to_send`` verdict from a secondary verifier *and* only
when that verifier does not flag it disposable or role-based. Every other
status — ``risky``, ``catch_all``, ``unknown``, ``unavailable``, transport
error, timeout — never promotes. A primary ``verified`` non-catch-all mailbox is
returned untouched and never spends a paid secondary call. A secondary
``undeliverable`` verdict is a hard stop (no further guessing).

Every promoted or refused verdict may carry a verbatim, hash-sealed
:class:`~mail_oracle.receipts.MailboxReceipt`.

Pure standard library.
"""

from __future__ import annotations

import asyncio
import json
import os
import urllib.request
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC
from typing import Literal, Protocol

from .receipts import MailboxReceipt, build_mailbox_receipt

__all__ = [
    "CatchAllFallbackMetrics",
    "CatchAllVerifierAdapter",
    "HttpCatchAllProviderAdapter",
    "MailboxPort",
    "MailboxProof",
    "MailboxRequest",
    "MailboxVerdict",
    "MultiProviderCatchAllMailboxPort",
    "SMB_ROLE_LOCAL_PARTS",
    "SecondaryVerdict",
    "build_default_catchall_chain",
    "evaluate_smb_role_inbox_fallback",
    "wrap_mailbox_port_if_configured",
]

SMB_ROLE_LOCAL_PARTS: frozenset[str] = frozenset(
    {
        "info",
        "office",
        "contact",
        "hello",
        "sales",
        "service",
        "services",
        "support",
        "estimates",
        "quotes",
        "dispatch",
    }
)

MailboxState = Literal["verified", "unknown"]
SecondaryStatus = Literal["deliverable", "undeliverable", "catch_all", "unknown", "unavailable"]


def _clean_email(value: object) -> str:
    raw = str(value or "").strip().lower()
    if raw.startswith("mailto:"):
        raw = raw[7:].split("?", 1)[0].strip()
    if "@" not in raw or raw.count("@") != 1:
        return raw
    return raw


def _email_domain(email: str) -> str:
    return email.rsplit("@", 1)[-1] if "@" in email else ""


@dataclass(frozen=True)
class MailboxProof:
    """Evidence attached to a mailbox verdict."""

    verification_endpoint_result: str
    result: str
    recommendation: str
    is_valid: bool
    is_catch_all: bool
    is_disposable: bool = False
    is_role_based: bool = False
    receipt: MailboxReceipt | None = None


@dataclass(frozen=True)
class MailboxRequest:
    """One mailbox verification request (tenant-scoped)."""

    tenant: str
    email: str
    requested_state: Literal["deliverable", "unknown"] = "deliverable"


@dataclass(frozen=True)
class MailboxVerdict:
    """One mailbox verification verdict."""

    email: str
    state: MailboxState
    endpoint_failure: str | None = None
    proof: MailboxProof | None = None


class MailboxPort(Protocol):
    """Primary mailbox-verification interface."""

    async def verify_mailbox(
        self, request: MailboxRequest, *, tenant: str, origin_run: str, deadline: float
    ) -> MailboxVerdict: ...


@dataclass(frozen=True)
class SecondaryVerdict:
    """Normalized verdict returned by a catch-all / M365 specialist verifier."""

    provider: str
    email: str
    status: SecondaryStatus
    is_disposable: bool = False
    is_role_based: bool = False
    cost_usd: float = 0.0
    detail: str = ""
    raw_payload: dict | None = None


class CatchAllVerifierAdapter(Protocol):
    """Pluggable catch-all / M365 verifier interface."""

    name: str

    async def check_email(self, email: str, *, domain: str, timeout: float = 10.0) -> SecondaryVerdict: ...


class HttpCatchAllProviderAdapter:
    """Env-gated HTTP adapter for secondary catch-all verifiers.

    The API key is read from ``api_key_env`` at call time and never logged. The
    request is a single ``POST`` of ``{"email", "domain"}``; the response is
    decoded into a :class:`SecondaryVerdict` by the caller-supplied
    ``status_map``.
    """

    def __init__(
        self,
        *,
        name: str,
        api_key_env: str,
        endpoint_url: str,
        api_key: str | None = None,
        cost_per_call_usd: float = 0.008,
        status_map: dict[str, SecondaryStatus] | None = None,
    ) -> None:
        self.name = name
        self.api_key_env = api_key_env
        self.endpoint_url = endpoint_url
        self._explicit_key = api_key
        self.cost_per_call_usd = float(cost_per_call_usd)
        self.status_map = status_map or {
            "deliverable": "deliverable",
            "valid": "deliverable",
            "verified": "deliverable",
            "safe_to_send": "deliverable",
            "undeliverable": "undeliverable",
            "invalid": "undeliverable",
            "bounce": "undeliverable",
            "do_not_send": "undeliverable",
            "catch_all": "catch_all",
            "accept_all": "catch_all",
            "risky": "catch_all",
        }

    def _resolve_key(self) -> str:
        if self._explicit_key is not None:
            return self._explicit_key.strip()
        return (os.environ.get(self.api_key_env) or "").strip()

    @property
    def configured(self) -> bool:
        return bool(self._resolve_key())

    async def check_email(self, email: str, *, domain: str, timeout: float = 10.0) -> SecondaryVerdict:
        key = self._resolve_key()
        if not key:
            return SecondaryVerdict(
                provider=self.name, email=email, status="unavailable", detail="api_key_unconfigured"
            )
        return await asyncio.to_thread(self._check_email_sync, email, domain, timeout, key)

    def _check_email_sync(self, email: str, domain: str, timeout: float, key: str) -> SecondaryVerdict:
        body = json.dumps({"email": email, "domain": domain}).encode("utf-8")
        request = urllib.request.Request(  # noqa: S310 - caller-supplied endpoint
            self.endpoint_url,
            data=body,
            headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=max(1.0, float(timeout))) as resp:  # noqa: S310
                data = json.loads(resp.read().decode("utf-8")) if resp.length != 0 else {}
        except Exception as exc:  # noqa: BLE001 - transport breadth is intentional
            return SecondaryVerdict(provider=self.name, email=email, status="unavailable", detail=type(exc).__name__)

        raw_status = (
            str(data.get("result") or data.get("status") or data.get("verification_status") or "").strip().lower()
        )
        is_catch_all = bool(data.get("is_catch_all", False))
        if is_catch_all:
            raw_status = "catch_all"
        norm = self.status_map.get(raw_status, "unknown")
        return SecondaryVerdict(
            provider=self.name,
            email=email,
            status=norm,
            is_disposable=bool(data.get("is_disposable", False)),
            is_role_based=bool(data.get("is_role_based", False)),
            cost_usd=self.cost_per_call_usd,
            detail=raw_status or "unknown",
            raw_payload=data if isinstance(data, dict) else None,
        )


def build_default_catchall_chain() -> list[HttpCatchAllProviderAdapter]:
    """Return the standard env-gated catch-all/M365 verification waterfall chain."""
    providers = [
        (
            "bounceban",
            "MAIL_ORACLE_BOUNCEBAN_API_KEY",
            "MAIL_ORACLE_BOUNCEBAN_URL",
            "https://api.bounceban.com/v1/verify/single",
            0.005,
        ),
        (
            "prospeo",
            "MAIL_ORACLE_PROSPEO_API_KEY",
            "MAIL_ORACLE_PROSPEO_URL",
            "https://api.prospeo.io/email-verifier",
            0.010,
        ),
        (
            "leadmagic",
            "MAIL_ORACLE_LEADMAGIC_API_KEY",
            "MAIL_ORACLE_LEADMAGIC_URL",
            "https://api.leadmagic.io/email-validate",
            0.010,
        ),
        (
            "fullenrich",
            "MAIL_ORACLE_FULLENRICH_API_KEY",
            "MAIL_ORACLE_FULLENRICH_URL",
            "https://app.fullenrich.com/api/v1/contact/verify",
            0.015,
        ),
    ]
    return [
        HttpCatchAllProviderAdapter(
            name=name,
            api_key_env=key_env,
            endpoint_url=os.environ.get(url_env, default_url),
            cost_per_call_usd=cost,
        )
        for name, key_env, url_env, default_url, cost in providers
    ]


@dataclass
class CatchAllFallbackMetrics:
    """Counters for one waterfall instance (never contains PII)."""

    primary_calls: int = 0
    secondary_calls: int = 0
    promoted_clean: int = 0
    confirmed_undeliverable: int = 0
    secondary_cost_usd: float = 0.0
    provider_hits: dict[str, int] = field(default_factory=dict)


class MultiProviderCatchAllMailboxPort:
    """``MailboxPort`` decorator that escalates catch-all / M365 unknowns under ``fv=0``."""

    def __init__(
        self,
        primary: MailboxPort,
        *,
        secondary_chain: Sequence[CatchAllVerifierAdapter] = (),
        max_secondary_providers_per_email: int = 2,
    ) -> None:
        self.primary = primary
        self.secondary_chain = list(secondary_chain)
        self.max_secondary_providers_per_email = max(0, int(max_secondary_providers_per_email))
        self.metrics = CatchAllFallbackMetrics()

    @staticmethod
    def _needs_secondary(verdict: MailboxVerdict) -> bool:
        if verdict.state == "verified" and verdict.proof is not None:
            # A clean non-catch-all verified mailbox never touches paid secondaries.
            if verdict.proof.is_valid and not verdict.proof.is_catch_all and not verdict.proof.is_disposable:
                return False
            if verdict.proof.is_catch_all:
                return True
        if verdict.state == "unknown":
            if verdict.endpoint_failure in {None, "endpoint_verification_unavailable", "endpoint_unknown"}:
                return True
            if verdict.proof is not None and verdict.proof.is_catch_all:
                return True
        return False

    async def verify_mailbox(
        self, request: MailboxRequest, *, tenant: str, origin_run: str, deadline: float
    ) -> MailboxVerdict:
        self.metrics.primary_calls += 1
        primary_verdict = await self.primary.verify_mailbox(
            request, tenant=tenant, origin_run=origin_run, deadline=deadline
        )
        if not self.secondary_chain or self.max_secondary_providers_per_email <= 0:
            return primary_verdict
        if not self._needs_secondary(primary_verdict):
            return primary_verdict

        email = _clean_email(request.email)
        domain = _email_domain(email)
        tried = 0
        for adapter in self.secondary_chain:
            if tried >= self.max_secondary_providers_per_email:
                break
            if hasattr(adapter, "configured") and not adapter.configured:
                continue
            tried += 1
            self.metrics.secondary_calls += 1
            sec = await adapter.check_email(email, domain=domain)
            self.metrics.secondary_cost_usd += max(0.0, float(sec.cost_usd))

            if sec.status == "deliverable" and not sec.is_disposable and not sec.is_role_based:
                self.metrics.promoted_clean += 1
                self.metrics.provider_hits[adapter.name] = self.metrics.provider_hits.get(adapter.name, 0) + 1
                proof = MailboxProof(
                    verification_endpoint_result=f"secondary:{adapter.name}",
                    result="valid",
                    recommendation="safe_to_send",
                    is_valid=True,
                    is_catch_all=False,
                    is_disposable=False,
                    is_role_based=False,
                )
                return MailboxVerdict(
                    email=email,
                    state="verified",
                    endpoint_failure=None,
                    proof=_attach_receipt(proof, sec, email, provider=adapter.name),
                )

            if sec.status == "undeliverable":
                # Hard stop — a specialist confirming undeliverable ends the search (preserves fv=0).
                self.metrics.confirmed_undeliverable += 1
                proof = MailboxProof(
                    verification_endpoint_result=f"secondary:{adapter.name}",
                    result="invalid",
                    recommendation="do_not_send",
                    is_valid=False,
                    is_catch_all=bool(primary_verdict.proof.is_catch_all) if primary_verdict.proof else False,
                    is_disposable=sec.is_disposable,
                    is_role_based=sec.is_role_based,
                )
                return MailboxVerdict(
                    email=email,
                    state="unknown",
                    endpoint_failure="endpoint_undeliverable",
                    proof=_attach_receipt(proof, sec, email, provider=adapter.name),
                )
            # risky / catch_all / unknown / unavailable -> never promotes; try the next provider.

        return primary_verdict


def _attach_receipt(proof: MailboxProof, sec: SecondaryVerdict, email: str, *, provider: str) -> MailboxProof:
    """Attach a sealed receipt when the secondary returned a usable raw payload."""
    if not sec.raw_payload:
        return proof

    started = sec.raw_payload.get("_observed_at")
    received = sec.raw_payload.get("_observed_at")
    if not (isinstance(started, str) and isinstance(received, str)):
        return proof
    try:
        from datetime import datetime

        start_dt = datetime.fromisoformat(started).astimezone(UTC)
        recv_dt = datetime.fromisoformat(received).astimezone(UTC)
        payload = {k: v for k, v in sec.raw_payload.items() if not k.startswith("_")}
        payload.setdefault("email", email)
        payload.setdefault("provider", provider)
        payload.setdefault("request_id", f"{provider}:{email}")
        receipt = build_mailbox_receipt(
            email, payload=payload, request_started_at=start_dt, response_received_at=recv_dt, provider=provider
        )
    except Exception:  # noqa: BLE001 - a bad payload must never break the verdict path
        return proof
    return MailboxProof(
        verification_endpoint_result=proof.verification_endpoint_result,
        result=proof.result,
        recommendation=proof.recommendation,
        is_valid=proof.is_valid,
        is_catch_all=proof.is_catch_all,
        is_disposable=proof.is_disposable,
        is_role_based=proof.is_role_based,
        receipt=receipt,
    )


async def evaluate_smb_role_inbox_fallback(
    *,
    official_domain: str,
    observed_role_emails: Sequence[str],
    mailbox: MailboxPort,
    tenant: str,
    origin_run: str,
    deadline: float,
    allow_smb_role_inbox: bool = False,
) -> dict[str, object]:
    """Opt-in SMB role-inbox fallback (``info@`` / ``office@`` / ``contact@``).

    Strictly gated off by default so standard ``fv=0`` personal-email invariants
    are untouched. Never promotes unverified, disposable, or off-domain inboxes.
    """
    if not allow_smb_role_inbox:
        return {"status": "disabled_by_default_policy", "email": None, "route": "none"}
    dom = official_domain.strip().lower()
    if not dom:
        return {"status": "no_official_domain", "email": None, "route": "none"}

    candidates: list[str] = []
    seen: set[str] = set()
    for raw in observed_role_emails:
        em = _clean_email(raw)
        if "@" not in em or em in seen:
            continue
        local, edom = em.split("@", 1)
        if edom != dom:
            continue
        if local in SMB_ROLE_LOCAL_PARTS:
            seen.add(em)
            candidates.append(em)

    for em in candidates[:2]:
        verdict = await mailbox.verify_mailbox(
            MailboxRequest(tenant=tenant, email=em, requested_state="deliverable"),
            tenant=tenant,
            origin_run=origin_run,
            deadline=deadline,
        )
        if verdict.state == "verified" and verdict.proof and verdict.proof.is_valid and not verdict.proof.is_disposable:
            return {
                "status": "smb_role_inbox_verified",
                "email": em,
                "route": "smb_role_inbox_fallback",
                "is_catch_all": bool(verdict.proof.is_catch_all),
                "provider": verdict.proof.verification_endpoint_result,
            }
    return {"status": "smb_role_inbox_no_verified_candidate", "email": None, "route": "none"}


def wrap_mailbox_port_if_configured(primary: MailboxPort) -> MailboxPort:
    """Wrap ``primary`` in the waterfall only when at least one secondary key is set."""
    active_chain = [a for a in build_default_catchall_chain() if getattr(a, "configured", False)]
    if not active_chain:
        return primary
    return MultiProviderCatchAllMailboxPort(primary, secondary_chain=active_chain)
