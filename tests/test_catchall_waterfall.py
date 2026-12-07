"""Catch-all / M365 waterfall ``fv=0`` invariant tests."""

from __future__ import annotations

import asyncio

from mail_oracle.catchall_waterfall import (
    MailboxProof,
    MailboxRequest,
    MailboxVerdict,
    MultiProviderCatchAllMailboxPort,
    SecondaryVerdict,
)

TENANT = "tenant-a"


def _verified_catchall(email: str) -> MailboxVerdict:
    return MailboxVerdict(
        email=email,
        state="verified",
        proof=MailboxProof(
            verification_endpoint_result="primary:verifier",
            result="valid",
            recommendation="risky",
            is_valid=True,
            is_catch_all=True,
        ),
    )


def _verified_clean(email: str) -> MailboxVerdict:
    return MailboxVerdict(
        email=email,
        state="verified",
        proof=MailboxProof(
            verification_endpoint_result="primary:verifier",
            result="valid",
            recommendation="safe_to_send",
            is_valid=True,
            is_catch_all=False,
        ),
    )


class FakePrimary:
    def __init__(self, verdict: MailboxVerdict) -> None:
        self.verdict = verdict
        self.calls = 0

    async def verify_mailbox(self, request, *, tenant, origin_run, deadline):
        self.calls += 1
        return self.verdict


class FakeSecondary:
    def __init__(self, name: str, status: str, **kwargs) -> None:
        self.name = name
        self.status = status
        self.is_disposable = kwargs.get("is_disposable", False)
        self.is_role_based = kwargs.get("is_role_based", False)
        self.calls = 0

    async def check_email(self, email: str, *, domain: str, timeout: float = 10.0) -> SecondaryVerdict:
        self.calls += 1
        return SecondaryVerdict(
            provider=self.name,
            email=email,
            status=self.status,
            is_disposable=self.is_disposable,
            is_role_based=self.is_role_based,
        )


def _run(port, email="jane@acme.example"):
    return asyncio.run(
        port.verify_mailbox(MailboxRequest(tenant=TENANT, email=email), tenant=TENANT, origin_run="run-1", deadline=1.0)
    )


def test_clean_verified_mailbox_never_calls_secondary():
    secondary = FakeSecondary("bounceban", "deliverable")
    port = MultiProviderCatchAllMailboxPort(
        FakePrimary(_verified_clean("jane@acme.example")), secondary_chain=[secondary]
    )
    verdict = _run(port)
    assert verdict.state == "verified"
    assert verdict.proof is not None and verdict.proof.is_catch_all is False
    assert secondary.calls == 0
    assert port.metrics.secondary_calls == 0


def test_catchall_promoted_by_clean_secondary():
    secondary = FakeSecondary("bounceban", "deliverable")
    port = MultiProviderCatchAllMailboxPort(
        FakePrimary(_verified_catchall("jane@acme.example")), secondary_chain=[secondary]
    )
    verdict = _run(port)
    assert verdict.state == "verified"
    assert verdict.proof is not None
    assert verdict.proof.verification_endpoint_result == "secondary:bounceban"
    assert verdict.proof.is_catch_all is False
    assert port.metrics.promoted_clean == 1


def test_risky_secondary_never_promotes():
    secondary = FakeSecondary("bounceban", "catch_all")
    primary = _verified_catchall("jane@acme.example")
    port = MultiProviderCatchAllMailboxPort(FakePrimary(primary), secondary_chain=[secondary])
    verdict = _run(port)
    assert verdict is primary or verdict.proof.is_catch_all is True
    assert port.metrics.promoted_clean == 0


def test_disposable_deliverable_never_promotes():
    secondary = FakeSecondary("bounceban", "deliverable", is_disposable=True)
    port = MultiProviderCatchAllMailboxPort(
        FakePrimary(_verified_catchall("jane@acme.example")), secondary_chain=[secondary]
    )
    _run(port)
    assert port.metrics.promoted_clean == 0


def test_role_based_deliverable_never_promotes():
    secondary = FakeSecondary("bounceban", "deliverable", is_role_based=True)
    port = MultiProviderCatchAllMailboxPort(
        FakePrimary(_verified_catchall("jane@acme.example")), secondary_chain=[secondary]
    )
    _run(port)
    assert port.metrics.promoted_clean == 0


def test_undeliverable_is_hard_stop():
    first = FakeSecondary("bounceban", "undeliverable")
    second = FakeSecondary("prospeo", "deliverable")
    port = MultiProviderCatchAllMailboxPort(
        FakePrimary(_verified_catchall("jane@acme.example")), secondary_chain=[first, second]
    )
    verdict = _run(port)
    assert verdict.state == "unknown"
    assert verdict.endpoint_failure == "endpoint_undeliverable"
    assert first.calls == 1
    assert second.calls == 0
    assert port.metrics.confirmed_undeliverable == 1


def test_unknown_primary_escalates_then_promotes():
    primary = MailboxVerdict(
        email="jane@acme.example", state="unknown", endpoint_failure="endpoint_verification_unavailable"
    )
    secondary = FakeSecondary("prospeo", "deliverable")
    port = MultiProviderCatchAllMailboxPort(FakePrimary(primary), secondary_chain=[secondary])
    verdict = _run(port)
    assert verdict.state == "verified"
    assert verdict.proof is not None and verdict.proof.verification_endpoint_result == "secondary:prospeo"


def test_max_secondary_providers_cap():
    a = FakeSecondary("a", "catch_all")
    b = FakeSecondary("b", "catch_all")
    c = FakeSecondary("c", "deliverable")
    port = MultiProviderCatchAllMailboxPort(
        FakePrimary(_verified_catchall("jane@acme.example")),
        secondary_chain=[a, b, c],
        max_secondary_providers_per_email=2,
    )
    _run(port)
    assert a.calls == 1 and b.calls == 1 and c.calls == 0
    assert port.metrics.promoted_clean == 0


def test_no_secondary_chain_returns_primary():
    primary = _verified_catchall("jane@acme.example")
    port = MultiProviderCatchAllMailboxPort(FakePrimary(primary), secondary_chain=[])
    assert _run(port) is primary
