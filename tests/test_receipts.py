"""Immutable receipt sealing and typed-refusal tests."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime, timedelta

import pytest

from mail_oracle.receipts import (
    FRESHNESS_CACHED_FLAG_AMBIGUOUS,
    FRESHNESS_CACHED_NO_CHECK_TIME,
    FRESHNESS_UNCACHED_LOWER_BOUND,
    ReceiptRefusal,
    build_mailbox_receipt,
    canonical_payload_bytes,
    normalize_receipt_mailbox,
)

START = datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)
END = START + timedelta(seconds=2)


def _payload(**overrides):
    payload = {
        "request_id": "req-123",
        "email": "jane@acme.example",
        "provider": "verifly",
        "cached": False,
        "is_valid": True,
    }
    payload.update(overrides)
    return payload


def _build(**overrides):
    kwargs = {
        "payload": _payload(),
        "request_started_at": START,
        "response_received_at": END,
    }
    kwargs.update(overrides)
    return build_mailbox_receipt("jane@acme.example", **kwargs)


def test_uncached_receipt_gets_lower_bound():
    receipt = _build()
    assert receipt.freshness_basis == FRESHNESS_UNCACHED_LOWER_BOUND
    assert receipt.checked_at_lower_bound == START
    assert receipt.raw_payload_bytes == len(canonical_payload_bytes(receipt.raw_payload))


def test_cached_receipt_has_no_check_time():
    receipt = _build(payload=_payload(cached=True))
    assert receipt.freshness_basis == FRESHNESS_CACHED_NO_CHECK_TIME
    assert receipt.checked_at_lower_bound is None


def test_ambiguous_cached_flag_has_no_check_time():
    receipt = _build(payload=_payload(cached="yes"))
    assert receipt.freshness_basis == FRESHNESS_CACHED_FLAG_AMBIGUOUS
    assert receipt.checked_at_lower_bound is None


def test_canonical_hash_matches_recomputed():
    receipt = _build()
    expected = hashlib.sha256(canonical_payload_bytes(_payload())).hexdigest()
    assert receipt.raw_payload_sha256 == expected


def test_refuses_nan():
    with pytest.raises(ReceiptRefusal) as exc:
        _build(payload=_payload(score=float("nan")))
    assert exc.value.reason_code == "raw_payload_malformed"


def test_refuses_infinity():
    with pytest.raises(ReceiptRefusal) as exc:
        _build(payload=_payload(score=float("inf")))
    assert exc.value.reason_code == "raw_payload_malformed"


def test_refuses_inverted_timestamps():
    with pytest.raises(ReceiptRefusal) as exc:
        _build(request_started_at=END, response_received_at=START)
    assert exc.value.reason_code == "observation_timestamp_inverted"


def test_equal_timestamps_are_allowed():
    receipt = _build(response_received_at=START)
    assert receipt.response_received_at == START


def test_naive_timestamp_refused():
    with pytest.raises(ReceiptRefusal) as exc:
        _build(request_started_at=datetime(2026, 1, 1))
    assert exc.value.reason_code == "observation_timestamp_not_timezone_aware"


def test_non_dict_payload_refused():
    with pytest.raises(ReceiptRefusal) as exc:
        _build(payload=["not", "a", "dict"])
    assert exc.value.reason_code == "raw_payload_malformed"


def test_provider_mailbox_mismatch_refused():
    with pytest.raises(ReceiptRefusal) as exc:
        _build(payload=_payload(email="other@acme.example"))
    assert exc.value.reason_code == "provider_mailbox_mismatch"


def test_missing_request_id_refused():
    payload = _payload()
    del payload["request_id"]
    with pytest.raises(ReceiptRefusal) as exc:
        _build(payload=payload)
    assert exc.value.reason_code == "provider_request_id_missing"


def test_provider_field_mismatch_refused():
    with pytest.raises(ReceiptRefusal) as exc:
        _build(payload=_payload(provider="someone-else"))
    assert exc.value.reason_code == "provider_field_mismatch"


def test_oversize_payload_refused():
    big = _payload(blob="x" * (70 * 1024))
    with pytest.raises(ReceiptRefusal) as exc:
        _build(payload=big)
    assert exc.value.reason_code == "raw_payload_oversize"


def test_receipt_serializes_to_json():
    receipt = _build()
    decoded = json.loads(receipt.to_json())
    assert decoded["schema_version"] == "mail_oracle_receipt_v1"
    assert decoded["email"] == "jane@acme.example"
    assert decoded["raw_payload_sha256"] == receipt.raw_payload_sha256


def test_normalize_receipt_mailbox_accepts_and_lowercases():
    assert normalize_receipt_mailbox("  Jane@Acme.Example  ") == "jane@acme.example"


@pytest.mark.parametrize(
    "value,reason",
    [
        (None, "mailbox_missing_or_empty"),
        ("", "mailbox_missing_or_empty"),
        ("no-at-sign", "mailbox_malformed"),
        ("a@b@c", "mailbox_malformed"),
        ("has space@acme.example", "mailbox_malformed"),
    ],
)
def test_normalize_receipt_mailbox_refusals(value, reason):
    with pytest.raises(ReceiptRefusal) as exc:
        normalize_receipt_mailbox(value)
    assert exc.value.reason_code == reason
