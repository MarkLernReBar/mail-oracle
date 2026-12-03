"""Immutable, verbatim mailbox-verification receipts (``mail_oracle_receipt_v1``).

A verification verdict is only useful if it can be audited later. A receipt
pins one exact mailbox to the *verbatim* JSON a provider returned, together
with gateway-observed timestamps and a canonical SHA-256 over that JSON.

Contract:

* Nothing is invented, defaulted, or repaired. Every usable field is copied
  verbatim from the observed payload.
* The payload is refused (never truncated, normalised, or repaired) when it
  contains a non-finite number (``NaN``/``Infinity``), when the response
  timestamp precedes the request timestamp, when the payload's own mailbox
  disagrees with the dispatched mailbox, or when it exceeds the size bound.
* ``checked_at_lower_bound`` is populated only for an explicitly uncached
  response (``cached is False``) and equals the request start time — a
  conservative, gateway-observed lower bound, never a provider-clock claim.

Pure standard library.
"""

from __future__ import annotations

import hashlib
import json
import math
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Final, Literal

__all__ = [
    "FRESHNESS_CACHED_FLAG_AMBIGUOUS",
    "FRESHNESS_CACHED_NO_CHECK_TIME",
    "FRESHNESS_UNCACHED_LOWER_BOUND",
    "MAX_MAILBOX_LENGTH",
    "MAX_RAW_PAYLOAD_BYTES",
    "RAW_PAYLOAD_PROVENANCE",
    "SCHEMA_VERSION",
    "MailboxReceipt",
    "ReceiptRefusal",
    "build_mailbox_receipt",
    "canonical_payload_bytes",
    "normalize_receipt_mailbox",
    "utc_now",
]

SCHEMA_VERSION = "mail_oracle_receipt_v1"
MAX_MAILBOX_LENGTH = 254
MAX_RAW_PAYLOAD_BYTES = 64 * 1024
MAX_PROVIDER_REQUEST_ID_LENGTH = 512
RAW_PAYLOAD_PROVENANCE = "provider_sdk_decoded_http_json"

FreshnessBasis = Literal[
    "gateway_observed_uncached_request_lower_bound",
    "provider_cached_without_original_check_time",
    "cached_flag_missing_or_ambiguous_without_check_time",
]

FRESHNESS_UNCACHED_LOWER_BOUND: Final[FreshnessBasis] = "gateway_observed_uncached_request_lower_bound"
FRESHNESS_CACHED_NO_CHECK_TIME: Final[FreshnessBasis] = "provider_cached_without_original_check_time"
FRESHNESS_CACHED_FLAG_AMBIGUOUS: Final[FreshnessBasis] = "cached_flag_missing_or_ambiguous_without_check_time"

JsonValue = bool | int | float | str | None | list["JsonValue"] | dict[str, "JsonValue"]


class ReceiptRefusal(RuntimeError):
    """A typed refusal: no receipt is fabricated for unusable input or output.

    ``reason_code`` is the machine-readable cause (``mailbox_*``,
    ``provider_*``, ``raw_payload_*``, ``observation_*``) and travels on the
    exception so in-process callers and tests can branch on it.
    """

    def __init__(self, reason_code: str) -> None:
        super().__init__(f"{SCHEMA_VERSION} refused: {reason_code}")
        self.reason_code = reason_code


@dataclass(frozen=True)
class MailboxReceipt:
    """One immutable exact-mailbox provider receipt."""

    schema_version: str
    email: str
    provider: str
    provider_request_id: str
    cached: bool | None
    request_started_at: datetime
    response_received_at: datetime
    checked_at_lower_bound: datetime | None
    freshness_basis: FreshnessBasis
    raw_payload: dict[str, JsonValue]
    raw_payload_sha256: str
    raw_payload_bytes: int
    raw_payload_provenance: str = RAW_PAYLOAD_PROVENANCE

    def to_json(self) -> str:
        """Serialize the receipt deterministically (timestamps as ISO 8601)."""
        return json.dumps(
            {
                "schema_version": self.schema_version,
                "email": self.email,
                "provider": self.provider,
                "provider_request_id": self.provider_request_id,
                "cached": self.cached,
                "request_started_at": self.request_started_at.isoformat(),
                "response_received_at": self.response_received_at.isoformat(),
                "checked_at_lower_bound": (
                    self.checked_at_lower_bound.isoformat() if self.checked_at_lower_bound else None
                ),
                "freshness_basis": self.freshness_basis,
                "raw_payload": self.raw_payload,
                "raw_payload_sha256": self.raw_payload_sha256,
                "raw_payload_bytes": self.raw_payload_bytes,
                "raw_payload_provenance": self.raw_payload_provenance,
            },
            sort_keys=True,
        )


def utc_now() -> datetime:
    """The gateway clock: timezone-aware UTC (never a naive stamp)."""

    return datetime.now(UTC)


def normalize_receipt_mailbox(value: object) -> str:
    """Normalize one exact mailbox or refuse it typed (never guess or repair)."""
    if not isinstance(value, str):
        raise ReceiptRefusal("mailbox_missing_or_empty")
    mailbox = value.strip()
    if not mailbox:
        raise ReceiptRefusal("mailbox_missing_or_empty")
    mailbox = mailbox.lower()
    if len(mailbox) > MAX_MAILBOX_LENGTH:
        raise ReceiptRefusal("mailbox_too_long")
    if mailbox.count("@") != 1:
        raise ReceiptRefusal("mailbox_malformed")
    local_part, domain_part = mailbox.split("@", 1)
    if not local_part or not domain_part:
        raise ReceiptRefusal("mailbox_malformed")
    if any(character.isspace() for character in mailbox):
        raise ReceiptRefusal("mailbox_malformed")
    if any(ord(character) < 0x20 or ord(character) == 0x7F for character in mailbox):
        raise ReceiptRefusal("mailbox_malformed")
    return mailbox


def _require_aware(value: object, reason_code: str) -> datetime:
    if not isinstance(value, datetime):
        raise ReceiptRefusal(reason_code)
    if value.tzinfo is None or value.tzinfo.utcoffset(value) is None:
        raise ReceiptRefusal(reason_code)
    return value


def _is_json_value(value: object) -> bool:
    if value is None or isinstance(value, (bool, str)):
        return True
    if isinstance(value, int):
        return True
    if isinstance(value, float):
        # NaN/Infinity are Python JSON extensions, not JSON. Refuse them
        # recursively BEFORE sealing the hash so the sealed bytes always match
        # what a strict parser would read back.
        return math.isfinite(value)
    if isinstance(value, list):
        return all(_is_json_value(item) for item in value)
    if isinstance(value, dict):
        return all(isinstance(key, str) and _is_json_value(item) for key, item in value.items())
    return False


def canonical_payload_bytes(payload: dict[str, JsonValue]) -> bytes:
    """Deterministic canonical serialization used for hashing and bounding."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode(
        "utf-8"
    )


def build_mailbox_receipt(
    mailbox: str,
    *,
    payload: object,
    request_started_at: object,
    response_received_at: object,
    provider: str = "verifly",
) -> MailboxReceipt:
    """Compile one observed provider payload into a receipt, or refuse it typed.

    ``mailbox`` must already be normalized via :func:`normalize_receipt_mailbox`.
    """
    if not isinstance(payload, dict) or not all(
        isinstance(key, str) and _is_json_value(item) for key, item in payload.items()
    ):
        raise ReceiptRefusal("raw_payload_malformed")
    started = _require_aware(request_started_at, "observation_timestamp_not_timezone_aware")
    received = _require_aware(response_received_at, "observation_timestamp_not_timezone_aware")
    if received < started:
        # A response observed before its own request is a clock defect. Refuse
        # it typed; never reorder or fabricate a time. Equal stamps are fine.
        raise ReceiptRefusal("observation_timestamp_inverted")

    request_id = payload.get("request_id")
    if request_id is None:
        raise ReceiptRefusal("provider_request_id_missing")
    if not isinstance(request_id, str) or not request_id.strip() or len(request_id) > MAX_PROVIDER_REQUEST_ID_LENGTH:
        raise ReceiptRefusal("provider_request_id_malformed")

    payload_email = payload.get("email")
    if payload_email is None:
        raise ReceiptRefusal("provider_mailbox_missing")
    if not isinstance(payload_email, str) or not payload_email.strip():
        raise ReceiptRefusal("provider_mailbox_malformed")
    if payload_email.strip().lower() != mailbox:
        raise ReceiptRefusal("provider_mailbox_mismatch")

    payload_provider = payload.get("provider")
    if payload_provider is not None:
        if not isinstance(payload_provider, str) or payload_provider.strip().lower() != provider:
            raise ReceiptRefusal("provider_field_mismatch")

    cached_flag = payload.get("cached")
    cached: bool | None = cached_flag if isinstance(cached_flag, bool) else None

    canonical = canonical_payload_bytes(payload)
    if len(canonical) > MAX_RAW_PAYLOAD_BYTES:
        raise ReceiptRefusal("raw_payload_oversize")
    raw_payload_sha256 = hashlib.sha256(canonical).hexdigest()

    if cached is False:
        freshness_basis: FreshnessBasis = FRESHNESS_UNCACHED_LOWER_BOUND
        checked_at_lower_bound: datetime | None = started
    elif cached is True:
        freshness_basis = FRESHNESS_CACHED_NO_CHECK_TIME
        checked_at_lower_bound = None
    else:
        freshness_basis = FRESHNESS_CACHED_FLAG_AMBIGUOUS
        checked_at_lower_bound = None

    return MailboxReceipt(
        schema_version=SCHEMA_VERSION,
        email=mailbox,
        provider=provider,
        provider_request_id=request_id,
        cached=cached,
        request_started_at=started,
        response_received_at=received,
        checked_at_lower_bound=checked_at_lower_bound,
        freshness_basis=freshness_basis,
        raw_payload=payload,
        raw_payload_sha256=raw_payload_sha256,
        raw_payload_bytes=len(canonical),
    )
