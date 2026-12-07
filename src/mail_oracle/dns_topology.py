"""Async RFC 1035 mail-topology fingerprinter with a stdlib DoH fallback.

Zero third-party dependencies. The resolver:

1. Encodes and decodes raw DNS wire messages itself (RFC 1035 UDP, with the
   RFC 7766 TCP length-prefixed fallback when the answer is truncated).
2. Optionally falls back to a DNS-over-HTTPS JSON endpoint (``urllib`` in a
   worker thread) when the UDP/TCP path fails transiently.
3. Classifies the MX set into a mail *regime* (``null_mx``, ``seg_protected``,
   ``direct_cloud``, ``custom_mx``, ``unknown``) and a provider bucket.

Strict RFC 7505 / fail-open invariant
-------------------------------------
Authoritative ``null_mx`` (``has_mx=False``) is emitted ONLY for:

* RFC 7505 explicit Null MX (``0 .``),
* authoritative ``NXDOMAIN`` (RCODE 3), or
* authoritative ``NOERROR`` with empty MX answers AND authoritative empty
  A and AAAA answers (RFC 5321 implicit-MX fallback ruled out).

Any transient ``SERVFAIL`` / ``REFUSED`` / timeout / transport error returns
``regime="unknown"``, ``mx_provider="unknown"``, ``has_mx=None`` and is NEVER
cached. Callers therefore *fail open* to live mailbox verification instead of
rejecting a domain on a flaky resolver.
"""

from __future__ import annotations

import asyncio
import json
import random
import re
import socket
import struct
import threading
import time
import urllib.parse
import urllib.request
from collections.abc import Awaitable, Callable, MutableMapping, Sequence
from dataclasses import dataclass
from typing import Any, Literal, TypedDict

from ._normalize import (
    DISPOSABLE_EMAIL_DOMAINS,
    FREE_WEBMAIL_DOMAINS,
    clean_domain,
    registrable_domain,
)

_TXT_QUOTED_SEG_RE = re.compile(r'"((?:[^"\\]|\\.)*)"')
_DMARC_RUA_RE = re.compile(r"\brua\s*=\s*([^;]+)", re.I)

__all__ = [
    "DEFAULT_DOH_URL",
    "DEFAULT_NEGATIVE_NULL_MX_TTL_SECONDS",
    "DEFAULT_POSITIVE_TTL_SECONDS",
    "DEFAULT_TOPOLOGY_CACHE",
    "DnsQueryResult",
    "DnsQueryStatus",
    "DomainMailTopology",
    "MailRegime",
    "MailTopologyCache",
    "MxProvider",
    "classify_mx_hosts",
    "extract_split_mail_domain_candidates",
    "resolve_domain_mail_topology",
    "resolve_domain_mail_topology_sync",
]

DEFAULT_DOH_URL = "https://cloudflare-dns.com/dns-query"
DEFAULT_POSITIVE_TTL_SECONDS = 30 * 24 * 3600  # 30 days
DEFAULT_NEGATIVE_NULL_MX_TTL_SECONDS = 3600  # 1 hour

MailRegime = Literal["null_mx", "seg_protected", "direct_cloud", "custom_mx", "unknown"]
MxProvider = Literal[
    "google",
    "m365",
    "godaddy",
    "rackspace",
    "proofpoint",
    "mimecast",
    "barracuda",
    "cisco_ironport",
    "zoho",
    "fastmail",
    "other",
    "none",
    "unknown",
]
DnsQueryStatus = Literal["ok", "nxdomain", "nodata", "error"]

_QTYPE_MAP: dict[str, int] = {"A": 1, "SOA": 6, "MX": 15, "TXT": 16, "AAAA": 28}
_DEFAULT_NAMESERVERS: tuple[str, ...] = ("1.1.1.1", "8.8.8.8")

# Substrings that identify Secure Email Gateways (SEG). SEG wins over the
# direct-cloud classification because mail is filtered before delivery.
_SEG_PROVIDER_RULES: tuple[tuple[MxProvider, tuple[str, ...]], ...] = (
    ("proofpoint", ("pphosted.com", "ppe-hosted.com", "proofpoint.com", "proofpointessentials.com")),
    ("mimecast", ("mimecast.com", "mimecast-offshore.com", "mimecast.co.za", "mimecast.com.au", "mimecast.org")),
    ("barracuda", ("barracudanetworks.com", "barracuda.com")),
    ("cisco_ironport", ("iphmx.com", "ironport.com", "ces.cisco.com")),
)
_OTHER_SEG_SUFFIXES: tuple[str, ...] = (
    "messagelabs.com",
    "symantec.com",
    "fireeyecloud.com",
    "sophos.com",
    "hornetsecurity.com",
    "appriver.com",
    "trendmicro.com",
    "spamhero.com",
    "mxlogic.net",
    "spamexperts.com",
    "mailcontrol.com",
    "reflexion.net",
    "zixmail.net",
    "fortimail.com",
    "fortimailcloud.com",
)

_DIRECT_CLOUD_RULES: tuple[tuple[MxProvider, tuple[str, ...]], ...] = (
    ("google", ("google.com", "googlemail.com", "aspmx.l.google.com")),
    (
        "m365",
        ("protection.outlook.com", "olc.protection.outlook.com", "mail.outlook.com", "outlook.com", "mx.microsoft"),
    ),
    ("godaddy", ("secureserver.net",)),
    ("rackspace", ("emailsrvr.com",)),
    ("zoho", ("zoho.com", "zoho.eu", "zoho.in", "zoho.com.au", "zohomail.com")),
    ("fastmail", ("messagingengine.com", "fastmail.com", "fastmail.fm")),
)

# Hosts stripped when harvesting *split* corporate mail domains from SPF/DMARC.
_INFRASTRUCTURE_MAIL_DOMAINS: frozenset[str] = frozenset(
    {
        *FREE_WEBMAIL_DOMAINS,
        *DISPOSABLE_EMAIL_DOMAINS,
        "outlook.com",
        "protection.outlook.com",
        "spf.protection.outlook.com",
        "microsoft.com",
        "office365.com",
        "microsoftonline.com",
        "live.com",
        "google.com",
        "googlemail.com",
        "googlehosted.com",
        "secureserver.net",
        "godaddy.com",
        "domaincontrol.com",
        "emailsrvr.com",
        "rackspace.com",
        "pphosted.com",
        "ppe-hosted.com",
        "proofpoint.com",
        "mimecast.com",
        "barracudanetworks.com",
        "iphmx.com",
        "ironport.com",
        "messagelabs.com",
        "symantec.com",
        "appriver.com",
        "sophos.com",
        "cloudflare.com",
        "cloudflare.net",
        "amazonaws.com",
        "amazonses.com",
        "mailgun.org",
        "sendgrid.net",
        "mailchimp.com",
        "mandrillapp.com",
        "postmarkapp.com",
        "sparkpostmail.com",
        "hubspotemail.net",
        "salesforce.com",
        "exacttarget.com",
        "pardot.com",
        "mktomail.com",
        "zendesk.com",
        "hubspot.com",
        "dmarcian.com",
        "valimail.com",
        "easydmarc.com",
        "ondmarc.com",
        "redsift.com",
        "report-uri.com",
        "zoho.com",
        "fastmail.com",
        "messagingengine.com",
        "example.com",
        "example.org",
        "example.net",
        "localhost",
        "invalid",
    }
)
_RESERVED_INFRA_TLDS: frozenset[str] = frozenset(
    {
        "local",
        "internal",
        "localhost",
        "invalid",
        "arpa",
        "home",
        "lan",
        "corp",
    }
)


@dataclass(frozen=True)
class DnsQueryResult:
    """Typed result of one DNS record lookup."""

    status: DnsQueryStatus
    records: tuple[Any, ...] = ()
    authoritative: bool = False
    rcode: int | None = None
    error: str = ""


@dataclass(frozen=True)
class DomainMailTopology:
    """Mail-routing fingerprint and split-domain discovery result for one domain."""

    domain: str
    regime: MailRegime
    mx_provider: MxProvider
    mx_hosts: tuple[str, ...] = ()
    mx_records: tuple[tuple[int, str], ...] = ()
    spf_records: tuple[str, ...] = ()
    dmarc_records: tuple[str, ...] = ()
    soa_rname: str | None = None
    candidate_split_mail_domains: tuple[str, ...] = ()
    has_mx: bool | None = None
    authoritative_null_mx: bool = False
    checked_at: float = 0.0
    from_cache: bool = False
    error: str = ""

    @property
    def is_unknown(self) -> bool:
        """True when the resolver failed transiently and the caller must fail open."""
        return self.regime == "unknown"


DnsQueryCallable = Callable[[str, str, float], Awaitable[DnsQueryResult]]


class MailTopologyCache:
    """Thread-safe in-memory TTL cache for :class:`DomainMailTopology`.

    * Positive topologies cache for 30 days by default.
    * Authoritative ``null_mx`` caches for 1 hour by default.
    * Transient ``unknown`` results are NEVER cached (fail-open invariant).
    """

    def __init__(
        self,
        *,
        positive_ttl_seconds: float = DEFAULT_POSITIVE_TTL_SECONDS,
        negative_null_mx_ttl_seconds: float = DEFAULT_NEGATIVE_NULL_MX_TTL_SECONDS,
        max_entries: int = 8192,
        now_fn: Callable[[], float] | None = None,
    ) -> None:
        self._positive_ttl = max(1.0, float(positive_ttl_seconds))
        self._negative_ttl = max(1.0, float(negative_null_mx_ttl_seconds))
        self._max_entries = max(16, int(max_entries))
        self._now_fn = now_fn or time.time
        self._lock = threading.RLock()
        self._entries: dict[str, tuple[float, DomainMailTopology]] = {}

    def get(self, domain: str, *, now: float | None = None) -> DomainMailTopology | None:
        key = clean_domain(domain)
        if not key:
            return None
        ts = self._now_fn() if now is None else float(now)
        with self._lock:
            item = self._entries.get(key)
            if item is None:
                return None
            expires_at, topo = item
            if ts >= expires_at:
                self._entries.pop(key, None)
                return None
            return _with_from_cache(topo, True)

    def put(self, topology: DomainMailTopology, *, now: float | None = None) -> None:
        if topology.regime == "unknown":
            return  # fail-open: never cache a transient failure
        key = clean_domain(topology.domain)
        if not key:
            return
        ts = self._now_fn() if now is None else float(now)
        ttl = self._negative_ttl if topology.regime == "null_mx" else self._positive_ttl
        with self._lock:
            if len(self._entries) >= self._max_entries and key not in self._entries:
                self._entries.pop(next(iter(self._entries)), None)
            self._entries[key] = (ts + ttl, topology)

    def clear(self) -> None:
        with self._lock:
            self._entries.clear()

    def __len__(self) -> int:
        with self._lock:
            return len(self._entries)


def _with_from_cache(topo: DomainMailTopology, flag: bool) -> DomainMailTopology:
    return DomainMailTopology(
        domain=topo.domain,
        regime=topo.regime,
        mx_provider=topo.mx_provider,
        mx_hosts=topo.mx_hosts,
        mx_records=topo.mx_records,
        spf_records=topo.spf_records,
        dmarc_records=topo.dmarc_records,
        soa_rname=topo.soa_rname,
        candidate_split_mail_domains=topo.candidate_split_mail_domains,
        has_mx=topo.has_mx,
        authoritative_null_mx=topo.authoritative_null_mx,
        checked_at=topo.checked_at,
        from_cache=flag,
        error=topo.error,
    )


DEFAULT_TOPOLOGY_CACHE = MailTopologyCache()


# ── Pure-Python RFC 1035 wire encoder / decoder ─────────────────────────────


def _read_system_nameservers() -> list[str]:
    servers: list[str] = []
    try:
        with open("/etc/resolv.conf", encoding="utf-8", errors="ignore") as fh:
            for line in fh:
                stripped = line.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                parts = stripped.split()
                if len(parts) >= 2 and parts[0].lower() == "nameserver":
                    ip = parts[1].strip()
                    if ip and ip not in servers:
                        servers.append(ip)
    except OSError:
        pass
    for fallback in _DEFAULT_NAMESERVERS:
        if fallback not in servers:
            servers.append(fallback)
    return servers


def _encode_dns_name(name: str) -> bytes:
    """Encode a domain name into RFC 1035 length-prefixed labels."""
    clean = name.strip().rstrip(".")
    if not clean:
        return b"\x00"
    out = bytearray()
    for label in clean.split("."):
        encoded = label.encode("idna")
        if not encoded or len(encoded) > 63:
            raise ValueError(f"invalid DNS label: {label!r}")
        out.append(len(encoded))
        out.extend(encoded)
    out.append(0)
    return bytes(out)


def _build_dns_query_packet(qname: str, qtype_str: str, *, txid: int | None = None) -> tuple[int, bytes]:
    """Build a standard recursive DNS query packet; returns ``(txid, packet)``."""
    qtype = _QTYPE_MAP.get(qtype_str.upper())
    if qtype is None:
        raise ValueError(f"unsupported DNS qtype: {qtype_str!r}")
    tid = random.randint(0, 0xFFFF) if txid is None else (int(txid) & 0xFFFF)
    header = struct.pack("!HHHHHH", tid, 0x0100, 1, 0, 0, 0)
    question = _encode_dns_name(qname) + struct.pack("!HH", qtype, 1)
    return tid, header + question


def _decode_dns_name_labels(packet: bytes, offset: int) -> tuple[list[str], int]:
    """Decode a possibly-compressed RFC 1035 name into wire labels and next offset."""
    labels: list[str] = []
    pos = offset
    end_pos = offset
    jumped = False
    seen_offsets: set[int] = set()
    pkt_len = len(packet)

    for _ in range(128):
        if pos >= pkt_len:
            raise ValueError("truncated DNS name")
        length = packet[pos]
        if length == 0:
            if not jumped:
                end_pos = pos + 1
            break
        if (length & 0xC0) == 0xC0:
            if pos + 1 >= pkt_len:
                raise ValueError("truncated DNS compression pointer")
            ptr = ((length & 0x3F) << 8) | packet[pos + 1]
            if ptr >= pkt_len or ptr in seen_offsets:
                raise ValueError("invalid or cyclic DNS compression pointer")
            seen_offsets.add(ptr)
            if not jumped:
                end_pos = pos + 2
                jumped = True
            pos = ptr
            continue
        if (length & 0xC0) != 0:
            raise ValueError("unsupported DNS label type")
        pos += 1
        if pos + length > pkt_len:
            raise ValueError("DNS label exceeds packet bounds")
        labels.append(packet[pos : pos + length].decode("utf-8", errors="replace"))
        pos += length
    else:
        raise ValueError("DNS name exceeded max label depth")
    return labels, end_pos


def _decode_dns_response(packet: bytes, *, expected_txid: int, qtype_str: str) -> DnsQueryResult:
    """Decode a DNS response packet into a :class:`DnsQueryResult`."""
    if len(packet) < 12:
        return DnsQueryResult(status="error", error="dns_short_packet")
    txid, flags, qdcount, ancount, _nscount, _arcount = struct.unpack("!HHHHHH", packet[:12])
    if txid != expected_txid:
        return DnsQueryResult(status="error", error="dns_txid_mismatch")
    rcode = flags & 0x0F
    authoritative = bool(flags & 0x0400)
    if rcode == 3:
        return DnsQueryResult(status="nxdomain", authoritative=True, rcode=3)
    if rcode != 0:
        return DnsQueryResult(status="error", authoritative=authoritative, rcode=rcode, error=f"dns_rcode_{rcode}")

    offset = 12
    try:
        for _ in range(qdcount):
            _, offset = _decode_dns_name_labels(packet, offset)
            offset += 4
            if offset > len(packet):
                return DnsQueryResult(status="error", error="dns_truncated_question")

        target_qtype = _QTYPE_MAP[qtype_str.upper()]
        records: list[Any] = []
        for _ in range(ancount):
            _, offset = _decode_dns_name_labels(packet, offset)
            if offset + 10 > len(packet):
                return DnsQueryResult(status="error", error="dns_truncated_rr_header")
            rtype, _rclass, _ttl, rdlength = struct.unpack("!HHIH", packet[offset : offset + 10])
            offset += 10
            rdata_start = offset
            rdata_end = offset + rdlength
            if rdata_end > len(packet):
                return DnsQueryResult(status="error", error="dns_truncated_rdata")
            offset = rdata_end

            if rtype != target_qtype:
                continue
            if rtype == 15:  # MX
                if rdlength < 3:
                    continue
                pref = struct.unpack("!H", packet[rdata_start : rdata_start + 2])[0]
                mx_labels, _ = _decode_dns_name_labels(packet, rdata_start + 2)
                host = ".".join(mx_labels).lower() if mx_labels else "."
                records.append((int(pref), host))
            elif rtype == 16:  # TXT
                pos = rdata_start
                chunks: list[str] = []
                while pos < rdata_end:
                    slen = packet[pos]
                    pos += 1
                    if pos + slen > rdata_end:
                        break
                    chunks.append(packet[pos : pos + slen].decode("utf-8", errors="replace"))
                    pos += slen
                records.append("".join(chunks))
            elif rtype == 6:  # SOA -> rname as local@domain
                _, mname_end = _decode_dns_name_labels(packet, rdata_start)
                rname_labels, _ = _decode_dns_name_labels(packet, mname_end)
                if len(rname_labels) >= 2:
                    records.append(f"{rname_labels[0]}@{'.'.join(rname_labels[1:])}".lower())
                elif rname_labels:
                    records.append(rname_labels[0].lower())
            elif rtype == 1 and rdlength == 4:
                records.append(socket.inet_ntop(socket.AF_INET, packet[rdata_start:rdata_end]))
            elif rtype == 28 and rdlength == 16:
                records.append(socket.inet_ntop(socket.AF_INET6, packet[rdata_start:rdata_end]))
    except ValueError as exc:
        return DnsQueryResult(status="error", error=f"dns_decode_error:{exc}")

    if records:
        if target_qtype == 15:
            records.sort(key=lambda item: (item[0], item[1]))
        return DnsQueryResult(status="ok", records=tuple(records), authoritative=authoritative, rcode=0)
    return DnsQueryResult(status="nodata", authoritative=True, rcode=0)


# ── UDP / TCP transports ────────────────────────────────────────────────────


class _UdpDnsClientProtocol(asyncio.DatagramProtocol):
    def __init__(self, future: asyncio.Future[bytes]) -> None:
        self._future = future

    def datagram_received(self, data: bytes, addr: tuple[Any, ...]) -> None:
        if not self._future.done():
            self._future.set_result(data)

    def error_received(self, exc: Exception) -> None:
        if not self._future.done():
            self._future.set_exception(exc)

    def connection_lost(self, exc: Exception | None) -> None:
        if exc is not None and not self._future.done():
            self._future.set_exception(exc)


async def _dns_udp_exchange(server: str, query_packet: bytes, timeout: float) -> bytes:
    loop = asyncio.get_running_loop()
    fut: asyncio.Future[bytes] = loop.create_future()
    family = socket.AF_INET6 if ":" in server else socket.AF_INET
    transport, _ = await asyncio.wait_for(
        loop.create_datagram_endpoint(
            lambda: _UdpDnsClientProtocol(fut),
            remote_addr=(server, 53),
            family=family,
        ),
        timeout=timeout,
    )
    try:
        transport.sendto(query_packet)
        return await asyncio.wait_for(fut, timeout=timeout)
    finally:
        transport.close()


async def _dns_tcp_exchange(server: str, query_packet: bytes, timeout: float) -> bytes:
    reader, writer = await asyncio.wait_for(asyncio.open_connection(server, 53), timeout=timeout)
    try:
        writer.write(struct.pack("!H", len(query_packet)) + query_packet)
        await asyncio.wait_for(writer.drain(), timeout=timeout)
        len_hdr = await asyncio.wait_for(reader.readexactly(2), timeout=timeout)
        msg_len = struct.unpack("!H", len_hdr)[0]
        if msg_len == 0 or msg_len > 65535:
            raise ValueError("invalid DNS TCP response length")
        return await asyncio.wait_for(reader.readexactly(msg_len), timeout=timeout)
    finally:
        writer.close()
        try:
            await asyncio.wait_for(writer.wait_closed(), timeout=0.1)
        except Exception:
            pass


async def _query_wire_dns(
    qname: str,
    qtype: str,
    timeout: float,
    *,
    nameservers: Sequence[str] | None = None,
) -> DnsQueryResult:
    """Query over raw UDP, retrying over TCP on a truncated response."""
    servers = list(nameservers) if nameservers is not None else _read_system_nameservers()
    deadline = time.monotonic() + max(0.05, float(timeout))
    last_error = "dns_no_nameservers"

    for server in servers[:2]:
        remaining = deadline - time.monotonic()
        if remaining <= 0.02:
            return DnsQueryResult(status="error", error="dns_timeout")
        try:
            txid, packet = _build_dns_query_packet(qname, qtype)
            raw = await _dns_udp_exchange(server, packet, remaining)
            if len(raw) >= 12 and (struct.unpack("!H", raw[2:4])[0] & 0x0200):
                rem_tcp = deadline - time.monotonic()
                if rem_tcp <= 0.02:
                    return DnsQueryResult(status="error", error="dns_timeout_tcp")
                raw = await _dns_tcp_exchange(server, packet, rem_tcp)
            res = _decode_dns_response(raw, expected_txid=txid, qtype_str=qtype)
            if res.status != "error":
                return res
            last_error = res.error or last_error
        except TimeoutError:
            last_error = "dns_timeout"
        except Exception as exc:  # noqa: BLE001 - transport breadth is intentional
            last_error = f"dns_transport_{type(exc).__name__}"
    return DnsQueryResult(status="error", error=last_error)


# ── DoH fallback (stdlib urllib, run in a worker thread) ────────────────────


def _query_doh_sync(qname: str, qtype: str, timeout: float, url: str) -> DnsQueryResult:
    params = urllib.parse.urlencode({"name": qname, "type": qtype.upper()})
    request = urllib.request.Request(  # noqa: S310 - fixed https endpoint
        f"{url}?{params}",
        headers={"Accept": "application/dns-json"},
    )
    try:
        with urllib.request.urlopen(request, timeout=max(0.1, float(timeout))) as resp:  # noqa: S310
            payload = json.loads(resp.read().decode("utf-8"))
    except TimeoutError:
        return DnsQueryResult(status="error", error="doh_timeout")
    except Exception as exc:  # noqa: BLE001
        return DnsQueryResult(status="error", error=f"doh_{type(exc).__name__}")

    status_code = int(payload.get("Status", -1))
    if status_code == 3:
        return DnsQueryResult(status="nxdomain", authoritative=True, rcode=3)
    if status_code != 0:
        return DnsQueryResult(status="error", rcode=status_code, error=f"doh_rcode_{status_code}")

    target_qtype = _QTYPE_MAP.get(qtype.upper(), -1)
    q_up = qtype.upper()
    records: list[Any] = []
    for ans in payload.get("Answer") or []:
        if not isinstance(ans, dict) or int(ans.get("type", -1)) != target_qtype:
            continue
        data = str(ans.get("data") or "").strip()
        if not data:
            continue
        if q_up == "MX":
            parts = data.split(None, 1)
            if len(parts) == 2 and parts[0].isdigit():
                host = parts[1].strip().lower()
                records.append((int(parts[0]), "." if host in {"", "."} else host.rstrip(".")))
        elif q_up == "TXT":
            unquoted = "".join(_TXT_QUOTED_SEG_RE.findall(data))
            records.append(unquoted if unquoted else data.strip('"'))
        elif q_up == "SOA":
            parts = data.split()
            if len(parts) >= 2:
                records.append(_soa_rname_to_email(parts[1]))
        elif q_up in {"A", "AAAA"}:
            records.append(data)

    if records:
        if q_up == "MX":
            records.sort(key=lambda item: (item[0], item[1]))
        return DnsQueryResult(status="ok", records=tuple(records), authoritative=True, rcode=0)
    return DnsQueryResult(status="nodata", authoritative=True, rcode=0)


async def _query_doh(qname: str, qtype: str, timeout: float, url: str) -> DnsQueryResult:
    return await asyncio.to_thread(_query_doh_sync, qname, qtype, timeout, url)


def _soa_rname_to_email(raw_rname: str) -> str:
    """Convert an SOA RNAME into ``local@domain`` form."""
    s = str(raw_rname or "").strip().rstrip(".").lower()
    if not s or "@" in s:
        return s
    m = re.match(r"^((?:[^.\\]|\\.)+)\.(.+)$", s)
    if not m:
        return s
    local = m.group(1).replace(r"\.", ".")
    return f"{local}@{m.group(2)}"


# ── MX provider / regime classifier ─────────────────────────────────────────


def _host_matches_suffix(host: str, suffix: str) -> bool:
    h = host.strip().lower().rstrip(".")
    s = suffix.strip().lower().rstrip(".")
    return h == s or h.endswith("." + s)


def classify_mx_hosts(mx_records: Sequence[tuple[int, str]]) -> tuple[MailRegime, MxProvider, tuple[str, ...]]:
    """Classify ``(preference, host)`` MX records into ``(regime, provider, hosts)``.

    RFC 7505 Null MX (``0 .``) maps to ``("null_mx", "none", ())``. An empty
    input maps to ``("unknown", "unknown", ())`` so callers fail open.
    """
    if not mx_records:
        return "unknown", "unknown", ()

    cleaned: list[tuple[int, str]] = []
    has_null_mx = False
    for pref, raw_host in mx_records:
        h = str(raw_host or "").strip().lower()
        if h in {"", "."}:
            if int(pref) == 0:
                has_null_mx = True
            continue
        cleaned.append((int(pref), h.rstrip(".")))

    if not cleaned:
        if has_null_mx:
            return "null_mx", "none", ()
        return "unknown", "unknown", ()

    cleaned.sort(key=lambda item: (item[0], item[1]))
    hosts = tuple(dict.fromkeys(h for _, h in cleaned))

    for host in hosts:
        for provider, suffixes in _SEG_PROVIDER_RULES:
            if any(_host_matches_suffix(host, suf) for suf in suffixes):
                return "seg_protected", provider, hosts
    for host in hosts:
        if any(_host_matches_suffix(host, suf) for suf in _OTHER_SEG_SUFFIXES):
            return "seg_protected", "other", hosts

    for host in hosts:
        for provider, suffixes in _DIRECT_CLOUD_RULES:
            if any(_host_matches_suffix(host, suf) for suf in suffixes):
                return "direct_cloud", provider, hosts

    return "custom_mx", "other", hosts


# ── Split corporate mail-domain harvester ───────────────────────────────────


def _is_split_candidate(raw_domain: str, *, web_domain: str) -> str | None:
    cleaned = clean_domain(raw_domain)
    if not cleaned:
        return None
    tld = cleaned.rsplit(".", 1)[-1]
    if tld in _RESERVED_INFRA_TLDS:
        return None
    reg = registrable_domain(cleaned)
    if not reg:
        return None
    web_reg = registrable_domain(web_domain)
    if reg == web_reg or cleaned == web_domain:
        return None
    for candidate in (cleaned, reg):
        if candidate in _INFRASTRUCTURE_MAIL_DOMAINS:
            return None
        if any(
            _host_matches_suffix(candidate, infra)
            for infra in (
                "outlook.com",
                "google.com",
                "googlemail.com",
                "secureserver.net",
                "mailgun.org",
                "sendgrid.net",
                "zendesk.com",
                "amazonses.com",
                "amazonaws.com",
                "pphosted.com",
                "mimecast.com",
                "barracudanetworks.com",
                "iphmx.com",
                "emailsrvr.com",
                "hubspotemail.net",
                "salesforce.com",
                "dmarcian.com",
                "valimail.com",
                "easydmarc.com",
                "cloudflare.net",
                "cloudflare.com",
                "domaincontrol.com",
                "protection.outlook.com",
            )
        ):
            return None
    return reg


def extract_split_mail_domain_candidates(
    web_domain: str,
    *,
    spf_records: Sequence[str] = (),
    dmarc_records: Sequence[str] = (),
    soa_rname: str | None = None,
) -> tuple[str, ...]:
    """Harvest candidate split corporate mail domains from SPF, DMARC ``rua=`` and SOA RNAME.

    Generic cloud, ESP, DMARC-vendor, DNS/hosting and agency infrastructure
    hosts are stripped before a candidate is returned.
    """
    web_norm = clean_domain(web_domain)
    if not web_norm:
        return ()

    candidates: list[str] = []
    seen: set[str] = set()

    def _consider(raw_dom: str) -> None:
        if not raw_dom or "%{" in raw_dom:
            return
        dom_part = raw_dom.split("/", 1)[0].strip().rstrip(".")
        reg = _is_split_candidate(dom_part, web_domain=web_norm)
        if reg and reg not in seen:
            seen.add(reg)
            candidates.append(reg)

    for txt in spf_records:
        s = str(txt or "").strip()
        if not s.lower().startswith("v=spf1"):
            continue
        for token in s.split():
            tok_low = token.lstrip("+-~?").lower()
            if tok_low.startswith("include:"):
                _consider(tok_low[len("include:") :])
            elif tok_low.startswith("redirect="):
                _consider(tok_low[len("redirect=") :])
            elif tok_low.startswith("mx:"):
                _consider(tok_low[len("mx:") :])

    for txt in dmarc_records:
        s = str(txt or "").strip()
        if "v=dmarc1" not in s.lower():
            continue
        for m in _DMARC_RUA_RE.finditer(s):
            for uri in m.group(1).split(","):
                u = uri.strip()
                if u.lower().startswith("mailto:"):
                    addr = u[7:].split("!", 1)[0].split("?", 1)[0].strip()
                    if "@" in addr:
                        _consider(addr.rsplit("@", 1)[-1])

    if soa_rname:
        rname_email = _soa_rname_to_email(soa_rname)
        if "@" in rname_email:
            _consider(rname_email.rsplit("@", 1)[-1])

    return tuple(candidates)


# ── Main resolver + sync wrapper ────────────────────────────────────────────


async def _default_query_record(
    qname: str,
    qtype: str,
    timeout: float,
    *,
    nameservers: Sequence[str] | None = None,
    allow_doh_fallback: bool = True,
    doh_url: str = DEFAULT_DOH_URL,
) -> DnsQueryResult:
    deadline = time.monotonic() + max(0.05, float(timeout))
    wire_budget = max(0.05, (deadline - time.monotonic()) * (0.65 if allow_doh_fallback else 1.0))
    wire_res = await _query_wire_dns(qname, qtype, wire_budget, nameservers=nameservers)
    if wire_res.status != "error" or not allow_doh_fallback:
        return wire_res

    rem = deadline - time.monotonic()
    if rem <= 0.08:
        return wire_res
    doh_res = await _query_doh(qname, qtype, rem, doh_url)
    return doh_res if doh_res.status != "error" else wire_res


def _cache_get(cache: MailTopologyCache | MutableMapping[str, Any] | None, domain: str) -> DomainMailTopology | None:
    if isinstance(cache, MailTopologyCache):
        return cache.get(domain)
    if isinstance(cache, MutableMapping):
        raw = cache.get(domain)
        if isinstance(raw, DomainMailTopology):
            return raw
        if isinstance(raw, tuple) and len(raw) == 2 and isinstance(raw[1], DomainMailTopology):
            expires_at, topo = raw
            if time.time() < float(expires_at):
                return topo
            cache.pop(domain, None)
    return None


def _cache_put(cache: MailTopologyCache | MutableMapping[str, Any] | None, topology: DomainMailTopology) -> None:
    if topology.regime == "unknown":
        return
    if isinstance(cache, MailTopologyCache):
        cache.put(topology)
    elif isinstance(cache, MutableMapping):
        ttl = DEFAULT_NEGATIVE_NULL_MX_TTL_SECONDS if topology.regime == "null_mx" else DEFAULT_POSITIVE_TTL_SECONDS
        cache[topology.domain] = (time.time() + ttl, topology)


async def resolve_domain_mail_topology(
    domain: str,
    *,
    timeout: float = 1.5,
    cache: MailTopologyCache | MutableMapping[str, Any] | None = DEFAULT_TOPOLOGY_CACHE,
    resolver: DnsQueryCallable | None = None,
    allow_doh_fallback: bool = True,
    doh_url: str = DEFAULT_DOH_URL,
    nameservers: Sequence[str] | None = None,
) -> DomainMailTopology:
    """Resolve MX, SPF, DMARC and SOA mail topology for ``domain``.

    Fail-open invariant: transient SERVFAIL / timeouts / transport errors ALWAYS
    return ``regime="unknown"``, ``mx_provider="unknown"``, ``has_mx=None`` —
    never rejected and never cached.
    """
    clean_dom = clean_domain(domain)
    if not clean_dom:
        return DomainMailTopology(
            domain="",
            regime="unknown",
            mx_provider="unknown",
            has_mx=None,
            checked_at=time.time(),
            error="invalid_domain",
        )

    if cache is not None:
        cached = _cache_get(cache, clean_dom)
        if cached is not None:
            return cached

    deadline = time.monotonic() + max(0.05, float(timeout))

    async def _query(qname: str, qtype: str) -> DnsQueryResult:
        rem = deadline - time.monotonic()
        if rem <= 0.01:
            return DnsQueryResult(status="error", error="dns_timeout")
        if resolver is not None:
            try:
                return await asyncio.wait_for(resolver(qname, qtype, rem), timeout=rem)
            except TimeoutError:
                return DnsQueryResult(status="error", error="dns_timeout")
            except Exception as exc:  # noqa: BLE001
                return DnsQueryResult(status="error", error=f"resolver_{type(exc).__name__}")
        return await _default_query_record(
            qname,
            qtype,
            rem,
            nameservers=nameservers,
            allow_doh_fallback=allow_doh_fallback,
            doh_url=doh_url,
        )

    mx_res, txt_res, dmarc_res, soa_res = await asyncio.gather(
        _query(clean_dom, "MX"),
        _query(clean_dom, "TXT"),
        _query(f"_dmarc.{clean_dom}", "TXT"),
        _query(clean_dom, "SOA"),
    )

    spf_records = tuple(
        str(r)
        for r in (txt_res.records if txt_res.status == "ok" else ())
        if str(r).strip().lower().startswith("v=spf1")
    )
    dmarc_records = tuple(
        str(r) for r in (dmarc_res.records if dmarc_res.status == "ok" else ()) if "v=dmarc1" in str(r).lower()
    )
    soa_rname = str(soa_res.records[0]) if (soa_res.status == "ok" and soa_res.records) else None
    split_candidates = extract_split_mail_domain_candidates(
        clean_dom, spf_records=spf_records, dmarc_records=dmarc_records, soa_rname=soa_rname
    )
    now_ts = time.time()

    def _base(**kw: Any) -> DomainMailTopology:
        base: dict[str, Any] = {
            "domain": clean_dom,
            "spf_records": spf_records,
            "dmarc_records": dmarc_records,
            "soa_rname": soa_rname,
            "candidate_split_mail_domains": split_candidates,
            "checked_at": now_ts,
        }
        base.update(kw)
        return DomainMailTopology(**base)

    # Case 1: transient MX error -> strict fail open
    if mx_res.status == "error":
        return _base(
            regime="unknown",
            mx_provider="unknown",
            has_mx=None,
            error=mx_res.error or "mx_query_failed",
        )

    # Case 2: authoritative NXDOMAIN -> null_mx
    if mx_res.status == "nxdomain":
        topo = _base(
            regime="null_mx",
            mx_provider="none",
            has_mx=False,
            authoritative_null_mx=True,
            error="nxdomain",
        )
        _cache_put(cache, topo)
        return topo

    # Case 3: authoritative NOERROR with empty MX -> RFC 5321 implicit MX fallback
    if mx_res.status == "nodata":
        a_res, aaaa_res = await asyncio.gather(_query(clean_dom, "A"), _query(clean_dom, "AAAA"))
        if a_res.status == "ok" or aaaa_res.status == "ok":
            topo = _base(regime="custom_mx", mx_provider="other", has_mx=True)
            _cache_put(cache, topo)
            return topo
        if a_res.status == "error" or aaaa_res.status == "error":
            return _base(
                regime="unknown",
                mx_provider="unknown",
                has_mx=None,
                error=a_res.error or aaaa_res.error or "a_aaaa_query_failed",
            )
        topo = _base(
            regime="null_mx",
            mx_provider="none",
            has_mx=False,
            authoritative_null_mx=True,
            error="no_mx_no_a_aaaa",
        )
        _cache_put(cache, topo)
        return topo

    # Case 4: MX records returned -> classify (including RFC 7505 Null MX)
    mx_pairs = tuple((int(p), str(h)) for p, h in mx_res.records)
    regime, provider, hosts = classify_mx_hosts(mx_pairs)
    is_null = regime == "null_mx"
    has_mx_val: bool | None = False if is_null else (True if hosts else None)
    topo = _base(
        regime=regime,
        mx_provider=provider,
        mx_hosts=hosts,
        mx_records=mx_pairs,
        has_mx=has_mx_val,
        authoritative_null_mx=is_null,
        error="rfc7505_null_mx" if is_null else "",
    )
    _cache_put(cache, topo)
    return topo


class _ResolveDomainMailTopologyKwargs(TypedDict):
    """Typed keyword bundle for :func:`resolve_domain_mail_topology`.

    Keeping the async call's keyword arguments in a ``TypedDict`` lets the sync
    bridge forward them with ``**`` without widening every value to a union.
    """

    timeout: float
    cache: MailTopologyCache | MutableMapping[str, Any] | None
    resolver: DnsQueryCallable | None
    allow_doh_fallback: bool
    doh_url: str
    nameservers: Sequence[str] | None


def resolve_domain_mail_topology_sync(
    domain: str,
    *,
    timeout: float = 1.5,
    cache: MailTopologyCache | MutableMapping[str, Any] | None = DEFAULT_TOPOLOGY_CACHE,
    resolver: DnsQueryCallable | None = None,
    allow_doh_fallback: bool = True,
    doh_url: str = DEFAULT_DOH_URL,
    nameservers: Sequence[str] | None = None,
) -> DomainMailTopology:
    """Sync/async-safe wrapper around :func:`resolve_domain_mail_topology`.

    Safe to call from synchronous code or from inside an already-running event
    loop. Always fails open (``regime="unknown"``) on unexpected runtime errors.
    """
    clean_dom = clean_domain(domain)
    if clean_dom and cache is not None:
        cached = _cache_get(cache, clean_dom)
        if cached is not None:
            return cached

    coro_kwargs: _ResolveDomainMailTopologyKwargs = {
        "timeout": timeout,
        "cache": cache,
        "resolver": resolver,
        "allow_doh_fallback": allow_doh_fallback,
        "doh_url": doh_url,
        "nameservers": nameservers,
    }
    try:
        asyncio.get_running_loop()
        in_running_loop = True
    except RuntimeError:
        in_running_loop = False

    import concurrent.futures

    try:
        if not in_running_loop:
            return asyncio.run(resolve_domain_mail_topology(domain, **coro_kwargs))
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
            fut = pool.submit(asyncio.run, resolve_domain_mail_topology(domain, **coro_kwargs))
            return fut.result(timeout=max(0.2, float(timeout) + 0.5))
    except Exception as exc:  # noqa: BLE001
        return DomainMailTopology(
            domain=clean_dom,
            regime="unknown",
            mx_provider="unknown",
            has_mx=None,
            authoritative_null_mx=False,
            checked_at=time.time(),
            error=f"sync_bridge_{type(exc).__name__}",
        )
