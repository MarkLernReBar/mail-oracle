"""RFC 1035 wire codec, provider classification, Null-MX and fail-open tests."""

from __future__ import annotations

import asyncio
import struct

import pytest

from mail_oracle.dns_topology import (
    DnsQueryResult,
    MailTopologyCache,
    _build_dns_query_packet,
    _decode_dns_name_labels,
    _decode_dns_response,
    _encode_dns_name,
    _soa_rname_to_email,
    classify_mx_hosts,
    resolve_domain_mail_topology,
)


def _mx_packet(txid: int, qname: str, records: list[tuple[int, str]]) -> bytes:
    header = struct.pack("!HHHHHH", txid, 0x8580, 1, len(records), 0, 0)
    question = _encode_dns_name(qname) + struct.pack("!HH", 15, 1)
    body = b""
    for pref, host in records:
        rdata = struct.pack("!H", pref) + _encode_dns_name(host)
        body += _encode_dns_name(qname) + struct.pack("!HHIH", 15, 1, 300, len(rdata)) + rdata
    return header + question + body


def _txt_packet(txid: int, qname: str, strings: list[str]) -> bytes:
    header = struct.pack("!HHHHHH", txid, 0x8580, 1, len(strings), 0, 0)
    question = _encode_dns_name(qname) + struct.pack("!HH", 16, 1)
    body = b""
    for s in strings:
        raw = s.encode()
        rdata = bytes([len(raw)]) + raw
        body += _encode_dns_name(qname) + struct.pack("!HHIH", 16, 1, 60, len(rdata)) + rdata
    return header + question + body


def _soa_packet(txid: int, qname: str, rname: str) -> bytes:
    header = struct.pack("!HHHHHH", txid, 0x8580, 1, 1, 0, 0)
    question = _encode_dns_name(qname) + struct.pack("!HH", 6, 1)
    rdata = _encode_dns_name("ns1." + qname) + _encode_dns_name(rname) + struct.pack("!IIIII", 1, 2, 3, 4, 5)
    body = _encode_dns_name(qname) + struct.pack("!HHIH", 6, 1, 300, len(rdata)) + rdata
    return header + question + body


def test_encode_decode_name_round_trip():
    encoded = _encode_dns_name("mail.acme.example")
    labels, offset = _decode_dns_name_labels(encoded, 0)
    assert labels == ["mail", "acme", "example"]
    assert offset == len(encoded)


def test_encode_empty_name_is_root():
    assert _encode_dns_name("") == b"\x00"


def test_build_query_packet_header_and_question():
    txid, packet = _build_dns_query_packet("acme.example", "MX", txid=0x1234)
    assert txid == 0x1234
    got_txid, flags, qd, an, ns, ar = struct.unpack("!HHHHHH", packet[:12])
    assert got_txid == 0x1234
    assert flags == 0x0100  # standard query, RD=1
    assert (qd, an, ns, ar) == (1, 0, 0, 0)
    labels, _ = _decode_dns_name_labels(packet, 12)
    assert labels == ["acme", "example"]
    offset = 12 + len(_encode_dns_name("acme.example"))
    qtype, qclass = struct.unpack("!HH", packet[offset : offset + 4])
    assert (qtype, qclass) == (15, 1)


def test_decode_mx_response():
    txid = 0xABCD
    packet = _mx_packet(txid, "acme.example", [(10, "mx1.acme.example"), (20, "mx2.acme.example")])
    res = _decode_dns_response(packet, expected_txid=txid, qtype_str="MX")
    assert res.status == "ok"
    assert res.authoritative is True
    assert res.records == ((10, "mx1.acme.example"), (20, "mx2.acme.example"))


def test_decode_txt_response():
    txid = 0x0001
    packet = _txt_packet(txid, "acme.example", ["v=spf1 include:_spf.google.com ~all"])
    res = _decode_dns_response(packet, expected_txid=txid, qtype_str="TXT")
    assert res.status == "ok"
    assert res.records == ("v=spf1 include:_spf.google.com ~all",)


def test_decode_soa_rname_to_email():
    txid = 0x0002
    packet = _soa_packet(txid, "acme.example", "hostmaster.acme.example")
    res = _decode_dns_response(packet, expected_txid=txid, qtype_str="SOA")
    assert res.status == "ok"
    assert res.records == ("hostmaster@acme.example",)


def test_decode_nxdomain():
    header = struct.pack("!HHHHHH", 0x0042, 0x8183, 0, 0, 0, 0)
    question = _encode_dns_name("gone.example") + struct.pack("!HH", 15, 1)
    res = _decode_dns_response(header + question, expected_txid=0x0042, qtype_str="MX")
    assert res.status == "nxdomain"
    assert res.rcode == 3


def test_decode_txid_mismatch_is_error():
    packet = _mx_packet(0x0001, "acme.example", [(10, "mx1.acme.example")])
    res = _decode_dns_response(packet, expected_txid=0x0002, qtype_str="MX")
    assert res.status == "error"
    assert res.error == "dns_txid_mismatch"


def test_decode_servfail_is_error_not_null_mx():
    header = struct.pack("!HHHHHH", 0x0007, 0x8182, 0, 0, 0, 0)
    question = _encode_dns_name("acme.example") + struct.pack("!HH", 15, 1)
    res = _decode_dns_response(header + question, expected_txid=0x0007, qtype_str="MX")
    assert res.status == "error"
    assert res.rcode == 2


def test_decode_short_packet_is_error():
    assert _decode_dns_response(b"\x00\x01", expected_txid=0, qtype_str="MX").status == "error"


def test_classify_rfc7505_null_mx():
    assert classify_mx_hosts([(0, ".")]) == ("null_mx", "none", ())
    assert classify_mx_hosts([(0, "")]) == ("null_mx", "none", ())


def test_classify_direct_cloud_and_seg():
    assert classify_mx_hosts([(1, "aspmx.l.google.com")])[0:2] == ("direct_cloud", "google")
    assert classify_mx_hosts([(10, "acme-com.mail.protection.outlook.com")])[0:2] == ("direct_cloud", "m365")
    assert classify_mx_hosts([(10, "mx1.pphosted.com")])[0:2] == ("seg_protected", "proofpoint")
    assert classify_mx_hosts([(5, "mx.acme-selfhosted.example")])[0:2] == ("custom_mx", "other")


def test_classify_empty_is_unknown():
    assert classify_mx_hosts([]) == ("unknown", "unknown", ())


def _resolver_factory(answers: dict[tuple[str, str], DnsQueryResult]):
    async def _resolver(qname: str, qtype: str, timeout: float) -> DnsQueryResult:
        return answers.get((qname, qtype), DnsQueryResult(status="nodata", authoritative=True, rcode=0))

    return _resolver


def test_resolve_null_mx_from_nxdomain():
    resolver = _resolver_factory(
        {("gone.example", "MX"): DnsQueryResult(status="nxdomain", rcode=3, authoritative=True)}
    )
    topo = asyncio.run(resolve_domain_mail_topology("gone.example", cache=None, resolver=resolver))
    assert topo.regime == "null_mx"
    assert topo.has_mx is False
    assert topo.authoritative_null_mx is True


def test_resolve_transient_error_fails_open():
    resolver = _resolver_factory({("flaky.example", "MX"): DnsQueryResult(status="error", error="dns_timeout")})
    topo = asyncio.run(resolve_domain_mail_topology("flaky.example", cache=None, resolver=resolver))
    assert topo.regime == "unknown"
    assert topo.mx_provider == "unknown"
    assert topo.has_mx is None


def test_resolve_null_mx_from_authoritative_empty_a_aaaa():
    resolver = _resolver_factory(
        {
            ("empty.example", "MX"): DnsQueryResult(status="nodata", authoritative=True, rcode=0),
            ("empty.example", "A"): DnsQueryResult(status="nodata", authoritative=True, rcode=0),
            ("empty.example", "AAAA"): DnsQueryResult(status="nodata", authoritative=True, rcode=0),
        }
    )
    topo = asyncio.run(resolve_domain_mail_topology("empty.example", cache=None, resolver=resolver))
    assert topo.regime == "null_mx"
    assert topo.authoritative_null_mx is True


def test_resolve_implicit_mx_when_a_exists():
    resolver = _resolver_factory(
        {
            ("implicit.example", "MX"): DnsQueryResult(status="nodata", authoritative=True, rcode=0),
            ("implicit.example", "A"): DnsQueryResult(status="ok", records=("203.0.113.5",)),
        }
    )
    topo = asyncio.run(resolve_domain_mail_topology("implicit.example", cache=None, resolver=resolver))
    assert topo.regime == "custom_mx"
    assert topo.has_mx is True


def test_resolve_rfc7505_null_mx_record():
    resolver = _resolver_factory(
        {
            ("null.example", "MX"): DnsQueryResult(status="ok", records=((0, "."),), authoritative=True, rcode=0),
        }
    )
    topo = asyncio.run(resolve_domain_mail_topology("null.example", cache=None, resolver=resolver))
    assert topo.regime == "null_mx"
    assert topo.has_mx is False
    assert topo.error == "rfc7505_null_mx"


def test_resolve_spf_and_dmarc_and_split_candidates():
    resolver = _resolver_factory(
        {
            ("split.example", "MX"): DnsQueryResult(
                status="ok", records=((10, "mx.pphosted.com"),), authoritative=True
            ),
            ("split.example", "TXT"): DnsQueryResult(status="ok", records=("v=spf1 include:mail.split.example ~all",)),
            ("_dmarc.split.example", "TXT"): DnsQueryResult(
                status="ok", records=("v=DMARC1; rua=mailto:dmarc@split-mail.example; p=none",)
            ),
        }
    )
    topo = asyncio.run(resolve_domain_mail_topology("split.example", cache=None, resolver=resolver))
    assert topo.regime == "seg_protected"
    assert topo.spf_records == ("v=spf1 include:mail.split.example ~all",)
    assert topo.dmarc_records
    assert "split-mail.example" in topo.candidate_split_mail_domains


def test_cache_never_stores_unknown():
    cache = MailTopologyCache()
    resolver = _resolver_factory({("flaky.example", "MX"): DnsQueryResult(status="error", error="dns_timeout")})
    asyncio.run(resolve_domain_mail_topology("flaky.example", cache=cache, resolver=resolver))
    assert len(cache) == 0
    assert cache.get("flaky.example") is None


def test_cache_stores_positive_and_negative():
    cache = MailTopologyCache()
    resolver = _resolver_factory(
        {("acme.example", "MX"): DnsQueryResult(status="ok", records=((1, "aspmx.l.google.com"),))}
    )
    topo = asyncio.run(resolve_domain_mail_topology("acme.example", cache=cache, resolver=resolver))
    assert topo.from_cache is False
    again = asyncio.run(resolve_domain_mail_topology("acme.example", cache=cache, resolver=resolver))
    assert again.from_cache is True
    assert again.regime == "direct_cloud"


def test_soa_rname_escaped_dot():
    assert _soa_rname_to_email(r"first\.last.corp.example") == "first.last@corp.example"
    assert _soa_rname_to_email("hostmaster@acme.example") == "hostmaster@acme.example"


@pytest.mark.parametrize("bad", ["", "not a domain", "localhost"])
def test_invalid_domain_fails_open(bad):
    topo = asyncio.run(resolve_domain_mail_topology(bad, cache=None))
    assert topo.regime == "unknown"
    assert topo.has_mx is None
