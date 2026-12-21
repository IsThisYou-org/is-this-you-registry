"""DNSSEC helpers: DNSKEY parsing, DS derivation, and RRSIG verification."""

from __future__ import annotations

import base64
from dataclasses import dataclass

import dns.dnssec
import dns.name
import dns.rdata
import dns.rdataclass
import dns.rdatatype
import dns.rrset

from registry.errors import invalid_signature, unsupported_algorithm
from registry.names import display_name, wire_name

ALLOWED_ALGORITHMS = frozenset({13, 14})
DS_DIGESTS = (("SHA256", 2), ("SHA384", 4))


@dataclass(frozen=True)
class ParsedDnskey:
    flags: int
    protocol: int
    algorithm: int
    key_b64: str
    text: str
    rdata: dns.rdata.Rdata
    key_tag: int


def parse_dnskey(text: str, origin: str) -> ParsedDnskey:
    """Parse DNSKEY rdata presentation text."""

    try:
        rdata = dns.rdata.from_text(dns.rdataclass.IN,
                                    dns.rdatatype.DNSKEY,
                                    text,
                                    origin=dns.name.from_text(wire_name(origin)))
    except Exception as exc:
        raise unsupported_algorithm("DNSKEY rdata is not valid") from exc
    flags = int(rdata.flags)
    protocol = int(rdata.protocol)
    algorithm = int(rdata.algorithm)
    if flags != 257 or protocol != 3 or algorithm not in ALLOWED_ALGORITHMS:
        raise unsupported_algorithm("DNSKEY must be a SEP/KSK with flags 257, protocol 3, and algorithm 13 or 14")
    key_tag = dns.dnssec.key_id(rdata)
    normalised = f"{flags} {protocol} {algorithm} {base64.b64encode(rdata.key).decode('ascii')}"
    return ParsedDnskey(
        flags=flags,
        protocol=protocol,
        algorithm=algorithm,
        key_b64=base64.b64encode(rdata.key).decode("ascii"),
        text=normalised,
        rdata=rdata,
        key_tag=key_tag,
    )


def ds_records_for_keys(domain: str, keys: list[ParsedDnskey]) -> list[str]:
    """Derive SHA-256 then SHA-384 DS records for each KSK."""

    owner = dns.name.from_text(wire_name(domain))
    records = []
    for key in keys:
        for digest_name, digest_type in DS_DIGESTS:
            ds = dns.dnssec.make_ds(owner, key.rdata, digest_name)
            digest_hex = ds.digest.hex().upper()
            records.append(f"{key.key_tag} {key.algorithm} {digest_type} {digest_hex}")
    return records


def ds_matches_key(domain: str, key: ParsedDnskey, stored_ds: list[str]) -> bool:
    """True when SHA-256 or SHA-384 DS of ``key`` matches a stored DS."""

    owner = dns.name.from_text(wire_name(domain))
    stored = {_normalise_ds(item) for item in stored_ds}
    for digest_name, _digest_type in DS_DIGESTS:
        ds = dns.dnssec.make_ds(owner, key.rdata, digest_name)
        text = f"{key.key_tag} {key.algorithm} {ds.digest_type} {ds.digest.hex().upper()}"
        if _normalise_ds(text) in stored:
            return True
    return False


def _normalise_ds(text: str) -> str:
    parts = text.split()
    if len(parts) < 4:
        return text.strip().upper()
    digest = "".join(parts[3:]).replace(" ", "").upper()
    return f"{int(parts[0])} {int(parts[1])} {int(parts[2])} {digest}"


def _absolute_rdata(rdtype: str, text: str) -> str:
    """Add the root label to names inside rdata for wire parsing only."""

    parts = text.split()
    kind = rdtype.upper()
    if kind == "NS" and parts:
        return wire_name(parts[0])
    if kind == "SOA" and len(parts) >= 2:
        parts[0] = wire_name(parts[0])
        parts[1] = wire_name(parts[1])
        return " ".join(parts)
    if kind == "RRSIG" and len(parts) >= 8:
        # type alg labels ttl inception expiration tag signer signature
        parts[7] = wire_name(parts[7])
        return " ".join(parts)
    return text


def rrset_from_texts(name: str, rdtype: str, ttl: int, rrdatas: list[str]) -> dns.rrset.RRset:
    origin = dns.name.from_text(wire_name(name))
    rdatas = [
        dns.rdata.from_text(
            dns.rdataclass.IN,
            dns.rdatatype.from_text(rdtype),
            _absolute_rdata(rdtype, item),
            origin=None,
        ) for item in rrdatas
    ]
    return dns.rrset.from_rdata(origin, ttl, *rdatas)


def verify_rrsig(
    *,
    owner: str,
    covered: dns.rrset.RRset,
    signatures: list[str],
    keys: list[ParsedDnskey],
    required_key_tags: set[int] | None = None,
    now: int | None = None,
) -> None:
    """Verify RRSIGs covering ``covered``.

    When ``required_key_tags`` is set, every listed key tag must have a
    valid signature. Otherwise at least one signature from ``keys`` must
    verify.
    """

    origin = dns.name.from_text(wire_name(owner))
    dnskey_rrset = dns.rrset.from_rdata(origin, 3600, *[key.rdata for key in keys])
    keys_by_tag = {key.key_tag: key for key in keys}
    valid_tags: set[int] = set()
    last_error = "RRSIG verification failed"
    for sig_text in signatures:
        try:
            sig = dns.rdata.from_text(
                dns.rdataclass.IN,
                dns.rdatatype.RRSIG,
                _absolute_rdata("RRSIG", sig_text),
                origin=None,
            )
        except Exception:
            last_error = "RRSIG rdata is not valid"
            continue
        if int(sig.type_covered) != int(covered.rdtype):
            continue
        if display_name(sig.signer.to_text()) != display_name(owner):
            last_error = "RRSIG signer name does not match the domain"
            continue
        key = keys_by_tag.get(int(sig.key_tag))
        if key is None:
            continue
        try:
            dns.dnssec.validate_rrsig(covered, sig, {origin: dnskey_rrset}, now=now)
        except Exception as exc:
            last_error = f"RRSIG verification failed: {exc}"
            continue
        valid_tags.add(int(sig.key_tag))
    if required_key_tags is not None:
        missing = required_key_tags - valid_tags
        if missing:
            raise invalid_signature("every KSK must sign the DNSKEY RRset")
        return
    if not valid_tags:
        raise invalid_signature(last_error)


def soa_serial(soa_text: str) -> int:
    parts = soa_text.split()
    if len(parts) < 3:
        raise ValueError("SOA rdata is incomplete")
    serial = int(parts[2])
    if serial < 0 or serial > 0xFFFFFFFF:
        raise ValueError("SOA serial is out of range")
    return serial
