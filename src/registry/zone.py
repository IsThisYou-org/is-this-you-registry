"""Minimal signed-zone validation for registration and recovery."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Any, TYPE_CHECKING

from registry.dnssec import ParsedDnskey, ds_records_for_keys, parse_dnskey, rrset_from_texts, soa_serial, verify_rrsig
from registry.errors import invalid_ns_set, invalid_request, invalid_zone
from registry.names import display_name, hostname_ok, normalise_domain

if TYPE_CHECKING:
    from registry.config import Settings

ALLOWED_TYPES = frozenset({"SOA", "NS", "DNSKEY", "RRSIG"})


@dataclass
class ValidatedZone:
    ns: list[str]
    keys: list[ParsedDnskey]
    ds: list[str]
    soa_serial: int
    canonical: bytes


def canonical_signed_zone(zone: dict[str, Any]) -> bytes:
    """Canonical UTF-8 JSON of a signed zone, keys sorted, no extra space."""

    return json.dumps(zone, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def signed_zone_sha256_hex(zone: dict[str, Any]) -> str:
    return hashlib.sha256(canonical_signed_zone(zone)).hexdigest()


def _require_zone_object(zone: object) -> dict[str, Any]:
    if not isinstance(zone, dict):
        raise invalid_zone("zone must be an object")
    if zone.get("kind") != "dnsauth#signedZone":
        raise invalid_zone("zone.kind must be dnsauth#signedZone")
    return zone


def validate_minimal_zone(settings: Settings,
                          domain: str,
                          zone_obj: object,
                          *,
                          now: int | None = None) -> ValidatedZone:
    """Validate a minimal signed zone in the register/recover order from step 5."""

    zone = _require_zone_object(zone_obj)
    apex_raw = zone.get("apex")
    if not isinstance(apex_raw, str):
        raise invalid_zone("zone.apex is required")
    try:
        apex = normalise_domain(apex_raw, what="zone.apex")
    except Exception as exc:
        raise invalid_zone("zone.apex does not match domain") from exc
    if apex != domain:
        raise invalid_zone("zone.apex does not match domain")
    rrsets = zone.get("rrsets")
    if not isinstance(rrsets, list) or not rrsets:
        raise invalid_zone("zone.rrsets must be a non-empty list")

    grouped: dict[str, dict[str, Any]] = {}
    signatures: dict[str, list[str]] = {"SOA": [], "NS": [], "DNSKEY": []}
    for item in rrsets:
        if not isinstance(item, dict):
            raise invalid_zone("each RRset must be an object")
        rdtype = str(item.get("type", "")).upper()
        name_raw = item.get("name")
        if not isinstance(name_raw, str):
            raise invalid_zone("RRset name is required")
        try:
            owner = normalise_domain(name_raw, what="RRset name")
        except Exception as exc:
            raise invalid_zone("RRset owner name is not valid") from exc
        if owner != domain:
            raise invalid_zone("zone may contain only apex records")
        if rdtype not in ALLOWED_TYPES:
            raise invalid_zone("zone may contain only apex SOA, NS, DNSKEY, and RRSIG records")
        rrdatas = item.get("rrdatas")
        if not isinstance(rrdatas, list) or not rrdatas or any(not isinstance(text, str) for text in rrdatas):
            raise invalid_zone("RRset rrdatas must be a non-empty list of strings")
        ttl = item.get("ttl", 300)
        if not isinstance(ttl, int) or ttl < 0:
            raise invalid_zone("RRset ttl must be a non-negative integer")
        if rdtype == "RRSIG":
            for text in rrdatas:
                covered = text.split()[0].upper() if text.split() else ""
                if covered not in signatures:
                    raise invalid_zone("RRSIG covers a record type that is not allowed")
                signatures[covered].append(text)
            continue
        if rdtype in grouped:
            raise invalid_zone(f"zone contains more than one {rdtype} RRset")
        grouped[rdtype] = {"ttl": ttl, "rrdatas": [display_name(text) if rdtype == "NS" else text for text in rrdatas]}

    for required in ("SOA", "NS", "DNSKEY"):
        if required not in grouped:
            raise invalid_zone(f"zone is missing the apex {required} RRset")
        if not signatures[required]:
            raise invalid_zone(f"zone is missing an RRSIG covering {required}")

    ns_names = []
    for text in grouped["NS"]["rrdatas"]:
        try:
            host = normalise_domain(text, what="NS")
        except Exception as exc:
            raise invalid_ns_set("NS records must match 1 or 2 configured hosting providers") from exc
        if not hostname_ok(host):
            raise invalid_ns_set("NS records must match 1 or 2 configured hosting providers")
        ns_names.append(host)
    ns_set = frozenset(ns_names)
    if len(ns_set) != len(ns_names) or ns_set not in settings.provider_unions():
        raise invalid_ns_set("NS records must match 1 or 2 configured hosting providers")

    keys = [parse_dnskey(text, domain) for text in grouped["DNSKEY"]["rrdatas"]]
    if len(keys) not in (1, 2):
        raise invalid_zone("DNSKEY must contain 1 or 2 KSKs")
    tags = [key.key_tag for key in keys]
    if len(set(tags)) != len(tags):
        raise invalid_zone("DNSKEY RRset contains duplicate keys")

    try:
        serial = soa_serial(grouped["SOA"]["rrdatas"][0])
    except Exception as exc:
        raise invalid_zone("SOA rdata is not valid") from exc
    if len(grouped["SOA"]["rrdatas"]) != 1:
        raise invalid_zone("SOA RRset must contain exactly one record")

    dnskey_rrset = rrset_from_texts(domain, "DNSKEY", grouped["DNSKEY"]["ttl"], grouped["DNSKEY"]["rrdatas"])
    soa_rrset = rrset_from_texts(domain, "SOA", grouped["SOA"]["ttl"], grouped["SOA"]["rrdatas"])
    ns_rrset = rrset_from_texts(domain, "NS", grouped["NS"]["ttl"], grouped["NS"]["rrdatas"])
    verify_rrsig(
        owner=domain,
        covered=dnskey_rrset,
        signatures=signatures["DNSKEY"],
        keys=keys,
        required_key_tags=set(tags),
        now=now,
    )
    verify_rrsig(owner=domain, covered=soa_rrset, signatures=signatures["SOA"], keys=keys, now=now)
    verify_rrsig(owner=domain, covered=ns_rrset, signatures=signatures["NS"], keys=keys, now=now)

    return ValidatedZone(
        ns=sorted(ns_set),
        keys=keys,
        ds=ds_records_for_keys(domain, keys),
        soa_serial=serial,
        canonical=canonical_signed_zone(zone),
    )


def require_json_object(payload: object) -> dict[str, Any]:
    if not isinstance(payload, dict):
        raise invalid_request("request body must be a JSON object")
    return payload
