"""Helpers that build signed zones, settings, and registry apps."""

from __future__ import annotations

import time

import dns.dnssec
import dns.name
import dns.rdataclass
import dns.rdata
import dns.rdatatype
import dns.rrset
from cryptography.hazmat.primitives.asymmetric import ec

from registry.app import create_app
from registry.config import ParentZone, Settings, VettedProvider
from registry.doh import DohAnswer, DohClient
from registry.parent import MemoryParent
from registry.pow import grind_pow
from registry.store import Store
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from pathlib import Path

PARENT = "isthisyou.me"
NS_A = ["ns1.host-a.example", "ns2.host-a.example"]
NS_B = ["ns1.host-b.example", "ns2.host-b.example"]
SECRET = b"0123456789abcdef0123456789abcdef"


def wire(name: str) -> str:
    return name if name.endswith(".") else name + "."


def generate_ksk(algorithm: int = 13):
    if algorithm == 13:
        private = ec.generate_private_key(ec.SECP256R1())
        alg = dns.dnssec.ECDSAP256SHA256
    elif algorithm == 14:
        private = ec.generate_private_key(ec.SECP384R1())
        alg = dns.dnssec.ECDSAP384SHA384
    else:
        raise ValueError("algorithm must be 13 or 14")
    dnskey = dns.dnssec.make_dnskey(private.public_key(), alg, flags=257)
    return private, dnskey


def dnskey_text(dnskey) -> str:
    return dnskey.to_text()


def _strip_sig(text: str) -> str:
    parts = text.split()
    if len(parts) >= 8:
        parts[7] = parts[7].rstrip(".")
    return " ".join(parts)


def _rr(name, rdtype, ttl, *texts):
    owner = dns.name.from_text(wire(name))
    rdatas = [
        dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.from_text(rdtype), text, origin=None) for text in texts
    ]
    return dns.rrset.from_rdata(owner, ttl, *rdatas)


def sign_rrset(rrset, private, dnskey, signer, inception, expiration):
    return dns.dnssec.sign(rrset, private, signer=signer, dnskey=dnskey, inception=inception, expiration=expiration)


def signed_zone(
    domain: str,
    keys: list[tuple[object, object]],
    *,
    ns: list[str] | None = None,
    serial: int | None = None,
    inception: int | None = None,
    expiration: int | None = None,
    extra_rrsets: list[dict] | None = None,
    omit_dnskey_signer: int | None = None,
) -> dict:
    ns = ns or NS_A
    now = int(time.time())
    serial = now if serial is None else serial
    inception = now - 60 if inception is None else inception
    expiration = now + 86400 * 30 if expiration is None else expiration
    origin = dns.name.from_text(wire(domain))
    soa_text = f"{wire(ns[0])} hostmaster.{wire(domain)} {serial} 3600 600 864000 300"
    soa = _rr(domain, "SOA", 300, soa_text)
    ns_rr = _rr(domain, "NS", 3600, *[wire(item) for item in ns])
    dnskey_rr = dns.rrset.from_rdata(origin, 3600, *[item[1] for item in keys])
    rrsets = [
        {
            "kind": "dns#resourceRecordSet",
            "name": domain,
            "type": "SOA",
            "ttl": 300,
            "rrdatas": [f"{ns[0]} hostmaster.{domain} {serial} 3600 600 864000 300"],
        },
        {
            "kind": "dns#resourceRecordSet",
            "name": domain,
            "type": "NS",
            "ttl": 3600,
            "rrdatas": list(ns),
        },
        {
            "kind": "dns#resourceRecordSet",
            "name": domain,
            "type": "DNSKEY",
            "ttl": 3600,
            "rrdatas": [dnskey_text(item[1]) for item in keys],
        },
    ]

    signatures = []
    signer_key = keys[0]
    for rrset, _ttl in ((soa, 300), (ns_rr, 3600)):
        sig = sign_rrset(rrset, signer_key[0], signer_key[1], origin, inception, expiration)
        signatures.append(_strip_sig(sig.to_text(origin=origin, relativize=False)))
    dnskey_sigs = []
    for index, (private, dnskey) in enumerate(keys):
        if omit_dnskey_signer is not None and index == omit_dnskey_signer:
            continue
        sig = sign_rrset(dnskey_rr, private, dnskey, origin, inception, expiration)
        dnskey_sigs.append(_strip_sig(sig.to_text(origin=origin, relativize=False)))
    rrsets.append({
        "kind": "dns#resourceRecordSet",
        "name": domain,
        "type": "RRSIG",
        "ttl": 300,
        "rrdatas": signatures + dnskey_sigs,
    })
    if extra_rrsets:
        rrsets.extend(extra_rrsets)
    return {"kind": "dnsauth#signedZone", "apex": domain, "rrsets": rrsets}


def make_settings(tmp: Path, **overrides) -> Settings:
    parent = ParentZone(
        name=PARENT,
        parent_ns=("ns1.isthisyou.me", "ns2.isthisyou.me"),
        server="127.0.0.1",
        port=53,
    )
    settings = Settings(
        parent_zones=(parent, ),
        vetted_providers=(
            VettedProvider("host-a", "Host A", tuple(NS_A), "https://upload.host-a.example/api/v1/zones"),
            VettedProvider("host-b", "Host B", tuple(NS_B), "https://upload.host-b.example/api/v1/zones"),
        ),
        pow_hmac_secret_file=tmp / "pow.key",
        pow_difficulty=8,
        pow_ttl_seconds=120,
        recover_challenge_ttl_seconds=300,
        lease_days=365,
        renew_cooldown_days=7,
        quarantine_days=0,
        reserved_names=("www", "mail", "ns1", "ns2", "api", "admin"),
        resolver_base_url="http://127.0.0.1:9/",
        trusted_proxies=(),
        log_level="info",
        db_path=tmp / "registry.db",
        data_dir=tmp,
    )
    for key, value in overrides.items():
        setattr(settings, key, value)
    return settings


class FakeLookup(DohClient):

    def __init__(self) -> None:
        self.dnskey = []
        self.dnskey_sigs = []
        self.soa = []
        self.soa_sigs = []
        self.fail = False

    def query(self, name: str, rdtype: str, servers: list[str]) -> DohAnswer:
        if self.fail:
            from registry.errors import upstream_dns_unavailable
            raise upstream_dns_unavailable("authoritative nameserver could not be reached")
        if rdtype == "DNSKEY":
            records = [(name, "DNSKEY", 3600, text) for text in self.dnskey]
            return DohAnswer(status=0, records=records, signatures=list(self.dnskey_sigs))
        records = [(name, "SOA", 300, text) for text in self.soa]
        return DohAnswer(status=0, records=records, signatures=list(self.soa_sigs))


def make_app(tmp: Path, lookup=None, **overrides):
    settings = make_settings(tmp, **overrides)
    store = Store(settings.db_path)
    parent = MemoryParent(settings.parent_zones[0])
    app = create_app(
        settings=settings,
        store=store,
        parents={PARENT: parent},
        secret=SECRET,
        lookup=lookup or FakeLookup(),
    )
    app.config["store"] = store
    app.config["parent"] = parent
    app.config["settings_obj"] = settings
    return app


def register_domain(client, domain: str, keys, ns=None, serial=None):
    challenge = client.post("/v1/challenge", json={"domain": domain}).get_json()
    counter = grind_pow(challenge["request_id"], domain, challenge["difficulty"])
    zone = signed_zone(domain, keys, ns=ns, serial=serial)
    response = client.post(
        "/v1/register",
        json={
            "domain": domain,
            "pow": {
                "request_id": challenge["request_id"],
                "counter": counter,
                "token": challenge["token"],
            },
            "zone": zone,
        },
    )
    return response, zone, challenge
