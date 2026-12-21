"""Renewal, cooldown, and RFC 1982 serial advance."""

import time

from tests.support import FakeLookup, generate_ksk, make_app, register_domain, signed_zone


def _publish_live(lookup: FakeLookup, domain: str, keys, serial: int):
    zone = signed_zone(domain, keys, serial=serial)
    dnskey = []
    soa = []
    rrsig_dnskey = []
    rrsig_soa = []
    for rrset in zone["rrsets"]:
        if rrset["type"] == "DNSKEY":
            dnskey = rrset["rrdatas"]
        elif rrset["type"] == "SOA":
            soa = [text.replace("hostmaster." + domain, "hostmaster." + domain) for text in rrset["rrdatas"]]
            # Fake lookup returns presentation text; keep without trailing dots.
            soa = rrset["rrdatas"]
        elif rrset["type"] == "RRSIG":
            for text in rrset["rrdatas"]:
                if text.startswith("SOA "):
                    rrsig_soa.append(text)
                elif text.startswith("DNSKEY "):
                    rrsig_dnskey.append(text)
    lookup.dnskey = dnskey
    lookup.dnskey_sigs = rrsig_dnskey
    lookup.soa = soa
    lookup.soa_sigs = rrsig_soa


def test_renew_and_cooldown(tmp_path):
    lookup = FakeLookup()
    app = make_app(tmp_path, lookup=lookup)
    client = app.test_client()
    keys = [generate_ksk()]
    serial = int(time.time())
    response, _zone, _challenge = register_domain(client, "alice.isthisyou.me", keys, serial=serial)
    assert response.status_code == 200, response.get_json()
    _publish_live(lookup, "alice.isthisyou.me", keys, serial + 10)
    renewed = client.post("/v1/renew", json={"domain": "alice.isthisyou.me"})
    assert renewed.status_code == 200, renewed.get_json()
    body = renewed.get_json()
    assert body["renewed"] is True
    assert body["soa_serial"] == serial + 10
    again = client.post("/v1/renew", json={"domain": "alice.isthisyou.me"}).get_json()
    assert again["renewed"] is False
    assert again["soa_serial"] == serial + 10


def test_serial_not_advanced(tmp_path):
    lookup = FakeLookup()
    app = make_app(tmp_path, lookup=lookup)
    client = app.test_client()
    keys = [generate_ksk()]
    serial = int(time.time())
    register_domain(client, "bob.isthisyou.me", keys, serial=serial)
    _publish_live(lookup, "bob.isthisyou.me", keys, serial)
    response = client.post("/v1/renew", json={"domain": "bob.isthisyou.me"})
    assert response.status_code == 409
    assert response.get_json()["error"] == "serial_not_advanced"


def test_unknown_domain(client):
    response = client.post("/v1/renew", json={"domain": "missing.isthisyou.me"})
    assert response.status_code == 404
    assert response.get_json()["error"] == "domain_not_found"
