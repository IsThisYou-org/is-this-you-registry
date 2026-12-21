"""Lost-phone recovery challenge and DS replacement."""

from registry.recover import sign_recovery_proof
from tests.support import generate_ksk, register_domain, signed_zone


def test_recover_replaces_ds(client, app):
    hardware = generate_ksk()
    standby = generate_ksk()
    response, _zone, _challenge = register_domain(client, "alice.isthisyou.me", [hardware, standby])
    assert response.status_code == 200, response.get_json()
    old_ds = response.get_json()["ds"]

    challenge = client.post("/v1/recover/challenge", json={"domain": "alice.isthisyou.me"})
    assert challenge.status_code == 200, challenge.get_json()
    body = challenge.get_json()
    new_hardware = generate_ksk()
    new_standby = generate_ksk()
    zone = signed_zone("alice.isthisyou.me", [new_hardware, new_standby], serial=response.get_json() and 1999999999)
    proof = sign_recovery_proof(standby[0], body["request_id"], "alice.isthisyou.me", zone)
    recovered = client.post(
        "/v1/recover",
        json={
            "domain": "alice.isthisyou.me",
            "request_id": body["request_id"],
            "token": body["token"],
            "recovery_dnskey": standby[1].to_text(),
            "proof_signature": proof,
            "signed_zone": zone,
        },
    )
    assert recovered.status_code == 200, recovered.get_json()
    new_ds = recovered.get_json()["ds"]
    assert new_ds != old_ds
    assert len(new_ds) == 4
    stored = app.config["store"].get_domain("alice.isthisyou.me")
    assert stored.ds == new_ds
    replay = client.post(
        "/v1/recover",
        json={
            "domain": "alice.isthisyou.me",
            "request_id": body["request_id"],
            "token": body["token"],
            "recovery_dnskey": standby[1].to_text(),
            "proof_signature": proof,
            "signed_zone": zone,
        },
    )
    assert replay.status_code == 409
    assert replay.get_json()["error"] == "recovery_challenge_replayed"


def test_recover_wrong_key(client):
    hardware = generate_ksk()
    standby = generate_ksk()
    register_domain(client, "bob.isthisyou.me", [hardware, standby])
    challenge = client.post("/v1/recover/challenge", json={"domain": "bob.isthisyou.me"}).get_json()
    other = generate_ksk()
    zone = signed_zone("bob.isthisyou.me", [generate_ksk(), generate_ksk()])
    proof = sign_recovery_proof(other[0], challenge["request_id"], "bob.isthisyou.me", zone)
    response = client.post(
        "/v1/recover",
        json={
            "domain": "bob.isthisyou.me",
            "request_id": challenge["request_id"],
            "token": challenge["token"],
            "recovery_dnskey": other[1].to_text(),
            "proof_signature": proof,
            "signed_zone": zone,
        },
    )
    assert response.status_code == 403
    assert response.get_json()["error"] == "recovery_key_mismatch"
