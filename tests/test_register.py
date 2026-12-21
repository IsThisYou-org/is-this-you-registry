"""Registration, validation order, two KSKs, and parent publication."""

from registry.pow import grind_pow
from tests.support import NS_A, NS_B, generate_ksk, register_domain, signed_zone


def test_register_one_ksk(client, app):
    keys = [generate_ksk(13)]
    response, _zone, _challenge = register_domain(client, "alice.isthisyou.me", keys)
    assert response.status_code == 200, response.get_json()
    body = response.get_json()
    assert body["domain"] == "alice.isthisyou.me"
    assert body["parent"] == "isthisyou.me"
    assert len(body["ds"]) == 2
    assert body["ds"][0].split()[2] == "2"
    assert body["ds"][1].split()[2] == "4"
    assert "." not in body["domain"][-1]
    assert app.config["parent"].records["alice.isthisyou.me"][1] == body["ds"]


def test_register_two_ksks(client):
    keys = [generate_ksk(13), generate_ksk(13)]
    response, _zone, _challenge = register_domain(client, "bob.isthisyou.me", keys)
    assert response.status_code == 200, response.get_json()
    assert len(response.get_json()["ds"]) == 4


def test_two_providers(client):
    keys = [generate_ksk()]
    response, _zone, _challenge = register_domain(client, "carol.isthisyou.me", keys, ns=NS_A + NS_B)
    assert response.status_code == 200, response.get_json()


def test_pow_before_zone(client):
    response = client.post(
        "/v1/register",
        json={
            "domain": "alice.isthisyou.me",
            "pow": {
                "request_id": "nope",
                "counter": "1",
                "token": "bad"
            },
            "zone": {
                "kind": "nope"
            },
        },
    )
    assert response.status_code == 400
    assert response.get_json()["error"] == "pow_invalid"


def test_invalid_ns(client):
    keys = [generate_ksk()]
    challenge = client.post("/v1/challenge", json={"domain": "dave.isthisyou.me"}).get_json()
    counter = grind_pow(challenge["request_id"], "dave.isthisyou.me", challenge["difficulty"])
    zone = signed_zone("dave.isthisyou.me", keys, ns=["ns1.evil.example"])
    response = client.post(
        "/v1/register",
        json={
            "domain": "dave.isthisyou.me",
            "pow": {
                "request_id": challenge["request_id"],
                "counter": counter,
                "token": challenge["token"]
            },
            "zone": zone,
        },
    )
    assert response.status_code == 400
    assert response.get_json()["error"] == "invalid_ns_set"


def test_replay(client):
    keys = [generate_ksk()]
    challenge = client.post("/v1/challenge", json={"domain": "erin.isthisyou.me"}).get_json()
    counter = grind_pow(challenge["request_id"], "erin.isthisyou.me", challenge["difficulty"])
    zone = signed_zone("erin.isthisyou.me", keys)
    payload = {
        "domain": "erin.isthisyou.me",
        "pow": {
            "request_id": challenge["request_id"],
            "counter": counter,
            "token": challenge["token"]
        },
        "zone": zone,
    }
    first = client.post("/v1/register", json=payload)
    assert first.status_code == 200, first.get_json()
    second = client.post("/v1/register", json=payload)
    assert second.status_code == 409
    assert second.get_json()["error"] in {"pow_replayed", "domain_unavailable"}


def test_missing_second_ksk_signature(client):
    keys = [generate_ksk(), generate_ksk()]
    challenge = client.post("/v1/challenge", json={"domain": "frank.isthisyou.me"}).get_json()
    counter = grind_pow(challenge["request_id"], "frank.isthisyou.me", challenge["difficulty"])
    zone = signed_zone("frank.isthisyou.me", keys, omit_dnskey_signer=1)
    response = client.post(
        "/v1/register",
        json={
            "domain": "frank.isthisyou.me",
            "pow": {
                "request_id": challenge["request_id"],
                "counter": counter,
                "token": challenge["token"]
            },
            "zone": zone,
        },
    )
    assert response.status_code == 400
    assert response.get_json()["error"] == "invalid_signature"


def test_parent_failure_rolls_back(client, app):
    app.config["parent"].fail_next = True
    keys = [generate_ksk()]
    response, _zone, _challenge = register_domain(client, "gina.isthisyou.me", keys)
    assert response.status_code == 503
    assert response.get_json()["error"] == "parent_update_failed"
    assert app.config["store"].get_domain("gina.isthisyou.me") is None
