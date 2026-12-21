"""GET /v1/check availability reasons."""

from tests.support import generate_ksk, register_domain


def test_check_available(client):
    response = client.get("/v1/check?domain=alice.isthisyou.me")
    assert response.status_code == 200
    body = response.get_json()
    assert body["available"] is True
    assert body["reason"] is None
    assert body["domain"] == "alice.isthisyou.me"


def test_check_reserved_and_invalid(client):
    reserved = client.get("/v1/check?domain=www.isthisyou.me").get_json()
    assert reserved["available"] is False
    assert reserved["reason"] == "reserved"
    invalid = client.get("/v1/check?domain=a.b.isthisyou.me").get_json()
    assert invalid["reason"] == "invalid_name"


def test_check_registered(client):
    keys = [generate_ksk()]
    response, _zone, _challenge = register_domain(client, "alice.isthisyou.me", keys)
    assert response.status_code == 200, response.get_json()
    body = client.get("/v1/check?domain=alice.isthisyou.me").get_json()
    assert body["available"] is False
    assert body["reason"] == "registered"
