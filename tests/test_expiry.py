"""Expiry sweeper and optional quarantine."""

import time

from registry.sweeper import sweep_once
from tests.support import generate_ksk, register_domain


def test_expiry_releases_name(client, app):
    keys = [generate_ksk()]
    response, _zone, _challenge = register_domain(client, "alice.isthisyou.me", keys)
    assert response.status_code == 200
    store = app.config["store"]
    row = store.get_domain("alice.isthisyou.me")
    row.expires_at = int(time.time()) - 1
    store.update_domain(row)
    settings = app.config["settings_obj"]
    result = sweep_once(settings, store, {"isthisyou.me": app.config["parent"]})
    assert result["expired"] == 1
    assert store.get_domain("alice.isthisyou.me") is None
    assert "alice.isthisyou.me" not in app.config["parent"].records
    check = client.get("/v1/check?domain=alice.isthisyou.me").get_json()
    assert check["available"] is True


def test_quarantine(tmp_path):
    from tests.support import make_app

    app = make_app(tmp_path, quarantine_days=30)
    client = app.test_client()
    keys = [generate_ksk()]
    register_domain(client, "bob.isthisyou.me", keys)
    store = app.config["store"]
    row = store.get_domain("bob.isthisyou.me")
    row.expires_at = int(time.time()) - 1
    store.update_domain(row)
    sweep_once(app.config["settings_obj"], store, {"isthisyou.me": app.config["parent"]})
    held = store.get_domain("bob.isthisyou.me")
    assert held is not None
    assert held.status == "quarantined"
    check = client.get("/v1/check?domain=bob.isthisyou.me").get_json()
    assert check["reason"] == "quarantined"
    held.quarantine_until = int(time.time()) - 1
    store.update_domain(held)
    sweep_once(app.config["settings_obj"], store, {"isthisyou.me": app.config["parent"]})
    assert store.get_domain("bob.isthisyou.me") is None
