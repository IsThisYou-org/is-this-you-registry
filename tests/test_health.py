"""Health and public config."""


def test_health(client):
    response = client.get("/health")
    assert response.status_code == 200
    assert response.get_json()["status"] == "ok"


def test_config(client):
    body = client.get("/v1/config").get_json()
    assert body["lease_days"] == 365
    assert body["parent_zones"][0]["name"] == "isthisyou.me"
    assert body["vetted_providers"][0]["id"] == "host-a"
