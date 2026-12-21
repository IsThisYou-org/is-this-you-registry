"""Domain normalisation and policy."""

from registry.names import display_name, normalise_domain
from registry.policy import classify_name
from tests.support import make_settings


def test_normalise_strips_dot_and_case():
    assert normalise_domain(" Alice.IsThisYou.ME. ") == "alice.isthisyou.me"
    assert display_name("alice.isthisyou.me.") == "alice.isthisyou.me"


def test_idna():
    assert normalise_domain("bücher.isthisyou.me") == "xn--bcher-kva.isthisyou.me"


def test_policy(tmp_path):
    settings = make_settings(tmp_path)
    domain, parent, reason = classify_name(settings, "alice.isthisyou.me")
    assert domain == "alice.isthisyou.me"
    assert parent == "isthisyou.me"
    assert reason is None
    assert classify_name(settings, "a.b.isthisyou.me")[2] == "invalid_name"
    assert classify_name(settings, "www.isthisyou.me")[2] == "reserved"
    assert classify_name(settings, "isthisyou.me")[2] == "invalid_name"
