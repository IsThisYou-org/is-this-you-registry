"""Proof-of-Work hashing, tokens, and replay."""

from registry.pow import grind_pow, issue_pow_token, leading_zero_bits, parse_pow_token, pow_digest, pow_meets
from tests.support import SECRET


def test_leading_zero_bits():
    assert leading_zero_bits(bytes.fromhex("00" * 32)) == 256
    assert leading_zero_bits(bytes.fromhex("0f" + "ff" * 31)) == 4
    assert leading_zero_bits(bytes.fromhex("80" + "00" * 31)) == 0


def test_pow_round_trip():
    request_id = "01JFM9Q4T8W7X2K5B6C3D4E5F6"
    domain = "alice.isthisyou.me"
    counter = grind_pow(request_id, domain, 8)
    assert pow_meets(request_id, domain, counter, 8)
    digest = pow_digest(request_id, domain, counter)
    assert leading_zero_bits(digest) >= 8


def test_token_hmac():
    token = issue_pow_token(SECRET, "abc", 1797856500, 20)
    parsed = parse_pow_token(SECRET, token)
    assert parsed.request_id == "abc"
    assert parsed.difficulty == 20
    try:
        parse_pow_token(SECRET, token[:-1] + ("0" if token[-1] != "0" else "1"))
        raise AssertionError("tampered token accepted")
    except Exception as exc:
        assert "invalid" in str(exc).lower() or getattr(exc, "error", "") == "pow_invalid"
