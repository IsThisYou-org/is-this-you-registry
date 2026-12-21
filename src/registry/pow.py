"""Proof-of-Work challenges and HMAC tokens."""

from __future__ import annotations

import hashlib
import hmac
import os
import time
from dataclasses import dataclass

from registry.errors import pow_invalid, pow_replayed, recovery_challenge_invalid, recovery_challenge_replayed

CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"


def new_request_id() -> str:
    """Return a 26-character Crockford identifier."""

    raw = int(time.time() * 1000).to_bytes(6, "big") + os.urandom(10)
    value = int.from_bytes(raw, "big")
    chars = []
    for _ in range(26):
        chars.append(CROCKFORD[value & 31])
        value >>= 5
    return "".join(reversed(chars))


def leading_zero_bits(digest: bytes) -> int:
    bits = 0
    for byte in digest:
        if byte == 0:
            bits += 8
            continue
        for shift in range(7, -1, -1):
            if byte & (1 << shift):
                return bits
            bits += 1
        return bits
    return bits


def pow_digest(request_id: str, domain: str, counter: str) -> bytes:
    payload = f"{request_id}:{domain}:{counter}".encode("ascii")
    return hashlib.sha256(payload).digest()


def pow_meets(request_id: str, domain: str, counter: str, difficulty: int) -> bool:
    if not isinstance(counter, str) or not counter or len(counter.encode("utf-8")) > 64:
        return False
    try:
        counter.encode("ascii")
    except UnicodeEncodeError:
        return False
    return leading_zero_bits(pow_digest(request_id, domain, counter)) >= difficulty


def grind_pow(request_id: str, domain: str, difficulty: int) -> str:
    """Find a decimal counter that meets ``difficulty``. Used by tests and tools."""

    counter = 0
    while True:
        text = str(counter)
        if pow_meets(request_id, domain, text, difficulty):
            return text
        counter += 1


def _mac(secret: bytes, payload: str) -> str:
    return hmac.new(secret, payload.encode("ascii"), hashlib.sha256).hexdigest()


def issue_pow_token(secret: bytes, request_id: str, expires_at: int, difficulty: int) -> str:
    payload = f"v1.{request_id}.{int(expires_at)}.{int(difficulty)}"
    return f"{payload}.{_mac(secret, payload)}"


def issue_recover_token(secret: bytes, request_id: str, expires_at: int) -> str:
    payload = f"v1.recover.{request_id}.{int(expires_at)}"
    return f"{payload}.{_mac(secret, payload)}"


@dataclass(frozen=True)
class PowToken:
    request_id: str
    expires_at: int
    difficulty: int


@dataclass(frozen=True)
class RecoverToken:
    request_id: str
    expires_at: int


def parse_pow_token(secret: bytes, token: object) -> PowToken:
    if not isinstance(token, str):
        raise pow_invalid("Proof-of-Work token is missing or invalid")
    parts = token.split(".")
    if len(parts) != 5 or parts[0] != "v1":
        raise pow_invalid("Proof-of-Work token is missing or invalid")
    request_id, expires_text, difficulty_text, mac = parts[1], parts[2], parts[3], parts[4]
    payload = f"v1.{request_id}.{expires_text}.{difficulty_text}"
    if not hmac.compare_digest(_mac(secret, payload), mac):
        raise pow_invalid("Proof-of-Work token is missing or invalid")
    try:
        expires_at = int(expires_text)
        difficulty = int(difficulty_text)
    except ValueError as exc:
        raise pow_invalid("Proof-of-Work token is missing or invalid") from exc
    return PowToken(request_id=request_id, expires_at=expires_at, difficulty=difficulty)


def parse_recover_token(secret: bytes, token: object) -> RecoverToken:
    if not isinstance(token, str):
        raise recovery_challenge_invalid("Recovery challenge token is missing or invalid")
    parts = token.split(".")
    if len(parts) != 5 or parts[0] != "v1" or parts[1] != "recover":
        raise recovery_challenge_invalid("Recovery challenge token is missing or invalid")
    request_id, expires_text, mac = parts[2], parts[3], parts[4]
    payload = f"v1.recover.{request_id}.{expires_text}"
    if not hmac.compare_digest(_mac(secret, payload), mac):
        raise recovery_challenge_invalid("Recovery challenge token is missing or invalid")
    try:
        expires_at = int(expires_text)
    except ValueError as exc:
        raise recovery_challenge_invalid("Recovery challenge token is missing or invalid") from exc
    return RecoverToken(request_id=request_id, expires_at=expires_at)


def verify_pow(
    *,
    secret: bytes,
    domain: str,
    request_id: object,
    counter: object,
    token: object,
    now: int,
    spent: bool,
) -> PowToken:
    parsed = parse_pow_token(secret, token)
    if not isinstance(request_id, str) or request_id != parsed.request_id:
        raise pow_invalid("Proof-of-Work request id does not match the token")
    if parsed.expires_at < now:
        raise pow_invalid("Proof-of-Work challenge has expired")
    if spent:
        raise pow_replayed("Proof-of-Work request id has already been used")
    if not isinstance(counter, str) or not pow_meets(parsed.request_id, domain, counter, parsed.difficulty):
        raise pow_invalid("Proof-of-Work hash does not meet the required difficulty")
    return parsed


def verify_recover_token(
    *,
    secret: bytes,
    request_id: object,
    token: object,
    now: int,
    spent: bool,
) -> RecoverToken:
    parsed = parse_recover_token(secret, token)
    if not isinstance(request_id, str) or request_id != parsed.request_id:
        raise recovery_challenge_invalid("Recovery challenge request id does not match the token")
    if parsed.expires_at < now:
        raise recovery_challenge_invalid("Recovery challenge has expired")
    if spent:
        raise recovery_challenge_replayed("Recovery challenge request id has already been used")
    return parsed
