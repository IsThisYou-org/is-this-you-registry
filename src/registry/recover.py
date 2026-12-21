"""Recovery proof payload and ECDSA verification."""

from __future__ import annotations

import base64

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils

from registry.errors import invalid_signature
from registry.zone import signed_zone_sha256_hex
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from registry.dnssec import ParsedDnskey


def recover_payload(request_id: str, domain: str, zone: dict) -> bytes:
    digest = signed_zone_sha256_hex(zone)
    text = f"ity-recover-v1\n{request_id}\n{domain}\n{digest}"
    return text.encode("utf-8")


def verify_recovery_proof(key: ParsedDnskey, signature_b64: object, payload: bytes) -> None:
    if not isinstance(signature_b64, str) or not signature_b64:
        raise invalid_signature("proof_signature is missing")
    try:
        signature = base64.b64decode(signature_b64, validate=True)
    except Exception as exc:
        raise invalid_signature("proof_signature is not valid base64") from exc
    public = _public_key(key)
    try:
        if len(signature) == 64 and key.algorithm == 13:
            r = int.from_bytes(signature[:32], "big")
            s = int.from_bytes(signature[32:], "big")
            der = utils.encode_dss_signature(r, s)
            public.verify(der, payload, ec.ECDSA(hashes.SHA256()))
            return
        if len(signature) == 96 and key.algorithm == 14:
            r = int.from_bytes(signature[:48], "big")
            s = int.from_bytes(signature[48:], "big")
            der = utils.encode_dss_signature(r, s)
            public.verify(der, payload, ec.ECDSA(hashes.SHA384()))
            return
        # DER fallback
        hash_alg = hashes.SHA256() if key.algorithm == 13 else hashes.SHA384()
        public.verify(signature, payload, ec.ECDSA(hash_alg))
    except InvalidSignature as exc:
        raise invalid_signature("proof_signature verification failed") from exc
    except Exception as exc:
        raise invalid_signature("proof_signature verification failed") from exc


def _public_key(key: ParsedDnskey):
    raw = key.rdata.key
    if key.algorithm == 13:
        if len(raw) != 64:
            raise invalid_signature("recovery DNSKEY is not a valid P-256 key")
        x = int.from_bytes(raw[:32], "big")
        y = int.from_bytes(raw[32:], "big")
        return ec.EllipticCurvePublicNumbers(x, y, ec.SECP256R1()).public_key()
    if len(raw) != 96:
        raise invalid_signature("recovery DNSKEY is not a valid P-384 key")
    x = int.from_bytes(raw[:48], "big")
    y = int.from_bytes(raw[48:], "big")
    return ec.EllipticCurvePublicNumbers(x, y, ec.SECP384R1()).public_key()


def sign_recovery_proof(private_key, request_id: str, domain: str, zone: dict, algorithm: int = 13) -> str:
    payload = recover_payload(request_id, domain, zone)
    hash_alg = hashes.SHA256() if algorithm == 13 else hashes.SHA384()
    der = private_key.sign(payload, ec.ECDSA(hash_alg))
    r, s = utils.decode_dss_signature(der)
    size = 32 if algorithm == 13 else 48
    raw = r.to_bytes(size, "big") + s.to_bytes(size, "big")
    return base64.b64encode(raw).decode("ascii")
