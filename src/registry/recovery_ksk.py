"""Frozen v1 stand-by recovery KSK derivation.

Clients MUST reproduce this exact procedure so iOS and Android derive
the same P-256 key years later.

1. Normalise the domain to lowercase ASCII without a trailing dot and
   the passphrase to UTF-8 NFC.
2. ``seed = Argon2id(password=passphrase_utf8, salt=salt_bytes || 0x00 ||
   domain_ascii, m=65536 KiB, t=3, p=1, len=32)``.
3. ``okm = HKDF-SHA256(ikm=seed, salt="", info="isthisyou-recovery-ksk-v1",
   len=48)``, then ``d = (int_be(okm) mod (n - 1)) + 1``.
4. ``Q = d * G``, encoded as DNSKEY flags 257, protocol 3, algorithm 13.
"""

from __future__ import annotations

import base64
import unicodedata
from dataclasses import dataclass

from argon2.low_level import Type, hash_secret_raw
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from registry.names import normalise_domain

KDF_NAME = "argon2id"
M_KIB = 65536
T_COST = 3
P_COST = 1
SEED_LEN = 32
HKDF_LEN = 48
HKDF_INFO = b"isthisyou-recovery-ksk-v1"
P256_ORDER = int("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", 16)
SALT_LEN = 32


@dataclass(frozen=True)
class RecoveryKey:
    """Derived stand-by KSK material."""

    domain: str
    seed: bytes
    private_scalar: int
    dnskey: str
    public_uncompressed: bytes

    @property
    def private_key(self) -> ec.EllipticCurvePrivateKey:
        return ec.derive_private_key(self.private_scalar, ec.SECP256R1())


def nfc_passphrase(passphrase: str) -> bytes:
    """UTF-8 NFC encoding of the user passphrase."""

    return unicodedata.normalize("NFC", passphrase).encode("utf-8")


def argon2_salt(salt_bytes: bytes, domain_ascii: str) -> bytes:
    """Argon2 salt: file salt, a zero octet, then the ASCII domain."""

    if len(salt_bytes) != SALT_LEN:
        raise ValueError("recovery salt must be 32 bytes")
    return salt_bytes + b"\x00" + domain_ascii.encode("ascii")


def derive_seed(passphrase: str, salt_bytes: bytes, domain: str) -> bytes:
    """Return the 32-byte Argon2id seed."""

    domain_ascii = normalise_domain(domain)
    return hash_secret_raw(
        secret=nfc_passphrase(passphrase),
        salt=argon2_salt(salt_bytes, domain_ascii),
        time_cost=T_COST,
        memory_cost=M_KIB,
        parallelism=P_COST,
        hash_len=SEED_LEN,
        type=Type.ID,
    )


def scalar_from_seed(seed: bytes) -> int:
    """Map the Argon2id seed onto a P-256 private scalar."""

    okm = HKDF(
        algorithm=hashes.SHA256(),
        length=HKDF_LEN,
        salt=b"",
        info=HKDF_INFO,
    ).derive(seed)
    return (int.from_bytes(okm, "big") % (P256_ORDER - 1)) + 1


def dnskey_from_private(private_key: ec.EllipticCurvePrivateKey) -> tuple[str, bytes]:
    """Return DNSKEY rdata text and the uncompressed public point."""

    numbers = private_key.public_key().public_numbers()
    uncompressed = b"\x04" + numbers.x.to_bytes(32, "big") + numbers.y.to_bytes(32, "big")
    # DNSKEY algorithm 13 stores the uncompressed point without the 0x04 prefix.
    dnskey_blob = uncompressed[1:]
    text = "257 3 13 " + base64.b64encode(dnskey_blob).decode("ascii")
    return text, uncompressed


def derive_recovery_ksk(passphrase: str, salt_bytes: bytes, domain: str) -> RecoveryKey:
    """Derive the frozen v1 stand-by recovery KSK."""

    domain_ascii = normalise_domain(domain)
    seed = derive_seed(passphrase, salt_bytes, domain_ascii)
    scalar = scalar_from_seed(seed)
    private_key = ec.derive_private_key(scalar, ec.SECP256R1())
    dnskey, uncompressed = dnskey_from_private(private_key)
    return RecoveryKey(
        domain=domain_ascii,
        seed=seed,
        private_scalar=scalar,
        dnskey=dnskey,
        public_uncompressed=uncompressed,
    )


def salt_file(domain: str, salt_bytes: bytes) -> dict[str, object]:
    """Return the private recovery salt file document."""

    if len(salt_bytes) != SALT_LEN:
        raise ValueError("recovery salt must be 32 bytes")
    return {
        "v": 1,
        "domain": normalise_domain(domain),
        "kdf": KDF_NAME,
        "m_kib": M_KIB,
        "t": T_COST,
        "p": P_COST,
        "salt_b64": base64.b64encode(salt_bytes).decode("ascii"),
    }
