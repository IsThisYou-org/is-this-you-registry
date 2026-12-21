"""Frozen v1 recovery KSK derivation and published test vectors."""

from __future__ import annotations

import base64
import json
from pathlib import Path

from registry.dnssec import ds_records_for_keys, parse_dnskey
from registry.recovery_ksk import derive_recovery_ksk, nfc_passphrase

VECTORS = Path(__file__).resolve().parent / "data" / "recovery_ksk_vectors.json"


def test_vectors_exist_and_match():
    payload = json.loads(VECTORS.read_text(encoding="utf-8"))
    assert payload["info"] == "isthisyou-recovery-ksk-v1"
    for vector in payload["vectors"]:
        salt = base64.b64decode(vector["salt_b64"])
        key = derive_recovery_ksk(vector["passphrase"], salt, vector["domain"])
        assert key.seed.hex() == vector["seed_hex"]
        assert f"{key.private_scalar:064x}" == vector["private_scalar_hex"]
        assert key.dnskey == vector["dnskey"]
        parsed = parse_dnskey(key.dnskey, key.domain)
        assert ds_records_for_keys(key.domain, [parsed]) == vector["ds"]


def test_nfc_passphrase():
    composed = "caf\u00e9"
    decomposed = "cafe\u0301"
    assert nfc_passphrase(composed) == nfc_passphrase(decomposed)
