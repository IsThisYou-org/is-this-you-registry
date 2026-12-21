#!/usr/bin/env python3
"""Derive a frozen v1 stand-by recovery KSK.

Usage:
  derive_recovery_ksk.py --passphrase TEXT --salt-b64 SALT --domain NAME
"""

from __future__ import annotations

import argparse
import base64
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from registry.dnssec import ds_records_for_keys, parse_dnskey  # noqa: E402
from registry.recovery_ksk import derive_recovery_ksk, salt_file  # noqa: E402


def main() -> None:
    parser = argparse.ArgumentParser(description="Derive an isthisyou-recovery-ksk-v1 stand-by KSK")
    parser.add_argument("--passphrase", required=True)
    parser.add_argument("--salt-b64", required=True)
    parser.add_argument("--domain", required=True)
    args = parser.parse_args()
    salt = base64.b64decode(args.salt_b64)
    key = derive_recovery_ksk(args.passphrase, salt, args.domain)
    parsed = parse_dnskey(key.dnskey, key.domain)
    document = {
        "domain": key.domain,
        "salt_file": salt_file(key.domain, salt),
        "seed_hex": key.seed.hex(),
        "private_scalar_hex": f"{key.private_scalar:064x}",
        "dnskey": key.dnskey,
        "ds": ds_records_for_keys(key.domain, [parsed]),
    }
    json.dump(document, sys.stdout, indent=2)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
