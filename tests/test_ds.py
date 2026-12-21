"""DS derivation uses SHA-256 then SHA-384."""

from registry.dnssec import ds_records_for_keys, parse_dnskey
from tests.support import dnskey_text, generate_ksk


def test_ds_order_and_types():
    _private, dnskey = generate_ksk(13)
    parsed = parse_dnskey(dnskey_text(dnskey), "alice.isthisyou.me")
    records = ds_records_for_keys("alice.isthisyou.me", [parsed])
    assert len(records) == 2
    assert records[0].split()[2] == "2"
    assert records[1].split()[2] == "4"
    assert records[0].split()[1] == "13"
