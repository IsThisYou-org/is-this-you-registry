"""Authoritative lookups for renewal.

Queries go to the JSON DoH API with ``servers=`` and ``rd=0`` so the
registry talks to the domain's stored nameservers and does not use a
recursive cache.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass

import dns.rdataclass
import dns.rdata
import dns.rdatatype

from registry.errors import upstream_dns_unavailable
from registry.names import display_name


@dataclass
class DohAnswer:
    status: int
    records: list[tuple[str, str, int, str]]
    signatures: list[str]


class DohClient:

    def __init__(self, base_url: str, timeout: float = 8.0) -> None:
        self.base_url = base_url.rstrip("/") + "/"
        self.timeout = timeout

    def query(self, name: str, rdtype: str, servers: list[str]) -> DohAnswer:
        params = {
            "name": display_name(name),
            "type": rdtype,
            "do": "1",
            "rd": "0",
            "servers": ",".join(display_name(item) for item in servers),
        }
        url = self.base_url + "?" + urllib.parse.urlencode(params)
        request = urllib.request.Request(url, headers={"Accept": "application/dns-json"})
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                payload = json.loads(response.read().decode("utf-8"))
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError) as exc:
            raise upstream_dns_unavailable("authoritative nameserver could not be reached") from exc
        status = int(payload.get("Status", 2))
        if status == 2:
            raise upstream_dns_unavailable("authoritative nameserver returned SERVFAIL")
        records = []
        signatures = []
        for item in payload.get("Answer") or []:
            if not isinstance(item, dict):
                continue
            type_code = int(item.get("type", 0))
            data = str(item.get("data", ""))
            ttl = int(item.get("TTL", 0))
            owner = display_name(str(item.get("name", name)))
            if type_code == 46:
                signatures.append(data)
            else:
                records.append((owner, dns.rdatatype.to_text(type_code), ttl, data))
        return DohAnswer(status=status, records=records, signatures=signatures)


def parse_rdata(rdtype: str, text: str):
    return dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.from_text(rdtype), text)
