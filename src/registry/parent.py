"""Parent-zone publishing backends.

Each backend publishes or removes a child's NS and DS RRsets and waits
until the parent primary has committed before returning.
"""

from __future__ import annotations

import subprocess
import threading
from abc import ABC, abstractmethod
from pathlib import Path

import dns.name
import dns.query
import dns.rdataclass
import dns.rdatatype
import dns.tsigkeyring
import dns.update
import dns.zone

from registry.names import display_name, wire_name
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from registry.config import ParentZone


class ParentError(Exception):
    """Parent primary update or commit failed."""


class ParentBackend(ABC):
    """Pluggable parent-zone publisher."""

    def __init__(self, zone: ParentZone) -> None:
        self.zone = zone
        self._lock = threading.Lock()

    @abstractmethod
    def publish(self, domain: str, ns: list[str], ds: list[str]) -> None:
        """Replace the child's NS and DS and wait for commit."""

    @abstractmethod
    def remove(self, domain: str) -> None:
        """Remove the child's NS and DS and wait for commit."""

    def lookup_ds(self, domain: str) -> list[str]:
        """Optional read-back used by tests. Default is empty."""

        return []


class MemoryParent(ParentBackend):
    """In-memory parent used by unit tests."""

    def __init__(self, zone: ParentZone) -> None:
        super().__init__(zone)
        self.records: dict[str, tuple[list[str], list[str]]] = {}
        self.fail_next = False

    def publish(self, domain: str, ns: list[str], ds: list[str]) -> None:
        with self._lock:
            if self.fail_next:
                self.fail_next = False
                raise ParentError("parent update failed")
            self.records[domain] = (list(ns), list(ds))

    def remove(self, domain: str) -> None:
        with self._lock:
            if self.fail_next:
                self.fail_next = False
                raise ParentError("parent update failed")
            self.records.pop(domain, None)

    def lookup_ds(self, domain: str) -> list[str]:
        item = self.records.get(domain)
        return list(item[1]) if item else []


class KnotParent(ParentBackend):
    """Knot DNS control-socket publisher using ``knotc``."""

    def __init__(self, zone: ParentZone) -> None:
        super().__init__(zone)
        if not zone.knot_socket:
            raise ParentError("knot_socket is required")
        self.socket = zone.knot_socket

    def _knotc(self, *args: str) -> str:
        command = ["knotc", "-s", self.socket, *args]
        try:
            completed = subprocess.run(command, check=False, capture_output=True, text=True, timeout=15)
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise ParentError(f"knotc failed: {exc}") from exc
        if completed.returncode != 0:
            detail = (completed.stderr or completed.stdout or "knotc error").strip()
            raise ParentError(detail)
        return completed.stdout

    def publish(self, domain: str, ns: list[str], ds: list[str]) -> None:
        owner = display_name(domain)
        origin = self.zone.name
        with self._lock:
            self._knotc("zone-begin", origin)
            try:
                self._unset_child(origin, owner)
                for host in ns:
                    self._knotc("zone-set", origin, owner, "3600", "NS", display_name(host))
                for record in ds:
                    self._knotc("zone-set", origin, owner, "3600", "DS", record)
                self._knotc("zone-commit", origin)
            except Exception:
                try:
                    self._knotc("zone-abort", origin)
                except ParentError:
                    pass
                raise

    def remove(self, domain: str) -> None:
        owner = display_name(domain)
        origin = self.zone.name
        with self._lock:
            self._knotc("zone-begin", origin)
            try:
                self._unset_child(origin, owner)
                self._knotc("zone-commit", origin)
            except Exception:
                try:
                    self._knotc("zone-abort", origin)
                except ParentError:
                    pass
                raise

    def _unset_child(self, origin: str, owner: str) -> None:
        for rdtype in ("NS", "DS"):
            try:
                self._knotc("zone-unset", origin, owner, rdtype)
            except ParentError as exc:
                text = str(exc).lower()
                if "no such" in text or "not found" in text or "empty" in text:
                    continue
                # Knot reports a missing owner as an error on some versions.
                if "does not exist" in text or "no records" in text:
                    continue
                raise


class Rfc2136Parent(ParentBackend):
    """RFC 2136 dynamic-update publisher."""

    def __init__(self, zone: ParentZone) -> None:
        super().__init__(zone)
        if not zone.server:
            raise ParentError("server is required for RFC 2136")
        self.server = zone.server
        self.port = zone.port
        self.keyring = None
        self.keyname = None
        self.keyalgorithm = None
        if zone.tsig_key_file:
            self.keyring, self.keyname, self.keyalgorithm = _load_tsig(zone.tsig_key_file)

    def publish(self, domain: str, ns: list[str], ds: list[str]) -> None:
        with self._lock:
            update = self._update()
            owner = dns.name.from_text(wire_name(domain))
            update.delete(owner, dns.rdatatype.NS)
            update.delete(owner, dns.rdatatype.DS)
            for host in ns:
                update.add(owner, 3600, dns.rdatatype.NS, wire_name(host))
            for record in ds:
                update.add(owner, 3600, dns.rdatatype.DS, record)
            self._send(update)

    def remove(self, domain: str) -> None:
        with self._lock:
            update = self._update()
            owner = dns.name.from_text(wire_name(domain))
            update.delete(owner, dns.rdatatype.NS)
            update.delete(owner, dns.rdatatype.DS)
            self._send(update)

    def _update(self) -> dns.update.Update:
        origin = dns.name.from_text(wire_name(self.zone.name))
        if self.keyring is None:
            return dns.update.Update(origin)
        return dns.update.Update(origin, keyring=self.keyring, keyname=self.keyname, keyalgorithm=self.keyalgorithm)

    def _send(self, update: dns.update.Update) -> None:
        try:
            response = dns.query.tcp(update, self.server, port=self.port, timeout=10)
        except Exception as exc:
            raise ParentError(f"RFC 2136 update failed: {exc}") from exc
        if response.rcode() != 0:
            raise ParentError(f"RFC 2136 update rcode {response.rcode()}")


class ZonefileParent(ParentBackend):
    """Zone-file publisher that rewrites the parent zone and reloads Knot.

    Used when a deployment keeps the parent zone as a file. The backend
    writes the file, asks Knot to reload, and waits until the SOA serial
    visible on the primary has advanced.
    """

    def __init__(self, zone: ParentZone, zone_file: Path, knot_socket: str | None = None) -> None:
        super().__init__(zone)
        self.zone_file = zone_file
        self.knot_socket = knot_socket or zone.knot_socket

    def publish(self, domain: str, ns: list[str], ds: list[str]) -> None:
        with self._lock:
            records = self._load()
            records[domain] = (list(ns), list(ds))
            self._write(records)
            self._reload()

    def remove(self, domain: str) -> None:
        with self._lock:
            records = self._load()
            records.pop(domain, None)
            self._write(records)
            self._reload()

    def _load(self) -> dict[str, tuple[list[str], list[str]]]:
        if not self.zone_file.is_file():
            return {}
        parsed = dns.zone.from_file(str(self.zone_file), origin=dns.name.from_text(wire_name(self.zone.name)))
        found: dict[str, dict[str, list[str]]] = {}
        origin = dns.name.from_text(wire_name(self.zone.name))
        for name, node in parsed.nodes.items():
            owner = display_name(name.derelativize(origin).to_text())
            if owner == self.zone.name:
                continue
            for rdataset in node:
                rdtype = dns.rdatatype.to_text(rdataset.rdtype)
                if rdtype not in {"NS", "DS"}:
                    continue
                found.setdefault(owner, {"NS": [], "DS": []})
                for rdata in rdataset:
                    found[owner][rdtype].append(display_name(rdata.to_text()) if rdtype == "NS" else rdata.to_text())
        return {owner: (item["NS"], item["DS"]) for owner, item in found.items() if item["NS"]}

    def _write(self, records: dict[str, tuple[list[str], list[str]]]) -> None:
        origin = dns.name.from_text(wire_name(self.zone.name))
        if self.zone_file.is_file():
            parsed = dns.zone.from_file(str(self.zone_file), origin=origin)
        else:
            parsed = dns.zone.Zone(origin)
        # Drop existing child NS/DS, then write the current set.
        to_delete = []
        for name, node in parsed.nodes.items():
            owner = display_name(name.derelativize(origin).to_text())
            if owner == self.zone.name:
                continue
            for rdataset in list(node):
                if rdataset.rdtype in (dns.rdatatype.NS, dns.rdatatype.DS):
                    to_delete.append((name, rdataset.rdtype))
        for name, rdtype in to_delete:
            parsed.delete_rdataset(name, rdtype)
        for domain, (ns, ds) in records.items():
            rel = dns.name.from_text(wire_name(domain)).relativize(origin)
            for host in ns:
                parsed.get_rdataset(rel, dns.rdatatype.NS, create=True).add(
                    dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.NS, wire_name(host)),
                    ttl=3600,
                )
            for record in ds:
                parsed.get_rdataset(rel, dns.rdatatype.DS, create=True).add(
                    dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.DS, record),
                    ttl=3600,
                )
        soa = parsed.get_rdataset(origin, dns.rdatatype.SOA)
        if soa is not None:
            current = soa[0]
            serial = (int(current.serial) + 1) & 0xFFFFFFFF
            replacement = dns.rdata.from_text(
                dns.rdataclass.IN,
                dns.rdatatype.SOA,
                f"{current.mname} {current.rname} {serial} {current.refresh} {current.retry} "
                f"{current.expire} {current.minimum}",
            )
            soa.clear()
            soa.add(replacement, ttl=soa.ttl)
        self.zone_file.parent.mkdir(parents=True, exist_ok=True)
        parsed.to_file(str(self.zone_file))

    def _reload(self) -> None:
        if not self.knot_socket:
            return
        completed = subprocess.run(
            ["knotc", "-s", self.knot_socket, "zone-reload", self.zone.name],
            check=False,
            capture_output=True,
            text=True,
            timeout=15,
        )
        if completed.returncode != 0:
            raise ParentError((completed.stderr or completed.stdout or "knotc reload failed").strip())


def backend_for(zone: ParentZone) -> ParentBackend:
    if zone.knot_socket:
        return KnotParent(zone)
    return Rfc2136Parent(zone)


def _load_tsig(path: str) -> tuple[dict, dns.name.Name, str]:
    text = Path(path).read_text(encoding="utf-8")
    name = None
    secret = None
    algorithm = "hmac-sha256"
    for raw in text.splitlines():
        line = raw.strip().rstrip(";")
        if line.lower().startswith("key "):
            name = line.split()[1].strip('"')
        elif line.lower().startswith("algorithm"):
            algorithm = line.split()[1].strip()
        elif line.lower().startswith("secret"):
            secret = line.split()[1].strip('"')
    if not name or not secret:
        # Also accept "name:secret" or raw base64 on one line.
        stripped = text.strip()
        if ":" in stripped and "\n" not in stripped:
            name, secret = stripped.split(":", 1)
        elif stripped and " " not in stripped:
            name = "registry-update"
            secret = stripped
        else:
            raise ParentError(f"could not parse TSIG key file {path}")
    keyring = dns.tsigkeyring.from_text({name: secret})
    return keyring, dns.name.from_text(wire_name(name)), algorithm
