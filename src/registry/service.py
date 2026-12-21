"""Registry operations: check, challenge, register, renew, recover."""

from __future__ import annotations

import ipaddress
import time
from datetime import datetime, timezone
from typing import Any, TYPE_CHECKING

from registry.dnssec import ds_matches_key, parse_dnskey, rrset_from_texts, soa_serial, verify_rrsig
from registry.doh import DohClient
from registry.errors import (
    ApiError,
    dnssec_verification_failed,
    domain_not_found,
    domain_unavailable,
    invalid_request,
    parent_update_failed,
    pow_replayed,
    rate_limited,
    recovery_challenge_replayed,
    recovery_key_mismatch,
    serial_not_advanced,
)
from registry.logutil import log
from registry.names import normalise_domain
from registry.parent import ParentBackend, ParentError
from registry.policy import active_row, check_payload, require_registerable
from registry.pow import issue_pow_token, issue_recover_token, new_request_id, verify_pow, verify_recover_token
from registry.recover import recover_payload, verify_recovery_proof
from registry.serial import serial_gt
from registry.store import DomainRow, Store
from registry.zone import require_json_object, validate_minimal_zone

if TYPE_CHECKING:
    from registry.config import Settings

ISO = "%Y-%m-%dT%H:%M:%SZ"


def utc_iso(timestamp: int) -> str:
    return datetime.fromtimestamp(int(timestamp), tz=timezone.utc).strftime(ISO)


def client_ip(remote_addr: str | None, forwarded: str | None, trusted: tuple[str, ...]) -> str:
    peer = remote_addr or "0.0.0.0"
    if not forwarded or not trusted:
        return peer
    try:
        peer_ip = ipaddress.ip_address(peer)
    except ValueError:
        return peer
    for cidr in trusted:
        if peer_ip in ipaddress.ip_network(cidr, strict=False):
            first = forwarded.split(",")[0].strip()
            return first or peer
    return peer


class Registry:

    def __init__(
        self,
        settings: Settings,
        store: Store,
        parents: dict[str, ParentBackend],
        secret: bytes,
        lookup: DohClient | None = None,
    ) -> None:
        self.settings = settings
        self.store = store
        self.parents = parents
        self.secret = secret
        self.lookup = lookup or DohClient(settings.resolver_base_url)

    def now(self) -> int:
        return int(time.time())

    def check(self, domain: object) -> dict[str, Any]:
        return check_payload(self.settings, self.store, domain)

    def public_config(self) -> dict[str, Any]:
        return self.settings.public_config()

    def challenge(self, payload: object, ip: str) -> dict[str, Any]:
        body = require_json_object(payload)
        if self.store.hit_rate_limit(f"challenge:{ip}", 30, 60, self.now()):
            raise rate_limited("too many challenge requests")
        domain, _parent = require_registerable(self.settings, body.get("domain"))
        now = self.now()
        difficulty = self._current_difficulty()
        expires = now + self.settings.pow_ttl_seconds
        request_id = new_request_id()
        token = issue_pow_token(self.secret, request_id, expires, difficulty)
        return {
            "request_id": request_id,
            "domain": domain,
            "algorithm": "sha256-leading-zero-bits",
            "difficulty": difficulty,
            "expires_at": utc_iso(expires),
            "token": token,
        }

    def register(self, payload: object) -> dict[str, Any]:
        body = require_json_object(payload)
        domain_raw = body.get("domain")
        pow_obj = body.get("pow")
        zone_obj = body.get("zone")
        if not isinstance(domain_raw, str) or not isinstance(pow_obj, dict) or zone_obj is None:
            raise invalid_request("domain, pow, and zone are required")
        now = self.now()
        # Domain for PoW binding is normalised when possible; invalid names
        # still fail later in the required order after PoW.
        try:
            pow_domain = normalise_domain(domain_raw)
        except Exception:
            pow_domain = domain_raw.strip().lower().rstrip(".")
        request_id = pow_obj.get("request_id")
        spent = isinstance(request_id, str) and self.store.request_spent(request_id)
        parsed = verify_pow(
            secret=self.secret,
            domain=pow_domain,
            request_id=request_id,
            counter=pow_obj.get("counter"),
            token=pow_obj.get("token"),
            now=now,
            spent=spent,
        )
        domain, parent_name = require_registerable(self.settings, domain_raw)
        taken = self.store.get_domain(domain)
        if taken is not None:
            raise domain_unavailable("domain is already registered or in post-drop quarantine")
        validated = validate_minimal_zone(self.settings, domain, zone_obj, now=now)
        expires_at = now + self.settings.lease_days * 86400
        row = DomainRow(
            domain=domain,
            parent=parent_name,
            status="active",
            ns=validated.ns,
            ds=validated.ds,
            last_soa_serial=validated.soa_serial,
            created_at=now,
            last_renewed_at=None,
            expires_at=expires_at,
            quarantine_until=None,
        )
        conflict = self.store.reserve_and_spend(row, parsed.request_id, parsed.expires_at)
        if conflict == "pow_replayed":
            raise pow_replayed("Proof-of-Work request id has already been used")
        if conflict == "domain_unavailable":
            raise domain_unavailable("domain is already registered or in post-drop quarantine")
        try:
            self.parents[parent_name].publish(domain, validated.ns, validated.ds)
        except ParentError as exc:
            self.store.delete_domain(domain)
            log("err", "parent update failed", domain=domain, error=str(exc))
            raise parent_update_failed("parent zone primary update or commit did not succeed") from exc
        parent = next(zone for zone in self.settings.parent_zones if zone.name == parent_name)
        log("info", "registered", domain=domain)
        return {
            "domain": domain,
            "parent": parent_name,
            "expires_at": utc_iso(expires_at),
            "ns": validated.ns,
            "ds": validated.ds,
            "parent_ns": list(parent.parent_ns),
        }

    def renew(self, payload: object, ip: str) -> dict[str, Any]:
        body = require_json_object(payload)
        if self.store.hit_rate_limit(f"renew:{ip}", 10, 60, self.now()):
            raise rate_limited("too many renewal requests")
        try:
            domain = normalise_domain(body.get("domain"))
        except Exception as exc:
            raise domain_not_found("domain is not registered in this registry") from exc
        now = self.now()
        row = active_row(self.store, domain, now)
        if row is None:
            raise domain_not_found("domain is not registered in this registry")
        cooldown = self.settings.renew_cooldown_days * 86400
        if row.last_renewed_at is not None and now - row.last_renewed_at < cooldown:
            return {
                "domain": domain,
                "renewed": False,
                "soa_serial": row.last_soa_serial,
                "expires_at": utc_iso(row.expires_at),
            }
        try:
            dnskey_answer = self.lookup.query(domain, "DNSKEY", row.ns)
            soa_answer = self.lookup.query(domain, "SOA", row.ns)
        except ApiError:
            self._note_renew_failure(domain, now)
            raise
        keys = []
        for _owner, rdtype, _ttl, data in dnskey_answer.records:
            if rdtype != "DNSKEY":
                continue
            try:
                parsed_key = parse_dnskey(data, domain)
            except ApiError:
                continue
            if ds_matches_key(domain, parsed_key, row.ds):
                keys.append(parsed_key)
        if not keys:
            self._note_renew_failure(domain, now)
            raise dnssec_verification_failed("live DNSKEY does not match the stored DS")
        soa_texts = [data for _owner, rdtype, _ttl, data in soa_answer.records if rdtype == "SOA"]
        if not soa_texts:
            self._note_renew_failure(domain, now)
            raise dnssec_verification_failed("live SOA record is missing")
        try:
            soa_rrset = rrset_from_texts(domain, "SOA", 300, soa_texts)
            verify_rrsig(
                owner=domain,
                covered=soa_rrset,
                signatures=soa_answer.signatures,
                keys=keys,
                now=now,
            )
            live_serial = soa_serial(soa_texts[0])
        except Exception as exc:
            self._note_renew_failure(domain, now)
            if isinstance(exc, ApiError):
                raise dnssec_verification_failed("SOA signature is invalid") from exc
            raise dnssec_verification_failed("SOA signature is invalid") from exc
        if not serial_gt(live_serial, row.last_soa_serial):
            self._note_renew_failure(domain, now)
            raise serial_not_advanced("live SOA serial is not strictly greater than last_soa_serial")
        row.last_soa_serial = live_serial
        row.last_renewed_at = now
        row.expires_at = now + self.settings.lease_days * 86400
        self.store.update_domain(row)
        log("info", "renewed", domain=domain, serial=live_serial)
        return {
            "domain": domain,
            "renewed": True,
            "soa_serial": live_serial,
            "expires_at": utc_iso(row.expires_at),
        }

    def recover_challenge(self, payload: object, ip: str) -> dict[str, Any]:
        body = require_json_object(payload)
        now = self.now()
        if self.store.hit_rate_limit(f"recover-ip:{ip}", 10, 60, now):
            raise rate_limited("too many recovery challenge requests")
        try:
            domain = normalise_domain(body.get("domain"))
        except Exception as exc:
            raise domain_not_found("domain is not registered in this registry") from exc
        if self.store.hit_rate_limit(f"recover-domain:{domain}", 5, 60, now):
            raise rate_limited("too many recovery challenge requests for this domain")
        row = active_row(self.store, domain, now)
        if row is None:
            raise domain_not_found("domain is not registered in this registry")
        expires = now + self.settings.recover_challenge_ttl_seconds
        request_id = new_request_id()
        token = issue_recover_token(self.secret, request_id, expires)
        return {
            "request_id": request_id,
            "domain": domain,
            "expires_at": utc_iso(expires),
            "token": token,
        }

    def recover(self, payload: object, ip: str) -> dict[str, Any]:
        body = require_json_object(payload)
        now = self.now()
        try:
            domain = normalise_domain(body.get("domain"))
        except Exception as exc:
            raise invalid_request("domain is required") from exc
        if self.store.hit_rate_limit(f"recover-ip:{ip}", 10, 60, now):
            raise rate_limited("too many recovery requests")
        if self.store.hit_rate_limit(f"recover-domain:{domain}", 5, 60, now):
            raise rate_limited("too many recovery requests for this domain")
        request_id = body.get("request_id")
        spent = isinstance(request_id, str) and self.store.request_spent(request_id)
        parsed = verify_recover_token(
            secret=self.secret,
            request_id=request_id,
            token=body.get("token"),
            now=now,
            spent=spent,
        )
        row = active_row(self.store, domain, now)
        if row is None:
            raise domain_not_found("domain is not registered in this registry")
        recovery_text = body.get("recovery_dnskey")
        if not isinstance(recovery_text, str):
            raise invalid_request("recovery_dnskey is required")
        recovery_key = parse_dnskey(recovery_text, domain)
        if not ds_matches_key(domain, recovery_key, row.ds):
            raise recovery_key_mismatch("recovery DNSKEY does not match a stored DS record")
        zone_obj = body.get("signed_zone")
        if not isinstance(zone_obj, dict):
            raise invalid_request("signed_zone is required")
        verify_recovery_proof(recovery_key, body.get("proof_signature"),
                              recover_payload(parsed.request_id, domain, zone_obj))
        validated = validate_minimal_zone(self.settings, domain, zone_obj, now=now)
        if not self.store.spend_request(parsed.request_id, parsed.expires_at):
            raise recovery_challenge_replayed("Recovery challenge request id has already been used")
        previous = DomainRow(**row.__dict__)
        row.ns = validated.ns
        row.ds = validated.ds
        row.last_soa_serial = validated.soa_serial
        row.last_renewed_at = now
        row.expires_at = now + self.settings.lease_days * 86400
        self.store.update_domain(row)
        try:
            self.parents[row.parent].publish(domain, validated.ns, validated.ds)
        except ParentError as exc:
            self.store.update_domain(previous)
            log("err", "parent update failed during recovery", domain=domain, error=str(exc))
            raise parent_update_failed("parent zone primary update or commit did not succeed") from exc
        parent = next(zone for zone in self.settings.parent_zones if zone.name == row.parent)
        log("info", "recovered", domain=domain)
        return {
            "domain": domain,
            "parent": row.parent,
            "expires_at": utc_iso(row.expires_at),
            "ns": validated.ns,
            "ds": validated.ds,
            "parent_ns": list(parent.parent_ns),
        }

    def _current_difficulty(self) -> int:
        return self.settings.pow_difficulty

    def _note_renew_failure(self, domain: str, now: int) -> None:
        if self.store.hit_rate_limit(f"renew-fail:{domain}", 3, 600, now):
            raise rate_limited("too many failed renewal attempts for this domain")
