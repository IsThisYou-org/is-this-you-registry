"""Runtime settings from ``/opt/data/etc/config.yaml``.

Unknown keys are rejected. ``parent_zones`` and ``vetted_providers``
have no default. DS digest algorithms are hard-coded as SHA-256 then
SHA-384 and are not configurable.
"""

from __future__ import annotations

import ipaddress
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from registry.logutil import parse_log_level, set_log_level
from registry.names import hostname_ok, normalise_domain, strip_dot

DATA_DIR = Path(os.environ.get("REGISTRY_DATA", "/opt/data"))
CONFIG_PATH = Path(os.environ.get("REGISTRY_CONFIG", str(DATA_DIR / "etc" / "config.yaml")))
DB_PATH = DATA_DIR / "registry.db"
DEFAULT_POW_KEY = DATA_DIR / "etc" / "pow.key"

DS_DIGESTS = (("SHA256", 2), ("SHA384", 4))
HTTP_PORT = 80
GUNICORN_BIND = "127.0.0.1:8000"
MAX_BODY_BYTES = 65536
SWEEP_INTERVAL_SECONDS = 900

DEFAULT_POW_DIFFICULTY = 20
DEFAULT_POW_TTL = 120
DEFAULT_RECOVER_TTL = 300
DEFAULT_LEASE_DAYS = 365
DEFAULT_RENEW_COOLDOWN_DAYS = 7
DEFAULT_QUARANTINE_DAYS = 0
DEFAULT_RESERVED = ["www", "mail", "ns1", "ns2", "api", "admin"]
DEFAULT_RESOLVER = "https://api.isthisyou.org/"
DEFAULT_LOG_LEVEL = "info"

_TOP_KEYS = frozenset({
    "parent_zones",
    "vetted_providers",
    "pow_hmac_secret_file",
    "pow_difficulty",
    "pow_ttl_seconds",
    "recover_challenge_ttl_seconds",
    "lease_days",
    "renew_cooldown_days",
    "quarantine_days",
    "reserved_names",
    "resolver_base_url",
    "trusted_proxies",
    "log_level",
})
_PARENT_KEYS = frozenset({
    "name",
    "parent_ns",
    "knot_socket",
    "server",
    "tsig_key_file",
    "port",
})
_PROVIDER_KEYS = frozenset({"id", "name", "ns", "upload_url"})


class ConfigError(Exception):
    """Start-up configuration failure."""


@dataclass(frozen=True)
class ParentZone:
    name: str
    parent_ns: tuple[str, ...]
    knot_socket: str | None = None
    server: str | None = None
    port: int = 53
    tsig_key_file: str | None = None


@dataclass(frozen=True)
class VettedProvider:
    id: str
    name: str
    ns: tuple[str, ...]
    upload_url: str


@dataclass
class Settings:
    parent_zones: tuple[ParentZone, ...]
    vetted_providers: tuple[VettedProvider, ...]
    pow_hmac_secret_file: Path
    pow_difficulty: int = DEFAULT_POW_DIFFICULTY
    pow_ttl_seconds: int = DEFAULT_POW_TTL
    recover_challenge_ttl_seconds: int = DEFAULT_RECOVER_TTL
    lease_days: int = DEFAULT_LEASE_DAYS
    renew_cooldown_days: int = DEFAULT_RENEW_COOLDOWN_DAYS
    quarantine_days: int = DEFAULT_QUARANTINE_DAYS
    reserved_names: tuple[str, ...] = field(default_factory=lambda: tuple(DEFAULT_RESERVED))
    resolver_base_url: str = DEFAULT_RESOLVER
    trusted_proxies: tuple[str, ...] = ()
    log_level: str = DEFAULT_LOG_LEVEL
    db_path: Path = DB_PATH
    data_dir: Path = DATA_DIR

    def parent_for(self, domain: str) -> ParentZone | None:
        """Return the configured parent of a strict single-label child."""

        labels = domain.split(".")
        for zone in self.parent_zones:
            parent_labels = zone.name.split(".")
            if len(labels) == len(parent_labels) + 1 and labels[-len(parent_labels):] == parent_labels:
                return zone
        return None

    def provider_unions(self) -> list[frozenset[str]]:
        """Exact NS unions allowed at registration: one or two providers."""

        unions: list[frozenset[str]] = []
        providers = list(self.vetted_providers)
        for provider in providers:
            unions.append(frozenset(provider.ns))
        for index, left in enumerate(providers):
            for right in providers[index + 1:]:
                unions.append(frozenset(left.ns) | frozenset(right.ns))
        return unions

    def public_config(self) -> dict[str, Any]:
        return {
            "parent_zones": [{
                "name": zone.name,
                "parent_ns": list(zone.parent_ns),
            } for zone in self.parent_zones],
            "vetted_providers": [{
                "id": provider.id,
                "name": provider.name,
                "ns": list(provider.ns),
                "upload_url": provider.upload_url,
            } for provider in self.vetted_providers],
            "lease_days":
            self.lease_days,
            "renew_cooldown_days":
            self.renew_cooldown_days,
            "pow_difficulty":
            self.pow_difficulty,
            "pow_ttl_seconds":
            self.pow_ttl_seconds,
            "recover_challenge_ttl_seconds":
            self.recover_challenge_ttl_seconds,
            "quarantine_days":
            self.quarantine_days,
        }


def _require_mapping(value: object, what: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ConfigError(f"{what} must be a mapping")
    return value


def _unknown(keys: set[str], allowed: frozenset[str], what: str) -> None:
    extra = sorted(keys - allowed)
    if extra:
        raise ConfigError(f"unknown {what} key(s): {', '.join(extra)}")


def _positive_int(value: object, key: str, default: int, *, minimum: int = 0) -> int:
    if value is None:
        return default
    if isinstance(value, bool) or not isinstance(value, int):
        raise ConfigError(f"{key} must be an integer")
    if value < minimum:
        raise ConfigError(f"{key} must be at least {minimum}")
    return value


def _string_list(value: object, key: str) -> list[str]:
    if not isinstance(value, list) or not value:
        raise ConfigError(f"{key} must be a non-empty list")
    out = []
    for item in value:
        if not isinstance(item, str) or not item.strip():
            raise ConfigError(f"{key} entries must be non-empty strings")
        out.append(item)
    return out


def _parse_parent(raw: object, index: int) -> ParentZone:
    item = _require_mapping(raw, f"parent_zones[{index}]")
    _unknown(set(item), _PARENT_KEYS, f"parent_zones[{index}]")
    if "name" not in item:
        raise ConfigError(f"parent_zones[{index}].name is required")
    name = normalise_domain(item["name"], what=f"parent_zones[{index}].name")
    parent_ns = tuple(
        normalise_domain(ns, what=f"parent_zones[{index}].parent_ns")
        for ns in _string_list(item.get("parent_ns"), f"parent_zones[{index}].parent_ns"))
    for ns in parent_ns:
        if not hostname_ok(ns):
            raise ConfigError(f"parent_zones[{index}].parent_ns has invalid hostname {ns}")
    knot_socket = item.get("knot_socket")
    server = item.get("server")
    tsig = item.get("tsig_key_file")
    port = _positive_int(item.get("port"), f"parent_zones[{index}].port", 53, minimum=1)
    if knot_socket and (server or tsig):
        raise ConfigError(f"parent_zones[{index}] must set either knot_socket or RFC 2136 server")
    if knot_socket:
        if not isinstance(knot_socket, str) or not knot_socket.strip():
            raise ConfigError(f"parent_zones[{index}].knot_socket must be a path")
        return ParentZone(name=name, parent_ns=parent_ns, knot_socket=knot_socket.strip())
    if not server or not isinstance(server, str) or not server.strip():
        raise ConfigError(f"parent_zones[{index}] requires knot_socket or server")
    if tsig is not None and (not isinstance(tsig, str) or not tsig.strip()):
        raise ConfigError(f"parent_zones[{index}].tsig_key_file must be a path")
    host = server.strip()
    if host.startswith("[") and "]" in host:
        raise ConfigError(f"parent_zones[{index}].server must be a hostname or address")
    if host.count(":") == 1 and not host.replace(":", "").replace(".", "").isdigit():
        # hostname:port
        host_part, port_part = host.rsplit(":", 1)
        if port_part.isdigit():
            host = host_part
            port = int(port_part)
    return ParentZone(
        name=name,
        parent_ns=parent_ns,
        server=host,
        port=port,
        tsig_key_file=tsig.strip() if isinstance(tsig, str) else None,
    )


def _parse_provider(raw: object, index: int) -> VettedProvider:
    item = _require_mapping(raw, f"vetted_providers[{index}]")
    _unknown(set(item), _PROVIDER_KEYS, f"vetted_providers[{index}]")
    for key in ("id", "name", "ns", "upload_url"):
        if key not in item:
            raise ConfigError(f"vetted_providers[{index}].{key} is required")
    ident = item["id"]
    name = item["name"]
    upload = item["upload_url"]
    if not isinstance(ident, str) or not ident.strip():
        raise ConfigError(f"vetted_providers[{index}].id must be a string")
    if not isinstance(name, str) or not name.strip():
        raise ConfigError(f"vetted_providers[{index}].name must be a string")
    if not isinstance(upload, str) or not upload.strip():
        raise ConfigError(f"vetted_providers[{index}].upload_url must be a string")
    ns = tuple(
        normalise_domain(entry, what=f"vetted_providers[{index}].ns")
        for entry in _string_list(item["ns"], f"vetted_providers[{index}].ns"))
    return VettedProvider(id=ident.strip(), name=name.strip(), ns=ns, upload_url=upload.strip())


def load_settings(path: Path | None = None, *, data_dir: Path | None = None) -> Settings:
    """Load and validate configuration. Raises ``ConfigError`` on failure."""

    config_path = path or CONFIG_PATH
    root = data_dir or DATA_DIR
    if not config_path.is_file():
        raise ConfigError(f"missing required configuration file {config_path}")
    try:
        loaded = yaml.safe_load(config_path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise ConfigError(f"config.yaml is not valid YAML: {exc}") from exc
    if loaded is None:
        loaded = {}
    mapping = _require_mapping(loaded, "config.yaml")
    _unknown(set(mapping), _TOP_KEYS, "config")
    if "parent_zones" not in mapping:
        raise ConfigError("missing required setting parent_zones")
    if "vetted_providers" not in mapping:
        raise ConfigError("missing required setting vetted_providers")
    parents_raw = mapping["parent_zones"]
    providers_raw = mapping["vetted_providers"]
    if not isinstance(parents_raw, list) or not parents_raw:
        raise ConfigError("parent_zones must be a non-empty list")
    if not isinstance(providers_raw, list) or not providers_raw:
        raise ConfigError("vetted_providers must be a non-empty list")
    parents = tuple(_parse_parent(item, index) for index, item in enumerate(parents_raw))
    providers = tuple(_parse_provider(item, index) for index, item in enumerate(providers_raw))
    names = [zone.name for zone in parents]
    if len(set(names)) != len(names):
        raise ConfigError("parent_zones names must be unique")
    ids = [provider.id for provider in providers]
    if len(set(ids)) != len(ids):
        raise ConfigError("vetted_providers ids must be unique")

    secret_file = mapping.get("pow_hmac_secret_file")
    if secret_file is None:
        secret_path = root / "etc" / "pow.key"
    else:
        if not isinstance(secret_file, str) or not secret_file.strip():
            raise ConfigError("pow_hmac_secret_file must be a path")
        secret_path = Path(secret_file.strip())

    reserved_raw = mapping.get("reserved_names", DEFAULT_RESERVED)
    if not isinstance(reserved_raw, list):
        raise ConfigError("reserved_names must be a list")
    reserved = []
    for item in reserved_raw:
        if not isinstance(item, str) or not item.strip():
            raise ConfigError("reserved_names entries must be strings")
        reserved.append(strip_dot(item).lower())

    proxies_raw = mapping.get("trusted_proxies", [])
    if proxies_raw is None:
        proxies_raw = []
    if not isinstance(proxies_raw, list):
        raise ConfigError("trusted_proxies must be a list")
    proxies = []
    for item in proxies_raw:
        if not isinstance(item, str):
            raise ConfigError("trusted_proxies entries must be CIDR strings")
        try:
            ipaddress.ip_network(item, strict=False)
        except ValueError as exc:
            raise ConfigError(f"trusted_proxies has invalid CIDR {item}") from exc
        proxies.append(item)

    resolver = mapping.get("resolver_base_url", DEFAULT_RESOLVER)
    if not isinstance(resolver, str) or not resolver.strip():
        raise ConfigError("resolver_base_url must be a URL")

    log_level = parse_log_level(mapping.get("log_level", DEFAULT_LOG_LEVEL))
    settings = Settings(
        parent_zones=parents,
        vetted_providers=providers,
        pow_hmac_secret_file=secret_path,
        pow_difficulty=_positive_int(mapping.get("pow_difficulty"),
                                     "pow_difficulty",
                                     DEFAULT_POW_DIFFICULTY,
                                     minimum=1),
        pow_ttl_seconds=_positive_int(mapping.get("pow_ttl_seconds"), "pow_ttl_seconds", DEFAULT_POW_TTL, minimum=1),
        recover_challenge_ttl_seconds=_positive_int(
            mapping.get("recover_challenge_ttl_seconds"),
            "recover_challenge_ttl_seconds",
            DEFAULT_RECOVER_TTL,
            minimum=1,
        ),
        lease_days=_positive_int(mapping.get("lease_days"), "lease_days", DEFAULT_LEASE_DAYS, minimum=1),
        renew_cooldown_days=_positive_int(
            mapping.get("renew_cooldown_days"),
            "renew_cooldown_days",
            DEFAULT_RENEW_COOLDOWN_DAYS,
            minimum=0,
        ),
        quarantine_days=_positive_int(
            mapping.get("quarantine_days"),
            "quarantine_days",
            DEFAULT_QUARANTINE_DAYS,
            minimum=0,
        ),
        reserved_names=tuple(reserved),
        resolver_base_url=resolver.strip(),
        trusted_proxies=tuple(proxies),
        log_level=log_level,
        db_path=root / "registry.db",
        data_dir=root,
    )
    set_log_level(settings.log_level)
    return settings


def load_checked() -> Settings:
    """Load settings or raise ``ConfigError`` with a single clear message."""

    return load_settings()


def ensure_pow_secret(path: Path) -> bytes:
    """Return the 32-byte HMAC secret, creating the file when absent."""

    path.parent.mkdir(parents=True, exist_ok=True)
    if path.is_file():
        data = path.read_bytes()
        if len(data) < 32:
            raise ConfigError(f"{path} must contain at least 32 bytes")
        return data[:32] if len(data) == 32 else data
    secret = os.urandom(32)
    path.write_bytes(secret)
    os.chmod(path, 0o600)
    return secret
