"""Domain availability and name policy."""

from __future__ import annotations

from registry.errors import domain_reserved, invalid_name
from registry.names import child_label_ok, normalise_domain
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from registry.store import DomainRow, Store
    from registry.config import Settings


def classify_name(settings: Settings, raw: object) -> tuple[str | None, str | None, str | None]:
    """Return ``(domain, parent, reason)``.

    ``reason`` is ``invalid_name`` or ``reserved`` when the name cannot be
    registered. Otherwise both are ``None`` and ``domain`` is normalised.
    """

    try:
        domain = normalise_domain(raw)
    except Exception:
        return None, None, "invalid_name"
    parent = settings.parent_for(domain)
    if parent is None:
        return domain, None, "invalid_name"
    label = domain.split(".")[0]
    if not child_label_ok(label):
        return domain, parent.name, "invalid_name"
    if label in settings.reserved_names:
        return domain, parent.name, "reserved"
    return domain, parent.name, None


def require_registerable(settings: Settings, raw: object) -> tuple[str, str]:
    domain, parent, reason = classify_name(settings, raw)
    if reason == "invalid_name" or domain is None or parent is None:
        raise invalid_name("domain must be a single-label child of a configured parent zone")
    if reason == "reserved":
        raise domain_reserved("domain is reserved")
    return domain, parent


def availability(store: Store, domain: str) -> str | None:
    """Return ``registered``, ``quarantined``, or ``None`` when free."""

    row = store.get_domain(domain)
    if row is None:
        return None
    if row.status == "quarantined":
        return "quarantined"
    return "registered"


def check_payload(settings: Settings, store: Store, raw_domain: object) -> dict[str, object]:
    domain, _parent, reason = classify_name(settings, raw_domain)
    shown = domain if domain is not None else (raw_domain.strip() if isinstance(raw_domain, str) else "")
    if reason == "invalid_name":
        return {"domain": shown, "available": False, "reason": "invalid_name"}
    if reason == "reserved":
        return {"domain": domain, "available": False, "reason": "reserved"}
    taken = availability(store, domain or "")
    if taken:
        return {"domain": domain, "available": False, "reason": taken}
    return {"domain": domain, "available": True, "reason": None}


def active_row(store: Store, domain: str, now: int) -> DomainRow | None:
    row = store.get_domain(domain)
    if row is None or row.status != "active" or row.expires_at <= now:
        return None
    return row
