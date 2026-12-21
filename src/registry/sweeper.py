"""Expiry and optional post-drop quarantine sweeper."""

from __future__ import annotations

import time

from registry.config import SWEEP_INTERVAL_SECONDS, Settings, ensure_pow_secret, load_settings
from registry.logutil import log, set_ident
from registry.parent import ParentError, backend_for
from registry.store import Store


def sweep_once(settings: Settings, store: Store, parents: dict, now: int | None = None) -> dict[str, int]:
    stamp = int(now if now is not None else time.time())
    expired = 0
    released = 0
    for row in store.list_expired_active(stamp):
        backend = parents[row.parent]
        try:
            backend.remove(row.domain)
        except ParentError as exc:
            log("err", "failed to drop expired domain from parent", domain=row.domain, error=str(exc))
            continue
        if settings.quarantine_days > 0:
            row.status = "quarantined"
            row.quarantine_until = stamp + settings.quarantine_days * 86400
            store.update_domain(row)
        else:
            store.delete_domain(row.domain)
        expired += 1
        log("info", "expired", domain=row.domain, quarantined=settings.quarantine_days > 0)
    for row in store.list_quarantine_due(stamp):
        store.delete_domain(row.domain)
        released += 1
        log("info", "quarantine ended", domain=row.domain)
    store.prune_spent(stamp)
    return {"expired": expired, "released": released}


def run_forever() -> None:
    set_ident("registry-sweeper")
    settings = load_settings()
    ensure_pow_secret(settings.pow_hmac_secret_file)
    store = Store(settings.db_path)
    parents = {zone.name: backend_for(zone) for zone in settings.parent_zones}
    log("info", "sweeper started", interval=SWEEP_INTERVAL_SECONDS)
    while True:
        try:
            sweep_once(settings, store, parents)
        except Exception as exc:
            log("err", "sweeper failed", error=str(exc))
        time.sleep(SWEEP_INTERVAL_SECONDS)


if __name__ == "__main__":
    run_forever()
