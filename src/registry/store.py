"""SQLite persistence for domains, spent request ids, and rate limits."""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from dataclasses import dataclass
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS domains (
    domain TEXT PRIMARY KEY,
    parent TEXT NOT NULL,
    status TEXT NOT NULL,
    ns_json TEXT NOT NULL,
    ds_json TEXT NOT NULL,
    last_soa_serial INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    last_renewed_at INTEGER,
    expires_at INTEGER NOT NULL,
    quarantine_until INTEGER
);
CREATE TABLE IF NOT EXISTS spent_challenges (
    request_id TEXT PRIMARY KEY,
    expires_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS rate_limits (
    bucket TEXT PRIMARY KEY,
    window_start INTEGER NOT NULL,
    count INTEGER NOT NULL
);
"""


@dataclass
class DomainRow:
    domain: str
    parent: str
    status: str
    ns: list[str]
    ds: list[str]
    last_soa_serial: int
    created_at: int
    last_renewed_at: int | None
    expires_at: int
    quarantine_until: int | None


class Store:
    """WAL-mode SQLite store."""

    def __init__(self, path: Path | str) -> None:
        self.path = str(path)
        self._lock = threading.Lock()
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(self.path, check_same_thread=False, timeout=30)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA foreign_keys=ON")
        self._conn.execute("PRAGMA busy_timeout=30000")
        self._conn.executescript(SCHEMA)
        self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def ping(self) -> None:
        with self._lock:
            self._conn.execute("SELECT 1").fetchone()

    def get_domain(self, domain: str) -> DomainRow | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM domains WHERE domain = ?", (domain, )).fetchone()
        return _row_to_domain(row) if row else None

    def insert_domain(self, row: DomainRow) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO domains (
                    domain, parent, status, ns_json, ds_json, last_soa_serial,
                    created_at, last_renewed_at, expires_at, quarantine_until
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    row.domain,
                    row.parent,
                    row.status,
                    json.dumps(row.ns),
                    json.dumps(row.ds),
                    row.last_soa_serial,
                    row.created_at,
                    row.last_renewed_at,
                    row.expires_at,
                    row.quarantine_until,
                ),
            )
            self._conn.commit()

    def delete_domain(self, domain: str) -> None:
        with self._lock:
            self._conn.execute("DELETE FROM domains WHERE domain = ?", (domain, ))
            self._conn.commit()

    def update_domain(self, row: DomainRow) -> None:
        with self._lock:
            self._conn.execute(
                """
                UPDATE domains SET
                    parent = ?, status = ?, ns_json = ?, ds_json = ?,
                    last_soa_serial = ?, last_renewed_at = ?, expires_at = ?,
                    quarantine_until = ?
                WHERE domain = ?
                """,
                (
                    row.parent,
                    row.status,
                    json.dumps(row.ns),
                    json.dumps(row.ds),
                    row.last_soa_serial,
                    row.last_renewed_at,
                    row.expires_at,
                    row.quarantine_until,
                    row.domain,
                ),
            )
            self._conn.commit()

    def list_expired_active(self, now: int) -> list[DomainRow]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM domains WHERE status = 'active' AND expires_at <= ?",
                (now, ),
            ).fetchall()
        return [_row_to_domain(row) for row in rows]

    def list_quarantine_due(self, now: int) -> list[DomainRow]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT * FROM domains
                WHERE status = 'quarantined'
                  AND quarantine_until IS NOT NULL
                  AND quarantine_until <= ?
                """,
                (now, ),
            ).fetchall()
        return [_row_to_domain(row) for row in rows]

    def request_spent(self, request_id: str) -> bool:
        with self._lock:
            row = self._conn.execute(
                "SELECT 1 FROM spent_challenges WHERE request_id = ?",
                (request_id, ),
            ).fetchone()
        return row is not None

    def spend_request(self, request_id: str, expires_at: int) -> bool:
        """Record ``request_id``. Return False when it was already spent."""

        with self._lock:
            try:
                self._conn.execute(
                    "INSERT INTO spent_challenges (request_id, expires_at) VALUES (?, ?)",
                    (request_id, expires_at),
                )
                self._conn.commit()
                return True
            except sqlite3.IntegrityError:
                self._conn.rollback()
                return False

    def prune_spent(self, now: int) -> None:
        with self._lock:
            self._conn.execute("DELETE FROM spent_challenges WHERE expires_at <= ?", (now, ))
            self._conn.commit()

    def hit_rate_limit(self, bucket: str, limit: int, window_seconds: int, now: int | None = None) -> bool:
        """Count a hit. Return True when the bucket is over ``limit``."""

        stamp = int(now if now is not None else time.time())
        with self._lock:
            row = self._conn.execute(
                "SELECT window_start, count FROM rate_limits WHERE bucket = ?",
                (bucket, ),
            ).fetchone()
            if row is None or stamp - int(row["window_start"]) >= window_seconds:
                self._conn.execute(
                    """
                    INSERT INTO rate_limits (bucket, window_start, count)
                    VALUES (?, ?, 1)
                    ON CONFLICT(bucket) DO UPDATE SET window_start = excluded.window_start, count = 1
                    """,
                    (bucket, stamp),
                )
                self._conn.commit()
                return False
            count = int(row["count"]) + 1
            self._conn.execute(
                "UPDATE rate_limits SET count = ? WHERE bucket = ?",
                (count, bucket),
            )
            self._conn.commit()
            return count > limit

    def reserve_and_spend(self, row: DomainRow, request_id: str, challenge_expires: int) -> str | None:
        """Atomically spend ``request_id`` and insert ``row``.

        Returns ``pow_replayed``, ``domain_unavailable``, or ``None`` on success.
        """

        with self._lock:
            try:
                self._conn.execute("BEGIN IMMEDIATE")
                existing = self._conn.execute(
                    "SELECT 1 FROM spent_challenges WHERE request_id = ?",
                    (request_id, ),
                ).fetchone()
                if existing:
                    self._conn.rollback()
                    return "pow_replayed"
                taken = self._conn.execute(
                    "SELECT status FROM domains WHERE domain = ?",
                    (row.domain, ),
                ).fetchone()
                if taken:
                    self._conn.rollback()
                    return "domain_unavailable"
                self._conn.execute(
                    "INSERT INTO spent_challenges (request_id, expires_at) VALUES (?, ?)",
                    (request_id, challenge_expires),
                )
                self._conn.execute(
                    """
                    INSERT INTO domains (
                        domain, parent, status, ns_json, ds_json, last_soa_serial,
                        created_at, last_renewed_at, expires_at, quarantine_until
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        row.domain,
                        row.parent,
                        row.status,
                        json.dumps(row.ns),
                        json.dumps(row.ds),
                        row.last_soa_serial,
                        row.created_at,
                        row.last_renewed_at,
                        row.expires_at,
                        row.quarantine_until,
                    ),
                )
                self._conn.commit()
                return None
            except Exception:
                self._conn.rollback()
                raise


def _row_to_domain(row: sqlite3.Row) -> DomainRow:
    return DomainRow(
        domain=row["domain"],
        parent=row["parent"],
        status=row["status"],
        ns=json.loads(row["ns_json"]),
        ds=json.loads(row["ds_json"]),
        last_soa_serial=int(row["last_soa_serial"]),
        created_at=int(row["created_at"]),
        last_renewed_at=None if row["last_renewed_at"] is None else int(row["last_renewed_at"]),
        expires_at=int(row["expires_at"]),
        quarantine_until=None if row["quarantine_until"] is None else int(row["quarantine_until"]),
    )
