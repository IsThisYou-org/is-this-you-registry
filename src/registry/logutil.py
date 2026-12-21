"""Syslog-only application logging.

Records go to syslog. The container's busybox syslogd writes
``/opt/data/log/messages`` by default. Messages below the configured
``log_level`` are dropped. Nothing is written to stdout.
"""

from __future__ import annotations

import json
import syslog
from datetime import datetime, timezone
from typing import Any

_ORDER = (
    "debug",
    "info",
    "notice",
    "warning",
    "err",
    "crit",
    "alert",
    "emerg",
)
_ALIASES = {
    "warn": "warning",
    "error": "err",
}
_CANONICAL = {name: name for name in _ORDER}
_CANONICAL.update(_ALIASES)
_RANK = {name: index for index, name in enumerate(_ORDER)}
_ALLOWED = ", ".join(_ORDER)

_SYSLOG = {
    "debug": syslog.LOG_DEBUG,
    "info": syslog.LOG_INFO,
    "notice": syslog.LOG_NOTICE,
    "warning": syslog.LOG_WARNING,
    "err": syslog.LOG_ERR,
    "crit": syslog.LOG_CRIT,
    "alert": syslog.LOG_ALERT,
    "emerg": syslog.LOG_EMERG,
}
_PYTHON_NAME = {
    "debug": "DEBUG",
    "info": "INFO",
    "notice": "INFO",
    "warning": "WARNING",
    "err": "ERROR",
    "crit": "CRITICAL",
    "alert": "CRITICAL",
    "emerg": "CRITICAL",
}

_threshold = _RANK["info"]
_opened = False
_ident = "registry"


def parse_log_level(value: object) -> str:
    """Return the canonical syslog name for ``value``."""

    text = str(value).strip().lower()
    canonical = _CANONICAL.get(text)
    if canonical is None:
        raise ValueError(f"invalid log_level {value!r}: expected one of {_ALLOWED} "
                         "(warn and error are also accepted)")
    return canonical


def set_log_level(level: str) -> None:
    """Apply ``level`` to later ``log`` calls in this process."""

    global _threshold
    _threshold = _RANK[parse_log_level(level)]


def python_level_name(level: str) -> str:
    """Map a syslog ``log_level`` onto a Python logging level name."""

    return _PYTHON_NAME[parse_log_level(level)]


def set_ident(ident: str) -> None:
    global _ident, _opened
    _ident = ident
    _opened = False


def log(level: str, msg: str, **fields: Any) -> None:
    global _opened
    canonical = _CANONICAL.get(str(level).strip().lower())
    if canonical is not None and _RANK[canonical] < _threshold:
        return
    record = {
        "ts": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "level": canonical or level,
        "msg": msg,
    }
    for key, value in fields.items():
        if value is not None:
            record[key] = value
    line = json.dumps(record, default=str, separators=(",", ":"))
    try:
        if not _opened:
            syslog.openlog(_ident, syslog.LOG_PID, syslog.LOG_DAEMON)
            _opened = True
        priority = _SYSLOG.get(canonical or "", syslog.LOG_INFO)
        syslog.syslog(priority, line)
    except OSError:
        pass
