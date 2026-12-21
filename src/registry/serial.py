"""RFC 1982 serial number arithmetic."""

from __future__ import annotations

SERIAL_MAX = 0xFFFFFFFF
SERIAL_HALF = 0x80000000


def serial_gt(candidate: int, previous: int) -> bool:
    """True when ``candidate`` is strictly greater than ``previous`` (RFC 1982)."""

    a = int(candidate) & SERIAL_MAX
    b = int(previous) & SERIAL_MAX
    if a == b:
        return False
    return ((a - b) & SERIAL_MAX) < SERIAL_HALF
