"""Domain name normalisation.

API names, configuration, and logs never carry a trailing dot.
Inputs are trimmed, converted to lowercase ASCII with IDNA UTS #46,
and stored without a trailing dot. DNS wire operations add the root
label internally.
"""

from __future__ import annotations

import re

import idna

from registry.errors import invalid_name

_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_HOST_LABEL = re.compile(r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$")


def strip_dot(name: str) -> str:
    """Return ``name`` without a single trailing dot."""

    text = name.strip()
    if text.endswith("."):
        return text[:-1]
    return text


def display_name(name: str) -> str:
    """User-facing form of a DNS name, without a trailing dot."""

    return strip_dot(name).lower()


def normalise_domain(text: object, *, what: str = "domain") -> str:
    """Normalise a domain name to lowercase ASCII without a trailing dot."""

    if not isinstance(text, str):
        raise invalid_name(f"{what} must be a string")
    raw = text.strip()
    if not raw:
        raise invalid_name(f"{what} is empty")
    if raw.endswith("."):
        raw = raw[:-1]
    if not raw or ".." in raw or raw.startswith(".") or "/" in raw or " " in raw:
        raise invalid_name(f"{what} is not a valid domain name")
    try:
        ascii_name = idna.encode(raw, uts46=True, transitional=False).decode("ascii")
    except idna.IDNAError as exc:
        raise invalid_name(f"{what} is not a valid domain name") from exc
    ascii_name = ascii_name.lower()
    if len(ascii_name) > 253:
        raise invalid_name(f"{what} is longer than 253 characters")
    labels = ascii_name.split(".")
    if any(not label for label in labels):
        raise invalid_name(f"{what} is not a valid domain name")
    return ascii_name


def child_label_ok(label: str) -> bool:
    """True when ``label`` is a permitted registry child label."""

    return bool(_LABEL.fullmatch(label)) and 1 <= len(label) <= 63


def hostname_ok(name: str) -> bool:
    """True when ``name`` is a hostname of one or more labels."""

    labels = name.split(".")
    if not labels or any(not _HOST_LABEL.fullmatch(label) for label in labels):
        return False
    return len(name) <= 253


def wire_name(name: str) -> str:
    """Absolute DNS form used only for wire operations."""

    return strip_dot(name) + "."
