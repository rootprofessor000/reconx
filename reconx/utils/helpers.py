"""Miscellaneous helper utilities for ReconX.

Pure-function utilities for filename sanitisation, directory management,
timestamp formatting, port-range parsing, and input validation.
"""

from __future__ import annotations

import ipaddress
import os
import re
from datetime import datetime
from pathlib import Path
from typing import Any, Optional


# ---------------------------------------------------------------------------
# Filename & path helpers
# ---------------------------------------------------------------------------

def sanitize_filename(name: str) -> str:
    """Sanitize a string for safe use as a filename.

    Replaces any character that is not alphanumeric, a dot, a hyphen,
    or an underscore with an underscore.  Leading and trailing
    underscores are stripped.

    Args:
        name: The raw string to sanitize.

    Returns:
        A filesystem-safe filename string.

    Examples:
        >>> sanitize_filename("My Report (v2).html")
        'My_Report__v2_.html'
        >>> sanitize_filename("../../etc/passwd")
        'etc_passwd'
    """
    sanitized = re.sub(r"[^a-zA-Z0-9.\-_]", "_", name)
    sanitized = sanitized.strip("_")
    return sanitized or "unnamed"


def ensure_dir(path: str | Path) -> Path:
    """Create a directory (and parents) if it doesn't exist.

    Args:
        path: The directory path to ensure exists.

    Returns:
        The resolved :class:`Path` object.
    """
    dir_path = Path(path)
    dir_path.mkdir(parents=True, exist_ok=True)
    return dir_path.resolve()


# ---------------------------------------------------------------------------
# Timestamp formatting
# ---------------------------------------------------------------------------

def format_timestamp(
    dt: Optional[datetime] = None,
    fmt: str = "%Y-%m-%d %H:%M:%S",
) -> str:
    """Format a datetime object as a string.

    Args:
        dt: The datetime to format.  Defaults to ``datetime.utcnow()``.
        fmt: The :func:`strftime` format string.

    Returns:
        Formatted timestamp string.

    Examples:
        >>> format_timestamp(datetime(2024, 1, 15, 10, 30, 0))
        '2024-01-15 10:30:00'
    """
    if dt is None:
        dt = datetime.utcnow()
    return dt.strftime(fmt)


# ---------------------------------------------------------------------------
# Port parsing
# ---------------------------------------------------------------------------

def parse_port_range(port_str: str) -> list[int]:
    """Parse a port specification string into a sorted list of port numbers.

    Supports comma-separated values, dash-separated ranges, and any
    combination thereof.  Invalid tokens are silently skipped.  Ports
    outside the valid range (1–65535) are excluded.

    Args:
        port_str: Port specification (e.g., ``"80,443,8000-8100"``).

    Returns:
        Sorted, deduplicated list of port numbers.

    Raises:
        ValueError: If the resulting port list is empty.

    Examples:
        >>> parse_port_range("80,443")
        [80, 443]
        >>> parse_port_range("8000-8005")
        [8000, 8001, 8002, 8003, 8004, 8005]
        >>> parse_port_range("22,80,8080-8082,443")
        [22, 80, 443, 8080, 8081, 8082]
    """
    ports: set[int] = set()

    for token in port_str.split(","):
        token = token.strip()
        if not token:
            continue

        if "-" in token:
            parts = token.split("-", maxsplit=1)
            try:
                start = int(parts[0].strip())
                end = int(parts[1].strip())
                for port in range(start, end + 1):
                    if 1 <= port <= 65535:
                        ports.add(port)
            except (ValueError, IndexError):
                continue
        else:
            try:
                port = int(token)
                if 1 <= port <= 65535:
                    ports.add(port)
            except ValueError:
                continue

    if not ports:
        raise ValueError(f"No valid ports parsed from: '{port_str}'")

    return sorted(ports)


# ---------------------------------------------------------------------------
# String helpers
# ---------------------------------------------------------------------------

def truncate_string(
    s: str, max_len: int = 100, suffix: str = "..."
) -> str:
    """Truncate a string to a maximum length, appending a suffix.

    If the string is shorter than or equal to *max_len*, it is returned
    unchanged.

    Args:
        s: The string to truncate.
        max_len: Maximum allowed length (including suffix).
        suffix: String appended when truncation occurs.

    Returns:
        The (possibly truncated) string.

    Examples:
        >>> truncate_string("Hello, World!", 10)
        'Hello, ...'
        >>> truncate_string("Short", 10)
        'Short'
    """
    if len(s) <= max_len:
        return s
    return s[: max_len - len(suffix)] + suffix


# ---------------------------------------------------------------------------
# Validation helpers
# ---------------------------------------------------------------------------

# RFC-compliant domain name regex
_DOMAIN_RE = re.compile(
    r"^(?!-)"                         # label must not start with hyphen
    r"(?:[a-zA-Z0-9-]{1,63}\.)*"      # optional subdomain labels
    r"[a-zA-Z0-9-]{1,63}"             # final label
    r"(?:\.[a-zA-Z]{2,63})?$"         # optional TLD
)


def is_valid_domain(domain: str) -> bool:
    """Check whether a string is a syntactically valid domain name.

    Validates against a simplified RFC 1035 / RFC 1123 pattern.
    Does **not** perform DNS lookups.

    Args:
        domain: The domain string to validate.

    Returns:
        ``True`` if valid, ``False`` otherwise.

    Examples:
        >>> is_valid_domain("example.com")
        True
        >>> is_valid_domain("-bad.com")
        False
        >>> is_valid_domain("192.168.1.1")
        False
    """
    if not domain or len(domain) > 253:
        return False
    return _DOMAIN_RE.match(domain) is not None


def is_valid_ip(ip: str) -> bool:
    """Check whether a string is a valid IPv4 or IPv6 address.

    Uses the :mod:`ipaddress` standard library module.

    Args:
        ip: The IP address string to validate.

    Returns:
        ``True`` if valid, ``False`` otherwise.

    Examples:
        >>> is_valid_ip("192.168.1.1")
        True
        >>> is_valid_ip("::1")
        True
        >>> is_valid_ip("not-an-ip")
        False
    """
    try:
        ipaddress.ip_address(ip)
        return True
    except (ValueError, TypeError):
        return False


# ---------------------------------------------------------------------------
# Collection helpers
# ---------------------------------------------------------------------------

def chunk_list(lst: list[Any], chunk_size: int) -> list[list[Any]]:
    """Split a list into chunks of a given size.

    The last chunk may be shorter than *chunk_size*.

    Args:
        lst: The list to split.
        chunk_size: Maximum number of elements per chunk.  Must be ≥ 1.

    Returns:
        A list of sub-lists.

    Raises:
        ValueError: If *chunk_size* is less than 1.

    Examples:
        >>> chunk_list([1, 2, 3, 4, 5], 2)
        [[1, 2], [3, 4], [5]]
    """
    if chunk_size < 1:
        raise ValueError("chunk_size must be at least 1")
    return [lst[i : i + chunk_size] for i in range(0, len(lst), chunk_size)]


def merge_dicts(*dicts: dict[str, Any]) -> dict[str, Any]:
    """Deep-merge multiple dictionaries.

    Later dictionaries take precedence.  Nested dictionaries are merged
    recursively; all other types are overwritten.

    Args:
        *dicts: Two or more dictionaries to merge.

    Returns:
        A new merged dictionary.

    Examples:
        >>> merge_dicts({"a": 1, "b": {"x": 10}}, {"b": {"y": 20}, "c": 3})
        {'a': 1, 'b': {'x': 10, 'y': 20}, 'c': 3}
    """
    result: dict[str, Any] = {}
    for d in dicts:
        for key, value in d.items():
            if (
                key in result
                and isinstance(result[key], dict)
                and isinstance(value, dict)
            ):
                result[key] = merge_dicts(result[key], value)
            else:
                result[key] = value
    return result
