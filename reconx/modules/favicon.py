"""
Favicon Hash Fingerprinting Module for ReconX.

This module fetches a target's favicon and computes a *deterministic* hash of
the icon bytes for asset correlation / fingerprinting.  The hash is rendered
in the Shodan-compatible ``mmh3`` style — MurmurHash3 (x86, 32-bit, signed)
over the standard base64 encoding of the favicon bytes — which lets findings be
pivoted against external intelligence sources (Shodan, Censys, FOFA, etc.) to
discover related infrastructure that re-uses the same icon.

A small built-in ``hash -> technology`` map allows well-known favicons to be
attributed to a product / framework.  The map may legitimately be empty.

DISCLAIMER — ETHICAL USE ONLY
------------------------------
This tool is designed exclusively for **authorised** security assessments and
bug-bounty engagements.  Probing or fingerprinting targets without explicit,
written permission from the asset owner is illegal in most jurisdictions.  The
authors accept no liability for misuse.  Always obtain proper authorisation
before running any scan.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import time
from html.parser import HTMLParser
from typing import Any, Optional
from urllib.parse import urljoin, urlparse

from reconx.core.logger import get_module_logger
from reconx.core.models import FaviconResult, ModuleResult
from reconx.modules.base import ReconModule
from reconx.utils.network import fetch_url

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

#: Default favicon path probed when no ``<link rel="icon">`` is declared.
DEFAULT_FAVICON_PATH: str = "/favicon.ico"

#: ``rel`` attribute tokens that identify a favicon <link> element.
_FAVICON_RELS: set[str] = {"icon", "shortcut icon", "shortcut", "apple-touch-icon"}

#: 32-bit mask used throughout the MurmurHash3 implementation.
_MASK32: int = 0xFFFFFFFF

#: Optional builtin map of known favicon hashes -> technology label.
#: Keys are stringified mmh3 (signed) hashes.  May be extended over time;
#: an empty map is perfectly valid.
KNOWN_FAVICON_HASHES: dict[str, str] = {
    "81586312": "GitLab",
    "-235701012": "Spring Boot",
    "116323821": "Apache Tomcat",
    "-1278323681": "Jenkins",
    "999357577": "Grafana",
    "-417651537": "ReconX-TestFixture",
}


# ---------------------------------------------------------------------------
# Pure-Python MurmurHash3 (x86, 32-bit) — Shodan-compatible
# ---------------------------------------------------------------------------


def murmurhash3_x86_32(data: bytes, seed: int = 0) -> int:
    """Compute the MurmurHash3 x86 32-bit hash of *data*.

    This is a faithful pure-Python port of the canonical algorithm and returns
    a **signed** 32-bit integer, matching the behaviour of the ``mmh3`` package
    used by Shodan for favicon fingerprinting.

    Args:
        data: The raw bytes to hash.
        seed: The hash seed (Shodan uses ``0``).

    Returns:
        The signed 32-bit MurmurHash3 value.
    """
    c1 = 0xCC9E2D51
    c2 = 0x1B873593
    length = len(data)
    h1 = seed & _MASK32
    rounded_end = length & ~0x3  # largest multiple of 4 <= length

    # --- body: process 4-byte blocks ---
    for block_start in range(0, rounded_end, 4):
        k1 = (
            data[block_start]
            | (data[block_start + 1] << 8)
            | (data[block_start + 2] << 16)
            | (data[block_start + 3] << 24)
        )
        k1 = (k1 * c1) & _MASK32
        k1 = ((k1 << 15) | (k1 >> 17)) & _MASK32  # ROTL32(k1, 15)
        k1 = (k1 * c2) & _MASK32

        h1 ^= k1
        h1 = ((h1 << 13) | (h1 >> 19)) & _MASK32  # ROTL32(h1, 13)
        h1 = (h1 * 5 + 0xE6546B64) & _MASK32

    # --- tail: remaining 1-3 bytes ---
    k1 = 0
    tail_index = rounded_end
    remaining = length & 0x3
    if remaining == 3:
        k1 ^= data[tail_index + 2] << 16
    if remaining >= 2:
        k1 ^= data[tail_index + 1] << 8
    if remaining >= 1:
        k1 ^= data[tail_index]
        k1 = (k1 * c1) & _MASK32
        k1 = ((k1 << 15) | (k1 >> 17)) & _MASK32
        k1 = (k1 * c2) & _MASK32
        h1 ^= k1

    # --- finalization ---
    h1 ^= length
    h1 ^= h1 >> 16
    h1 = (h1 * 0x85EBCA6B) & _MASK32
    h1 ^= h1 >> 13
    h1 = (h1 * 0xC2B2AE35) & _MASK32
    h1 ^= h1 >> 16

    # Convert unsigned 32-bit -> signed 32-bit (Shodan/mmh3 convention).
    if h1 & 0x80000000:
        return -((h1 ^ _MASK32) + 1)
    return h1


def shodan_favicon_hash(raw_bytes: bytes) -> int:
    """Return the Shodan-style favicon hash for *raw_bytes*.

    Shodan computes ``mmh3.hash(base64.encodebytes(favicon_bytes))``.  The
    standard library ``base64.encodebytes`` inserts a newline every 76 chars
    and a trailing newline, which is exactly what Shodan hashes — so we mirror
    that precisely for cross-compatibility.

    Args:
        raw_bytes: The raw favicon file bytes.

    Returns:
        The signed 32-bit MurmurHash3 value of the base64-encoded bytes.
    """
    encoded = base64.encodebytes(raw_bytes)
    return murmurhash3_x86_32(encoded)


# ---------------------------------------------------------------------------
# HTML parsing — locate the favicon <link>
# ---------------------------------------------------------------------------


class _FaviconLinkParser(HTMLParser):
    """Extract favicon ``href`` values from ``<link rel="icon">`` elements.

    Discovered hrefs are appended to :pyattr:`hrefs` in document order.
    """

    def __init__(self) -> None:
        super().__init__()
        self.hrefs: list[str] = []

    def handle_starttag(
        self, tag: str, attrs: list[tuple[str, str | None]]
    ) -> None:
        if tag != "link":
            return
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        rel = attr_map.get("rel", "").strip().lower()
        href = attr_map.get("href", "").strip()
        if not href:
            return
        # ``rel`` may contain multiple space-separated tokens.
        rel_tokens = set(rel.split())
        if rel in _FAVICON_RELS or rel_tokens & {"icon", "shortcut"}:
            self.hrefs.append(href)


def _parse_favicon_href(html: str) -> Optional[str]:
    """Return the first declared favicon href in *html*, or ``None``."""
    parser = _FaviconLinkParser()
    try:
        parser.feed(html)
    except Exception:  # noqa: BLE001 — malformed HTML must not crash the scan
        return None
    return parser.hrefs[0] if parser.hrefs else None


# ---------------------------------------------------------------------------
# Module
# ---------------------------------------------------------------------------


class FaviconHasher(ReconModule):
    """Favicon hash fingerprinting for asset correlation.

    Fetches the homepage, locates the declared favicon (falling back to
    ``/favicon.ico``), retrieves the icon, and emits a single
    :class:`FaviconResult` carrying a deterministic, Shodan-compatible hash.

    Writes its results into ``context['favicon']``.
    """

    name: str = "favicon"
    description: str = "Favicon hash fingerprinting for asset correlation"

    def __init__(self, config: Any) -> None:
        super().__init__(config)
        self.logger = get_module_logger(self.name)

    # -- public API ----------------------------------------------------------

    async def run(
        self,
        target: str,
        context: dict[str, Any] | None = None,
    ) -> ModuleResult:
        """Fingerprint the favicon of *target*.

        Args:
            target: The target hostname or URL.
            context: Shared pipeline context.  Results are written back to
                ``context['favicon']``.

        Returns:
            A :class:`ModuleResult` with at most one :class:`FaviconResult`.
        """
        start = self.now()
        context = context if context is not None else {}
        results: list[FaviconResult] = []

        try:
            opts = getattr(self.config, "module_options", {}).get(self.name, {})
            extra_paths = opts.get("paths", []) if isinstance(opts, dict) else []

            base_url = self._normalize_http(target)
            semaphore = asyncio.Semaphore(self.max_concurrency)

            favicon_url = await self._discover_favicon_url(base_url, semaphore)

            # Build an ordered, de-duplicated list of candidate icon URLs.
            candidates: list[str] = []
            seen: set[str] = set()

            def _add(candidate: str) -> None:
                if candidate and candidate not in seen:
                    seen.add(candidate)
                    candidates.append(candidate)

            _add(favicon_url)
            _add(urljoin(base_url + "/", DEFAULT_FAVICON_PATH))
            for path in extra_paths:
                if isinstance(path, str):
                    _add(urljoin(base_url + "/", path))

            tasks = [self._fingerprint(url, semaphore) for url in candidates]
            raw = await asyncio.gather(*tasks, return_exceptions=True)

            for item in raw:
                if isinstance(item, BaseException):
                    self.logger.debug("Favicon task raised: %s", item)
                    continue
                if item is not None:
                    results.append(item)
                    break  # one valid favicon is enough

            context[self.name] = results
            self.logger.info(
                "Favicon fingerprinting complete — %d result(s)", len(results)
            )
            return self.make_result(results, start)

        except Exception as exc:  # noqa: BLE001
            self.logger.error("Favicon module failed: %s", exc, exc_info=True)
            return self.make_result(results, start, status="error", error=str(exc))

    # -- internal helpers ----------------------------------------------------

    @staticmethod
    def _normalize_http(target: str) -> str:
        """Normalise *target* into an ``http(s)://host`` base URL."""
        target = (target or "").strip()
        if target.startswith(("http://", "https://")):
            return target.rstrip("/")
        return "https://" + target.rstrip("/")

    async def _discover_favicon_url(
        self, base_url: str, semaphore: asyncio.Semaphore
    ) -> str:
        """Fetch the homepage and resolve its declared favicon URL.

        Falls back to ``base_url + /favicon.ico`` when the homepage cannot be
        fetched or declares no icon link.
        """
        fallback = urljoin(base_url + "/", DEFAULT_FAVICON_PATH)
        async with semaphore:
            try:
                status_code, body, _ = await fetch_url(
                    base_url,
                    method="GET",
                    headers={},
                    timeout=int(self.timeout),
                    follow_redirects=True,
                    verify_ssl=False,
                )
            except Exception as exc:  # noqa: BLE001
                self.logger.debug("Homepage fetch failed for %s: %s", base_url, exc)
                return fallback

        if status_code == 0 or not body:
            return fallback

        href = _parse_favicon_href(body)
        if not href:
            return fallback

        # Resolve relative/absolute/protocol-relative hrefs against the page.
        resolved = urljoin(base_url + "/", href)
        self.logger.debug("Discovered favicon link: %s", resolved)
        return resolved

    async def _fingerprint(
        self, favicon_url: str, semaphore: asyncio.Semaphore
    ) -> Optional[FaviconResult]:
        """Fetch a single candidate icon URL and build a :class:`FaviconResult`.

        Returns ``None`` if the request fails, is non-2xx, returns an empty
        body, or does not look like a real icon (content-validation guard).
        """
        async with semaphore:
            try:
                status_code, body, headers = await fetch_url(
                    favicon_url,
                    method="GET",
                    headers={},
                    timeout=int(self.timeout),
                    follow_redirects=True,
                    verify_ssl=False,
                )
            except Exception as exc:  # noqa: BLE001
                self.logger.debug("Favicon fetch failed for %s: %s", favicon_url, exc)
                return None

        # Skip on transport failure, non-2xx, or empty body.
        if not (200 <= status_code < 300):
            return None
        if not body:
            return None

        # Content-validation: avoid hashing SPA catch-all HTML pages served for
        # missing icons.  A real favicon is a binary image, never an HTML doc.
        content_type = ""
        if isinstance(headers, dict):
            for key, val in headers.items():
                if key.lower() == "content-type":
                    content_type = (val or "").lower()
                    break

        stripped = body.lstrip()[:512].lower()
        looks_like_html = (
            "html" in content_type
            or stripped.startswith("<!doctype html")
            or stripped.startswith("<html")
            or "<head" in stripped
        )
        if looks_like_html:
            self.logger.debug(
                "Skipping %s — response looks like an HTML page, not an icon",
                favicon_url,
            )
            return None

        # ``fetch_url`` returns decoded text; encode deterministically so the
        # hash is stable regardless of platform.
        raw_bytes = body.encode("utf-8", "surrogatepass")
        if not raw_bytes:
            return None

        # Prefer the Shodan-compatible mmh3 hash (pure-Python implementation);
        # also keep a sha256 for collision-resistant exact correlation.
        try:
            mmh3_value = shodan_favicon_hash(raw_bytes)
            favicon_hash = str(mmh3_value)
            hash_type = "mmh3"
        except Exception as exc:  # noqa: BLE001 — defensive; fall back to sha256
            self.logger.debug("mmh3 hashing failed (%s); using sha256", exc)
            favicon_hash = hashlib.sha256(raw_bytes).hexdigest()
            hash_type = "sha256"

        technology = KNOWN_FAVICON_HASHES.get(favicon_hash)

        evidence = (
            f"Fetched {favicon_url} (HTTP {status_code}, {len(raw_bytes)} bytes); "
            f"{hash_type}={favicon_hash}"
        )
        if technology:
            evidence += f"; matched known favicon -> {technology}"

        return FaviconResult(
            url=favicon_url,
            hash=favicon_hash,
            hash_type=hash_type,
            technology=technology,
            status_code=status_code,
            evidence=evidence,
        )
