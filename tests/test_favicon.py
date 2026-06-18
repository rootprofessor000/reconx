"""
Tests for the Favicon Hash Fingerprinting module (reconx.modules.favicon).

All HTTP I/O is mocked via ``reconx.modules.favicon.fetch_url`` so the suite
runs fully offline and deterministically.
"""

import asyncio
from unittest.mock import AsyncMock, patch

from reconx.core.config import get_default_config
from reconx.core.models import FaviconResult
from reconx.modules.favicon import (
    FaviconHasher,
    murmurhash3_x86_32,
    shodan_favicon_hash,
)
from reconx.utils.network import FetchResult

# ---------------------------------------------------------------------------
# Fixtures / constants
# ---------------------------------------------------------------------------

# Homepage HTML that declares an explicit favicon link.
HOMEPAGE_WITH_LINK = (
    "<!doctype html><html><head>"
    '<link rel="icon" href="/assets/brand.ico">'
    "<title>Example</title></head><body>hello</body></html>"
)

# Homepage HTML with NO favicon link (forces /favicon.ico fallback).
HOMEPAGE_NO_LINK = (
    "<!doctype html><html><head><title>Example</title></head>"
    "<body>hello</body></html>"
)

# A deterministic fake icon body whose Shodan mmh3 hash is pre-computed and
# registered in KNOWN_FAVICON_HASHES as "ReconX-TestFixture".
FAKE_ICON_BODY = "FAKE_FAVICON_PNG_BYTES_v1"
FAKE_ICON_MMH3 = "-417651537"

ICON_HEADERS = {"Content-Type": "image/x-icon"}
HTML_HEADERS = {"Content-Type": "text/html; charset=utf-8"}


def _fetch(status, body, headers=None):
    return FetchResult(status, body, headers or {})


# ---------------------------------------------------------------------------
# (sanity) The pure-Python MurmurHash3 matches canonical mmh3 vectors.
# ---------------------------------------------------------------------------


def test_mmh3_known_vectors():
    """Pure-Python mmh3 reproduces the canonical mmh3 package test vectors."""
    assert murmurhash3_x86_32(b"") == 0
    assert murmurhash3_x86_32(b"foo") == -156908512
    assert murmurhash3_x86_32(b"hello") == 613153351
    # shodan hash is deterministic for our fixture.
    raw = FAKE_ICON_BODY.encode("utf-8", "surrogatepass")
    assert str(shodan_favicon_hash(raw)) == FAKE_ICON_MMH3


# ---------------------------------------------------------------------------
# (a) Clear positive detection — declared favicon, known hash -> technology.
# ---------------------------------------------------------------------------


def test_positive_detection_with_declared_link_and_known_tech():
    """Homepage declares a favicon; icon hash maps to a known technology."""

    async def fake_fetch(url, **kwargs):
        if url.endswith("/assets/brand.ico"):
            return _fetch(200, FAKE_ICON_BODY, ICON_HEADERS)
        # homepage request
        return _fetch(200, HOMEPAGE_WITH_LINK, HTML_HEADERS)

    cfg = get_default_config()
    mod = FaviconHasher(cfg)

    with patch(
        "reconx.modules.favicon.fetch_url", AsyncMock(side_effect=fake_fetch)
    ):
        res = asyncio.run(mod.run("example.com", {}))

    assert res.status == "completed"
    assert res.result_count == 1

    finding = res.results[0]
    assert isinstance(finding, FaviconResult)
    assert finding.url.endswith("/assets/brand.ico")
    assert finding.hash == FAKE_ICON_MMH3
    assert finding.hash_type == "mmh3"
    assert finding.technology == "ReconX-TestFixture"
    assert finding.status_code == 200
    assert FAKE_ICON_MMH3 in finding.evidence


def test_positive_detection_falls_back_to_default_favicon_path():
    """No declared link -> module probes /favicon.ico and still fingerprints."""

    async def fake_fetch(url, **kwargs):
        if url.endswith("/favicon.ico"):
            return _fetch(200, "SOME_OTHER_ICON_BYTES", ICON_HEADERS)
        return _fetch(200, HOMEPAGE_NO_LINK, HTML_HEADERS)

    cfg = get_default_config()
    mod = FaviconHasher(cfg)

    with patch(
        "reconx.modules.favicon.fetch_url", AsyncMock(side_effect=fake_fetch)
    ):
        res = asyncio.run(mod.run("https://example.com", {}))

    assert res.status == "completed"
    assert res.result_count == 1
    finding = res.results[0]
    assert finding.url.endswith("/favicon.ico")
    assert finding.hash_type == "mmh3"
    # Unknown icon -> no technology attribution, but still a valid hash.
    assert finding.technology is None
    assert finding.hash and finding.hash != "0"


# ---------------------------------------------------------------------------
# (b) Clean negative — favicon missing / 404 / HTML catch-all -> 0 findings.
# ---------------------------------------------------------------------------


def test_negative_no_favicon_404():
    """A 404 on every favicon candidate yields zero findings (no crash)."""

    async def fake_fetch(url, **kwargs):
        if url.rstrip("/").endswith(("example.com",)):
            return _fetch(200, HOMEPAGE_NO_LINK, HTML_HEADERS)
        # every icon path is missing
        return _fetch(404, "Not Found", {"Content-Type": "text/plain"})

    cfg = get_default_config()
    mod = FaviconHasher(cfg)

    with patch(
        "reconx.modules.favicon.fetch_url", AsyncMock(side_effect=fake_fetch)
    ):
        res = asyncio.run(mod.run("example.com", {}))

    assert res.status == "completed"
    assert res.result_count == 0
    assert res.results == []


def test_negative_spa_catchall_html_is_not_flagged():
    """A 200 SPA catch-all HTML page returned for /favicon.ico is ignored."""

    async def fake_fetch(url, **kwargs):
        # Homepage AND the favicon path both return HTML (SPA catch-all).
        return _fetch(200, HOMEPAGE_NO_LINK, HTML_HEADERS)

    cfg = get_default_config()
    mod = FaviconHasher(cfg)

    with patch(
        "reconx.modules.favicon.fetch_url", AsyncMock(side_effect=fake_fetch)
    ):
        res = asyncio.run(mod.run("example.com", {}))

    assert res.status == "completed"
    assert res.result_count == 0


# ---------------------------------------------------------------------------
# (c) All I/O fails / raises -> returns without crashing, status set.
# ---------------------------------------------------------------------------


def test_all_io_fails_returns_zero_no_crash():
    """fetch_url returning transport failures (status 0) -> 0 findings."""

    async def fake_fetch(url, **kwargs):
        return _fetch(0, "", {})

    cfg = get_default_config()
    mod = FaviconHasher(cfg)

    with patch(
        "reconx.modules.favicon.fetch_url", AsyncMock(side_effect=fake_fetch)
    ):
        res = asyncio.run(mod.run("example.com", {}))

    # The module must complete gracefully even when nothing is reachable.
    assert res.status == "completed"
    assert res.result_count == 0


def test_io_raises_exception_is_handled():
    """fetch_url raising mid-scan must not crash run(); status remains set."""

    async def boom(url, **kwargs):
        raise RuntimeError("network exploded")

    cfg = get_default_config()
    mod = FaviconHasher(cfg)

    with patch("reconx.modules.favicon.fetch_url", AsyncMock(side_effect=boom)):
        res = asyncio.run(mod.run("example.com", {}))

    # Per-task exceptions are swallowed -> graceful completion, zero findings.
    assert res.status in {"completed", "error"}
    assert res.result_count == 0


# ---------------------------------------------------------------------------
# (d) Field / value correctness on the result model + context write-back.
# ---------------------------------------------------------------------------


def test_result_fields_and_context_writeback():
    """FaviconResult fields are correct and results are written to context."""

    async def fake_fetch(url, **kwargs):
        if url.endswith("/assets/brand.ico"):
            return _fetch(200, FAKE_ICON_BODY, ICON_HEADERS)
        return _fetch(200, HOMEPAGE_WITH_LINK, HTML_HEADERS)

    cfg = get_default_config()
    mod = FaviconHasher(cfg)
    context: dict = {}

    with patch(
        "reconx.modules.favicon.fetch_url", AsyncMock(side_effect=fake_fetch)
    ):
        res = asyncio.run(mod.run("example.com", context))

    assert res.module_name == "favicon"
    assert res.result_count == 1

    # Context write-back contract: context[self.name] = results
    assert "favicon" in context
    assert len(context["favicon"]) == res.result_count == 1
    assert context["favicon"][0].hash == res.results[0].hash

    finding = context["favicon"][0]
    assert isinstance(finding, FaviconResult)
    assert finding.hash_type == "mmh3"
    assert finding.hash == FAKE_ICON_MMH3
    assert finding.technology == "ReconX-TestFixture"
    assert finding.status_code == 200
    # Round-trips through serialization without error.
    dumped = finding.to_dict()
    assert dumped["hash"] == FAKE_ICON_MMH3
    assert dumped["hash_type"] == "mmh3"
