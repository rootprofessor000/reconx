"""
Offline tests for the WaybackHarvester module (reconx.modules.wayback).

All HTTP I/O is patched at the ``reconx.modules.wayback.fetch_url`` seam so the
tests run fully offline and deterministically.  The patched callable returns
real :class:`reconx.utils.network.FetchResult` objects so the module's
tuple-unpacking contract is exercised exactly as in production.
"""

from __future__ import annotations

import asyncio
import json
from unittest.mock import AsyncMock, patch

from reconx.core.config import get_default_config
from reconx.core.models import ArchivedURLResult
from reconx.modules.wayback import WaybackHarvester
from reconx.utils.network import FetchResult

# ---------------------------------------------------------------------------
# Canned API responses
# ---------------------------------------------------------------------------

# Wayback CDX: first row is the header row and MUST be skipped.
WAYBACK_BODY = json.dumps(
    [
        ["original", "timestamp", "statuscode", "mimetype"],
        ["https://example.com/index.html", "20210101000000", "200", "text/html"],
        ["https://example.com/api/users?id=1", "20210202000000", "200", "application/json"],
        ["https://example.com/backup.sql", "20210303000000", "200", "application/sql"],
        # Duplicate of the first data URL — must be deduped.
        ["https://example.com/index.html", "20210404000000", "200", "text/html"],
    ]
)

# OTX: JSON object with url_list[].url ; brings one NEW url + one dup.
OTX_BODY = json.dumps(
    {
        "url_list": [
            {"url": "https://example.com/admin/login"},
            {"url": "https://example.com/index.html"},  # dup with wayback
            {"url": "https://example.com/static/app.js"},
        ]
    }
)

EMPTY_WAYBACK = json.dumps([["original", "timestamp", "statuscode", "mimetype"]])
EMPTY_OTX = json.dumps({"url_list": []})


def _ok(body: str) -> FetchResult:
    """Build a 200 FetchResult carrying *body*."""
    return FetchResult(200, body, {"content-type": "application/json"})


def _router(wayback_body: str, otx_body: str):
    """Return an async side_effect that routes by URL host/path."""

    async def _side_effect(url, *args, **kwargs):
        if "web.archive.org" in url:
            return _ok(wayback_body)
        if "otx.alienvault.com" in url:
            return _ok(otx_body)
        return FetchResult(404, "", {})

    return _side_effect


# ---------------------------------------------------------------------------
# (a) Clear positive detection
# ---------------------------------------------------------------------------

def test_positive_detection_dedup_and_interesting():
    """Both sources parsed; URLs deduped; interesting flag set correctly."""
    cfg = get_default_config()
    mod = WaybackHarvester(cfg)

    with patch(
        "reconx.modules.wayback.fetch_url",
        AsyncMock(side_effect=_router(WAYBACK_BODY, OTX_BODY)),
    ):
        res = asyncio.run(mod.run("example.com", {}))

    assert res.status == "completed"
    # 4 unique: index.html, api/users?id=1, backup.sql, admin/login, app.js
    # = 5 unique (index.html appears 3x total across sources but counted once)
    assert res.result_count == 5
    assert len(res.results) == 5

    by_url = {r.url: r for r in res.results}
    assert "https://example.com/index.html" in by_url
    assert "https://example.com/api/users?id=1" in by_url
    assert "https://example.com/backup.sql" in by_url
    assert "https://example.com/admin/login" in by_url
    assert "https://example.com/static/app.js" in by_url

    # index.html keeps its wayback attribution (first source wins on dedup).
    assert by_url["https://example.com/index.html"].source == "wayback"

    # Interesting heuristics.
    assert by_url["https://example.com/api/users?id=1"].interesting is True  # ?+api
    assert by_url["https://example.com/backup.sql"].interesting is True  # .sql
    assert by_url["https://example.com/admin/login"].interesting is True  # admin
    assert by_url["https://example.com/index.html"].interesting is False
    assert by_url["https://example.com/static/app.js"].interesting is False


# ---------------------------------------------------------------------------
# (b) Clean negative -> zero findings
# ---------------------------------------------------------------------------

def test_clean_negative_zero_findings():
    """Both sources return empty payloads -> no findings, still completed."""
    cfg = get_default_config()
    mod = WaybackHarvester(cfg)

    with patch(
        "reconx.modules.wayback.fetch_url",
        AsyncMock(side_effect=_router(EMPTY_WAYBACK, EMPTY_OTX)),
    ):
        res = asyncio.run(mod.run("example.com", {}))

    assert res.status == "completed"
    assert res.result_count == 0
    assert res.results == []


# ---------------------------------------------------------------------------
# (c) All I/O fails / garbage -> no crash, status set
# ---------------------------------------------------------------------------

def test_all_io_failures_no_crash():
    """Transport errors and malformed bodies are swallowed; module survives."""
    cfg = get_default_config()
    mod = WaybackHarvester(cfg)

    async def _boom(url, *args, **kwargs):
        if "web.archive.org" in url:
            raise ConnectionError("network down")
        # OTX returns junk (non-JSON, but HTTP 200).
        return FetchResult(200, "<html>not json</html>", {})

    ctx: dict = {}
    with patch("reconx.modules.wayback.fetch_url", AsyncMock(side_effect=_boom)):
        res = asyncio.run(mod.run("https://example.com/path?x=1", ctx))

    # No crash; a status is set and zero usable findings.
    assert res.status in {"completed", "error"}
    assert res.result_count == 0
    assert res.results == []
    # Context key present on completion path.
    if res.status == "completed":
        assert ctx.get("wayback") == []


# ---------------------------------------------------------------------------
# (d) Field / type / model correctness
# ---------------------------------------------------------------------------

def test_result_model_fields_and_types():
    """Each finding is an ArchivedURLResult with the expected field values."""
    cfg = get_default_config()
    mod = WaybackHarvester(cfg)

    single_wayback = json.dumps(
        [
            ["original", "timestamp", "statuscode", "mimetype"],
            ["https://example.com/config.json", "20220101000000", "200", "application/json"],
        ]
    )

    with patch(
        "reconx.modules.wayback.fetch_url",
        AsyncMock(side_effect=_router(single_wayback, EMPTY_OTX)),
    ):
        res = asyncio.run(mod.run("example.com", {}))

    assert res.result_count == 1
    finding = res.results[0]
    assert isinstance(finding, ArchivedURLResult)
    assert finding.url == "https://example.com/config.json"
    assert finding.timestamp == "20220101000000"
    assert finding.source == "wayback"
    assert finding.status_code == 200
    assert finding.mime_type == "application/json"
    assert finding.interesting is True  # .json + .config substring


# ---------------------------------------------------------------------------
# (e) Host extraction from a full URL target
# ---------------------------------------------------------------------------

def test_host_extraction_queries_bare_domain():
    """A scheme+path target is reduced to a bare host in the API query URLs."""
    cfg = get_default_config()
    mod = WaybackHarvester(cfg)

    seen_urls: list[str] = []

    async def _capture(url, *args, **kwargs):
        seen_urls.append(url)
        if "web.archive.org" in url:
            return _ok(EMPTY_WAYBACK)
        return _ok(EMPTY_OTX)

    with patch("reconx.modules.wayback.fetch_url", AsyncMock(side_effect=_capture)):
        res = asyncio.run(mod.run("https://sub.example.com:8443/some/path?q=1", {}))

    assert res.status == "completed"
    joined = " ".join(seen_urls)
    assert "url=*.sub.example.com/*" in joined
    assert "indicators/domain/sub.example.com/url_list" in joined
    # No scheme/port/path leaked into the domain interpolation.
    assert ":8443" not in joined.split("limit=")[0] or "sub.example.com:8443" not in joined
