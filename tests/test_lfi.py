"""
Tests for the LFI / path-traversal detection module (``reconx.modules.lfi``).

All network I/O is mocked by patching the module's ``fetch_url`` symbol with
an ``AsyncMock`` that returns real :class:`reconx.utils.network.FetchResult`
objects, so these tests run fully offline.
"""

import asyncio

from unittest.mock import AsyncMock, patch

from reconx.core.config import get_default_config
from reconx.modules.lfi import LFIScanner
from reconx.utils.network import FetchResult


# ---------------------------------------------------------------------------
# Fixtures / helpers
# ---------------------------------------------------------------------------

# A realistic /etc/passwd leak body.
PASSWD_BODY = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
    "bin:x:2:2:bin:/bin:/usr/sbin/nologin\n"
)

# A realistic win.ini leak body.
WIN_INI_BODY = (
    "; for 16-bit app support\r\n"
    "[fonts]\r\n"
    "[extensions]\r\n"
    "[mci extensions]\r\n"
)

# A long contiguous base64 blob simulating php://filter base64 source
# disclosure (one uninterrupted run well over 120 chars, '=' padding at end).
BASE64_BODY = (
    "PD9waHAKJGNvbmZpZyA9IGFycmF5KAogICAgImRiX3VzZXIiID0+ICJhZG1pbiIs"
    "CiAgICAiZGJfcGFzcyIgPT4gInN1cGVyc2VjcmV0IiwKKTsKZWNobyAiaGVsbG8i"
    "Owo/Pg=="
)

# A benign SPA / catch-all 200 page that must NOT trigger any finding.
CLEAN_BODY = (
    "<!DOCTYPE html><html><head><title>App</title></head>"
    "<body><div id='root'>Welcome to the app</div></body></html>"
)


def make_scanner():
    cfg = get_default_config()
    return LFIScanner(cfg)


def _clean_response(*args, **kwargs):
    return FetchResult(200, CLEAN_BODY, {"Content-Type": "text/html"})


# ---------------------------------------------------------------------------
# (a) Positive detection — /etc/passwd leak via a traversal payload
# ---------------------------------------------------------------------------


def test_passwd_leak_detected_high():
    """Reflecting /etc/passwd content => high-severity LFI finding."""

    def _side_effect(url, **kwargs):
        # Only the passwd-style traversal payload leaks the file; the wrapper
        # / win.ini payloads return the clean page.
        if "etc%2Fpasswd" in url or "etc/passwd" in url or "etcpasswd" in url:
            return FetchResult(200, PASSWD_BODY, {"Content-Type": "text/plain"})
        return _clean_response()

    mod = make_scanner()
    with patch(
        "reconx.modules.lfi.fetch_url",
        new=AsyncMock(side_effect=_side_effect),
    ):
        res = asyncio.run(mod.run("https://example.com/index.php?file=home", {}))

    assert res.status == "completed"
    assert res.result_count >= 1

    passwd = [r for r in res.results if r.file_read == "/etc/passwd"]
    assert passwd, "expected an /etc/passwd finding"
    finding = passwd[0]
    assert finding.severity == "high"
    assert finding.parameter  # a candidate param was injected
    assert "root:" in finding.evidence
    assert finding.url == "https://example.com/index.php?file=home"


# ---------------------------------------------------------------------------
# (b) Clean / negative case — benign SPA page, zero findings
# ---------------------------------------------------------------------------


def test_clean_page_yields_no_findings():
    """A catch-all 200 SPA page must never be flagged as LFI."""
    mod = make_scanner()
    with patch(
        "reconx.modules.lfi.fetch_url",
        new=AsyncMock(side_effect=_clean_response),
    ):
        res = asyncio.run(mod.run("https://example.com/page?page=1", {}))

    assert res.status == "completed"
    assert res.result_count == 0
    assert res.results == []


# ---------------------------------------------------------------------------
# (c) All-I/O-fails case — module returns cleanly without crashing
# ---------------------------------------------------------------------------


def test_all_requests_fail_returns_status():
    """Every fetch failing (status 0) yields no findings, completes cleanly."""
    mod = make_scanner()
    failed = FetchResult(0, "", {}, error="request failed")
    with patch(
        "reconx.modules.lfi.fetch_url",
        new=AsyncMock(return_value=failed),
    ):
        res = asyncio.run(mod.run("example.com", {}))

    assert res.status == "completed"
    assert res.result_count == 0
    assert res.module_name == "lfi"


def test_fetch_raises_is_swallowed():
    """A fetch_url that raises is handled per-request; module still completes."""
    mod = make_scanner()
    with patch(
        "reconx.modules.lfi.fetch_url",
        new=AsyncMock(side_effect=RuntimeError("network down")),
    ):
        res = asyncio.run(mod.run("example.com", {}))

    assert res.status == "completed"
    assert res.result_count == 0


# ---------------------------------------------------------------------------
# (d) Field / severity correctness — win.ini and php://filter detections
# ---------------------------------------------------------------------------


def test_win_ini_leak_detected():
    """Reflecting win.ini section markers => windows/win.ini finding."""

    def _side_effect(url, **kwargs):
        if "win.ini" in url:
            return FetchResult(200, WIN_INI_BODY, {"Content-Type": "text/plain"})
        return _clean_response()

    mod = make_scanner()
    with patch(
        "reconx.modules.lfi.fetch_url",
        new=AsyncMock(side_effect=_side_effect),
    ):
        res = asyncio.run(mod.run("https://example.com/?page=home", {}))

    assert res.status == "completed"
    win = [r for r in res.results if r.file_read == "windows/win.ini"]
    assert win, "expected a windows/win.ini finding"
    finding = win[0]
    assert finding.severity == "high"
    assert "[fonts]" in finding.evidence
    assert "win.ini" in finding.payload


def test_php_filter_base64_detected():
    """A long base64 blob from php://filter => php filter finding."""

    def _side_effect(url, **kwargs):
        if "php" in url.lower() and "filter" in url.lower():
            return FetchResult(200, BASE64_BODY, {"Content-Type": "text/html"})
        return _clean_response()

    mod = make_scanner()
    with patch(
        "reconx.modules.lfi.fetch_url",
        new=AsyncMock(side_effect=_side_effect),
    ):
        res = asyncio.run(mod.run("https://example.com/?file=x", {}))

    assert res.status == "completed"
    php = [r for r in res.results if r.file_read.startswith("php://filter")]
    assert php, "expected a php://filter finding"
    assert php[0].severity == "high"
    assert "php://filter" in php[0].payload


def test_dedup_per_parameter_and_file():
    """The same (parameter, file_read) leak is reported once."""

    def _side_effect(url, **kwargs):
        # Always leak passwd regardless of payload -> multiple payloads would
        # match on the same param, but dedup keeps one per (param, file).
        return FetchResult(200, PASSWD_BODY, {"Content-Type": "text/plain"})

    mod = make_scanner()
    with patch(
        "reconx.modules.lfi.fetch_url",
        new=AsyncMock(side_effect=_side_effect),
    ):
        res = asyncio.run(mod.run("https://example.com/?file=home", {}))

    assert res.status == "completed"
    # Each distinct (parameter, file_read) pair appears exactly once.
    keys = [(r.parameter, r.file_read) for r in res.results]
    assert len(keys) == len(set(keys)), "duplicate (parameter, file_read) findings"
    # The injected URL param "file" should be among the candidates tested.
    assert any(p == "file" for (p, _f) in keys)


def test_context_populated_with_results():
    """On success the scanner writes its findings into context['lfi']."""

    def _side_effect(url, **kwargs):
        if "etc" in url and "passwd" in url:
            return FetchResult(200, PASSWD_BODY, {"Content-Type": "text/plain"})
        return _clean_response()

    mod = make_scanner()
    context: dict = {}
    with patch(
        "reconx.modules.lfi.fetch_url",
        new=AsyncMock(side_effect=_side_effect),
    ):
        res = asyncio.run(mod.run("https://example.com/?file=home", context))

    assert "lfi" in context
    assert context["lfi"] == res.results
