"""
Tests for the Open Redirect detection module (``reconx.modules.openredirect``).

All network I/O is mocked via ``unittest.mock.AsyncMock`` patched over the
module's ``fetch_url`` symbol, so these tests run fully offline.  Mocked
responses are real :class:`reconx.utils.network.FetchResult` instances so both
tuple-unpacking and attribute access behave like production.
"""

import asyncio
from unittest.mock import AsyncMock, patch

from reconx.core.config import get_default_config
from reconx.core.models import OpenRedirectResult
from reconx.modules.openredirect import (
    EVIL_HOST,
    OpenRedirectScanner,
)
from reconx.utils.network import FetchResult


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def make_scanner():
    cfg = get_default_config()
    return OpenRedirectScanner(cfg)


def _clean_page() -> FetchResult:
    """A benign 200 page with no redirect behaviour."""
    return FetchResult(
        200,
        "<html><body><h1>Welcome</h1><a href='/home'>home</a></body></html>",
        {"Content-Type": "text/html"},
    )


# ---------------------------------------------------------------------------
# (a) Positive detection — Location header points at the attacker host
# ---------------------------------------------------------------------------


def test_header_open_redirect_detected():
    """A 302 with Location pointing at the evil host => header finding."""

    def _side_effect(url, **kwargs):
        # The application happily redirects to whatever the payload requested.
        if EVIL_HOST in url:
            return FetchResult(
                302,
                "",
                {"Location": f"https://{EVIL_HOST}/phish"},
            )
        return _clean_page()

    mod = make_scanner()
    with patch(
        "reconx.modules.openredirect.fetch_url",
        new=AsyncMock(side_effect=_side_effect),
    ):
        res = asyncio.run(mod.run("https://example.com/login?next=/home", {}))

    assert res.status == "completed"
    assert res.result_count >= 1

    headers = [r for r in res.results if r.redirect_type == "header"]
    assert headers, "expected at least one header-based finding"
    finding = headers[0]
    assert isinstance(finding, OpenRedirectResult)
    assert finding.severity == "medium"
    assert EVIL_HOST in finding.redirect_to
    assert finding.payload in finding.evidence
    # The 'next' param was on the target URL and must be a candidate.
    assert "next" in {r.parameter for r in headers}


# ---------------------------------------------------------------------------
# (b) Clean / negative case — same-origin redirect only, zero findings
# ---------------------------------------------------------------------------


def test_clean_target_yields_no_findings():
    """A server that only ever redirects to itself produces no findings."""

    def _side_effect(url, **kwargs):
        # Always redirect back to the legitimate host, ignoring the payload.
        return FetchResult(
            302,
            "",
            {"Location": "https://example.com/dashboard"},
        )

    mod = make_scanner()
    with patch(
        "reconx.modules.openredirect.fetch_url",
        new=AsyncMock(side_effect=_side_effect),
    ):
        res = asyncio.run(mod.run("example.com", {}))

    assert res.status == "completed"
    assert res.result_count == 0
    assert res.results == []


def test_bare_200_page_yields_no_findings():
    """A plain 200 catch-all page must not be flagged."""
    mod = make_scanner()
    with patch(
        "reconx.modules.openredirect.fetch_url",
        new=AsyncMock(return_value=_clean_page()),
    ):
        res = asyncio.run(mod.run("example.com", {}))

    assert res.status == "completed"
    assert res.result_count == 0


# ---------------------------------------------------------------------------
# (c) Error / all-requests-fail case — returns cleanly without crashing
# ---------------------------------------------------------------------------


def test_all_requests_fail_returns_status():
    """When every fetch raises, the module returns cleanly with no findings."""
    mod = make_scanner()
    with patch(
        "reconx.modules.openredirect.fetch_url",
        new=AsyncMock(side_effect=RuntimeError("network down")),
    ):
        res = asyncio.run(mod.run("example.com", {}))

    # Per-request exceptions are swallowed inside _check_param, so the module
    # still completes successfully with zero findings.
    assert res.status == "completed"
    assert res.result_count == 0
    assert res.module_name == "openredirect"


def test_failed_fetchresult_yields_no_findings():
    """A failed FetchResult (status 0, no headers) yields no findings."""
    mod = make_scanner()
    failed = FetchResult(0, "", {}, error="request failed")
    with patch(
        "reconx.modules.openredirect.fetch_url",
        new=AsyncMock(return_value=failed),
    ):
        res = asyncio.run(mod.run("example.com", {}))

    assert res.status == "completed"
    assert res.result_count == 0


# ---------------------------------------------------------------------------
# (d) Field / severity correctness — meta-refresh & JavaScript detection
# ---------------------------------------------------------------------------


def test_meta_refresh_open_redirect_detected():
    """A meta-refresh tag pointing at the evil host => meta finding."""

    body = (
        "<html><head>"
        f"<meta http-equiv='refresh' content='0; url=https://{EVIL_HOST}/x'>"
        "</head><body>redirecting</body></html>"
    )

    def _side_effect(url, **kwargs):
        if EVIL_HOST in url:
            return FetchResult(200, body, {"Content-Type": "text/html"})
        return _clean_page()

    mod = make_scanner()
    with patch(
        "reconx.modules.openredirect.fetch_url",
        new=AsyncMock(side_effect=_side_effect),
    ):
        res = asyncio.run(mod.run("example.com", {}))

    metas = [r for r in res.results if r.redirect_type == "meta"]
    assert metas, "expected a meta-refresh finding"
    finding = metas[0]
    assert finding.severity == "medium"
    assert finding.redirect_type == "meta"
    assert EVIL_HOST in finding.redirect_to


def test_javascript_open_redirect_detected():
    """A JS location assignment pointing at the evil host => javascript finding."""

    body = (
        "<html><body><script>"
        f"window.location = 'https://{EVIL_HOST}/go';"
        "</script></body></html>"
    )

    def _side_effect(url, **kwargs):
        if EVIL_HOST in url:
            return FetchResult(200, body, {"Content-Type": "text/html"})
        return _clean_page()

    mod = make_scanner()
    with patch(
        "reconx.modules.openredirect.fetch_url",
        new=AsyncMock(side_effect=_side_effect),
    ):
        res = asyncio.run(mod.run("example.com", {}))

    js = [r for r in res.results if r.redirect_type == "javascript"]
    assert js, "expected a javascript finding"
    finding = js[0]
    assert finding.severity == "medium"
    assert finding.redirect_type == "javascript"
    assert EVIL_HOST in finding.redirect_to


def test_wayback_params_become_candidates():
    """Parameters seen only on wayback URLs are tested as candidates."""

    # 'rurl' is not a builtin redirect param; it only appears via wayback.
    def _side_effect(url, **kwargs):
        if "rurl=" in url and EVIL_HOST in url:
            return FetchResult(
                302, "", {"Location": f"https://{EVIL_HOST}/"}
            )
        return _clean_page()

    context = {
        "wayback": [
            {"url": "https://example.com/r?rurl=https://example.com/ok"},
        ]
    }

    mod = make_scanner()
    with patch(
        "reconx.modules.openredirect.fetch_url",
        new=AsyncMock(side_effect=_side_effect),
    ):
        res = asyncio.run(mod.run("example.com", context))

    params = {r.parameter for r in res.results}
    assert "rurl" in params, "wayback-only param should be tested"
    # Context should have been populated under the module name with findings.
    assert "openredirect" in context
    assert {r.parameter for r in context["openredirect"]} == params


def test_dedup_one_result_per_param_and_type():
    """The same (parameter, redirect_type) is reported only once."""

    def _side_effect(url, **kwargs):
        # Every payload on every param redirects to evil => without dedup we
        # would get many header findings for the same param.
        if EVIL_HOST in url:
            return FetchResult(302, "", {"Location": f"https://{EVIL_HOST}/"})
        return _clean_page()

    mod = make_scanner()
    with patch(
        "reconx.modules.openredirect.fetch_url",
        new=AsyncMock(side_effect=_side_effect),
    ):
        res = asyncio.run(mod.run("example.com", {}))

    keys = [(r.parameter, r.redirect_type) for r in res.results]
    assert len(keys) == len(set(keys)), "duplicate (param, type) findings present"
    # Every finding here is header-based.
    assert all(r.redirect_type == "header" for r in res.results)
