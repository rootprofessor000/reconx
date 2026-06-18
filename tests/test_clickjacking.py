"""
Tests for the Clickjacking / framing-protection detection module.

All HTTP I/O is mocked via the module's ``fetch_url`` seam so the suite runs
fully offline and deterministically.
"""

import asyncio
from unittest.mock import AsyncMock, patch

from reconx.core.config import get_default_config
from reconx.modules.clickjacking import ClickjackingScanner
from reconx.utils.network import FetchResult


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_scanner():
    cfg = get_default_config()
    return ClickjackingScanner(cfg)


def _fetch_factory(header_map: dict[str, dict[str, str]], default=None):
    """Build an async side_effect returning a FetchResult keyed by URL path.

    *header_map* maps a path substring -> response headers dict.  Any URL not
    matched uses *default* (which may itself be a (status, headers) tuple).
    """

    async def _side_effect(url, *args, **kwargs):
        for needle, headers in header_map.items():
            if needle in url:
                return FetchResult(200, "<html><body>page</body></html>", headers)
        if default is not None:
            status, headers = default
            return FetchResult(status, "<html></html>", headers)
        return FetchResult(200, "<html></html>", {})

    return _side_effect


def _by_url(results):
    return {r.url: r for r in results}


# ---------------------------------------------------------------------------
# (a) Clear positive detection — a framable page with no protection.
# ---------------------------------------------------------------------------


def test_unprotected_page_is_flagged_vulnerable():
    scanner = _make_scanner()
    # No XFO, no CSP -> framable everywhere.
    side_effect = _fetch_factory({}, default=(200, {"Content-Type": "text/html"}))

    with patch(
        "reconx.modules.clickjacking.fetch_url",
        AsyncMock(side_effect=side_effect),
    ):
        res = asyncio.run(scanner.run("example.com", {}))

    assert res.status == "completed"
    assert res.result_count >= 1
    # Every evaluated URL should be reported as not protected.
    assert all(r.protected is False for r in res.results)
    assert all(r.x_frame_options is None for r in res.results)
    assert all(r.csp_frame_ancestors is None for r in res.results)

    by_url = _by_url(res.results)
    # /login and /admin are sensitive -> high; the bare base path -> medium.
    login = next(r for u, r in by_url.items() if u.endswith("/login"))
    admin = next(r for u, r in by_url.items() if u.endswith("/admin"))
    assert login.severity == "high"
    assert admin.severity == "high"
    assert "clickjacking" in login.evidence.lower()


# ---------------------------------------------------------------------------
# (b) Clean negative — every page protected -> zero framable findings.
# ---------------------------------------------------------------------------


def test_protected_pages_produce_no_vulnerabilities():
    scanner = _make_scanner()
    # All pages protected: XFO DENY on most, CSP frame-ancestors 'self' on one.
    headers_xfo = {"X-Frame-Options": "DENY"}
    headers_csp = {"Content-Security-Policy": "default-src 'self'; frame-ancestors 'self'"}

    async def _side_effect(url, *args, **kwargs):
        if "/login" in url:
            return FetchResult(200, "<html></html>", headers_csp)
        return FetchResult(200, "<html></html>", headers_xfo)

    with patch(
        "reconx.modules.clickjacking.fetch_url",
        AsyncMock(side_effect=_side_effect),
    ):
        res = asyncio.run(scanner.run("https://example.com", {}))

    assert res.status == "completed"
    # Results are still emitted (reporting both protected and unprotected),
    # but NONE should be framable/vulnerable.
    assert res.result_count >= 1
    framable = [r for r in res.results if not r.protected]
    assert framable == []
    assert all(r.protected is True for r in res.results)
    assert all(r.severity == "info" for r in res.results)

    login = next(r for r in res.results if r.url.endswith("/login"))
    assert login.csp_frame_ancestors == "'self'"


# ---------------------------------------------------------------------------
# (c) All I/O fails / exception -> returns without crashing, status set.
# ---------------------------------------------------------------------------


def test_all_fetches_fail_returns_cleanly():
    scanner = _make_scanner()

    # fetch_url itself raising -> tasks skipped, no findings, completed.
    with patch(
        "reconx.modules.clickjacking.fetch_url",
        AsyncMock(side_effect=RuntimeError("network down")),
    ):
        res = asyncio.run(scanner.run("example.com", {}))

    assert res.status == "completed"
    assert res.result_count == 0
    assert res.results == []


def test_transport_failure_status_zero_is_skipped():
    scanner = _make_scanner()

    # status_code 0 == transport failure -> nothing to assess.
    async def _side_effect(url, *args, **kwargs):
        return FetchResult(0, "", {}, error="request failed")

    with patch(
        "reconx.modules.clickjacking.fetch_url",
        AsyncMock(side_effect=_side_effect),
    ):
        res = asyncio.run(scanner.run("example.com", {}))

    assert res.status == "completed"
    assert res.result_count == 0


# ---------------------------------------------------------------------------
# (d) Field / severity correctness on the result model.
# ---------------------------------------------------------------------------


def test_field_and_severity_correctness():
    scanner = _make_scanner()

    # Base / -> SAMEORIGIN (protected). /admin -> CSP wildcard (NOT protective).
    async def _side_effect(url, *args, **kwargs):
        if "/admin" in url:
            return FetchResult(
                200,
                "<html></html>",
                {"Content-Security-Policy": "frame-ancestors *"},
            )
        if "/login" in url:
            # XFO present but bogus value -> not protective, medium? -> sensitive high.
            return FetchResult(200, "<html></html>", {"X-Frame-Options": "ALLOWALL"})
        return FetchResult(200, "<html></html>", {"X-Frame-Options": "SAMEORIGIN"})

    with patch(
        "reconx.modules.clickjacking.fetch_url",
        AsyncMock(side_effect=_side_effect),
    ):
        res = asyncio.run(scanner.run("example.com", {}))

    by_url = _by_url(res.results)

    admin = next(r for u, r in by_url.items() if u.endswith("/admin"))
    assert admin.protected is False
    assert admin.csp_frame_ancestors == "*"
    assert admin.severity == "high"  # sensitive + framable

    login = next(r for u, r in by_url.items() if u.endswith("/login"))
    assert login.protected is False
    assert login.x_frame_options == "ALLOWALL"
    assert login.severity == "high"

    # The base origin (root) uses SAMEORIGIN -> protected/info.
    root = next(
        r for u, r in by_url.items()
        if urlparse_path_is_root(u)
    )
    assert root.protected is True
    assert root.x_frame_options == "SAMEORIGIN"
    assert root.severity == "info"


def urlparse_path_is_root(url: str) -> bool:
    from urllib.parse import urlparse

    path = urlparse(url).path
    return path in ("", "/")


def test_dirbrute_urls_are_included():
    scanner = _make_scanner()
    context = {
        "dirbrute": [
            {"url": "https://example.com/settings"},
            "https://example.com/dashboard",
        ]
    }

    async def _side_effect(url, *args, **kwargs):
        return FetchResult(200, "<html></html>", {})  # unprotected

    with patch(
        "reconx.modules.clickjacking.fetch_url",
        AsyncMock(side_effect=_side_effect),
    ):
        res = asyncio.run(scanner.run("example.com", context))

    urls = {r.url for r in res.results}
    assert "https://example.com/settings" in urls
    assert "https://example.com/dashboard" in urls
    # Both are sensitive paths -> high severity.
    settings = next(r for r in res.results if r.url.endswith("/settings"))
    assert settings.severity == "high"
    # Context key is written back.
    assert context.get("clickjacking") == res.results
