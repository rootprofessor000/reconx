"""
Tests for the Cookie Security Analyzer module (``reconx.modules.cookies``).

All HTTP I/O is mocked via the ``fetch_url`` seam so the suite runs fully
offline and deterministically.
"""

import asyncio
from unittest.mock import AsyncMock, patch

from reconx.core.config import get_default_config
from reconx.core.models import CookieResult
from reconx.modules.cookies import CookieAnalyzer
from reconx.utils.network import FetchResult


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_fetch(headers: dict, status: int = 200, body: str = "<html></html>"):
    """Return an AsyncMock side-effect yielding a FetchResult with *headers*."""

    async def _side_effect(*args, **kwargs):
        return FetchResult(status, body, headers)

    return AsyncMock(side_effect=_side_effect)


def _by_name(results, name):
    for r in results:
        if r.name == name:
            return r
    raise AssertionError(f"cookie {name!r} not found in results")


# ---------------------------------------------------------------------------
# (a) Clear positive detection
# ---------------------------------------------------------------------------


def test_insecure_session_cookie_is_high_severity():
    """A session cookie with no Secure/HttpOnly/SameSite -> high severity."""
    headers = {"Set-Cookie": "sessionid=abc123; Path=/"}
    cfg = get_default_config()
    mod = CookieAnalyzer(cfg)

    with patch("reconx.modules.cookies.fetch_url", _make_fetch(headers)):
        res = asyncio.run(mod.run("example.com", {}))

    assert res.status == "completed"
    assert res.result_count == 1

    cookie = res.results[0]
    assert isinstance(cookie, CookieResult)
    assert cookie.name == "sessionid"
    assert cookie.secure is False
    assert cookie.httponly is False
    assert cookie.samesite is None
    assert cookie.severity == "high"
    # All three protections missing -> at least three issues.
    assert len(cookie.issues) >= 3
    assert any("Secure" in i for i in cookie.issues)
    assert any("HttpOnly" in i for i in cookie.issues)
    assert any("SameSite" in i for i in cookie.issues)


def test_samesite_none_without_secure_flagged():
    """SameSite=None without Secure produces the dedicated rejection issue."""
    headers = {"Set-Cookie": "tracking=1; HttpOnly; SameSite=None"}
    mod = CookieAnalyzer(get_default_config())

    with patch("reconx.modules.cookies.fetch_url", _make_fetch(headers)):
        res = asyncio.run(mod.run("https://example.com", {}))

    assert res.result_count == 1
    cookie = res.results[0]
    assert cookie.httponly is True
    assert cookie.secure is False
    assert cookie.samesite == "none"
    assert any("rejected by modern browsers" in i.lower() for i in cookie.issues)


# ---------------------------------------------------------------------------
# (b) Clean negative -> a hardened cookie has zero issues / low severity
# ---------------------------------------------------------------------------


def test_fully_hardened_cookie_has_no_issues():
    """A cookie with Secure + HttpOnly + SameSite=Strict -> no issues, low."""
    headers = {
        "Set-Cookie": "sessionid=xyz; Secure; HttpOnly; SameSite=Strict; Path=/"
    }
    mod = CookieAnalyzer(get_default_config())

    with patch("reconx.modules.cookies.fetch_url", _make_fetch(headers)):
        res = asyncio.run(mod.run("example.com", {}))

    assert res.status == "completed"
    assert res.result_count == 1
    cookie = res.results[0]
    assert cookie.secure is True
    assert cookie.httponly is True
    assert cookie.samesite == "strict"
    assert cookie.issues == []
    assert cookie.severity == "low"


def test_no_set_cookie_headers_zero_findings():
    """A response with no Set-Cookie headers yields zero findings."""
    headers = {"Content-Type": "text/html"}
    mod = CookieAnalyzer(get_default_config())

    with patch("reconx.modules.cookies.fetch_url", _make_fetch(headers)):
        res = asyncio.run(mod.run("example.com", {}))

    assert res.status == "completed"
    assert res.result_count == 0
    assert res.results == []


# ---------------------------------------------------------------------------
# (c) All-I/O-fails / exception -> returns without crashing, status set
# ---------------------------------------------------------------------------


def test_fetch_failure_returns_completed_with_zero_findings():
    """A failed fetch (status 0) is handled gracefully -> 0 findings."""

    async def _fail(*args, **kwargs):
        return FetchResult(0, "", {}, error="request failed")

    mod = CookieAnalyzer(get_default_config())

    with patch("reconx.modules.cookies.fetch_url", AsyncMock(side_effect=_fail)):
        res = asyncio.run(mod.run("example.com", {}))

    assert res.status == "completed"
    assert res.result_count == 0


def test_fetch_raises_exception_module_does_not_crash():
    """If fetch_url raises, the module swallows it and still returns 0."""
    mod = CookieAnalyzer(get_default_config())

    with patch(
        "reconx.modules.cookies.fetch_url",
        AsyncMock(side_effect=RuntimeError("boom")),
    ):
        res = asyncio.run(mod.run("example.com", {}))

    # The HTTP seam swallows transport errors -> completed with no findings.
    assert res.status == "completed"
    assert res.result_count == 0


# ---------------------------------------------------------------------------
# (d) Field / severity correctness across multiple cookies
# ---------------------------------------------------------------------------


def test_multiple_cookies_fields_and_context_written():
    """Multiple Set-Cookie lines each emit a CookieResult with correct fields."""
    headers = {
        "Set-Cookie": (
            "sessionid=a; HttpOnly; SameSite=Lax\n"        # session, missing Secure -> medium
            "prefs=light; Secure; HttpOnly; SameSite=Lax\n"  # hardened -> low, no issues
            "_csrf=tok; SameSite=Strict"                    # sensitive, missing Secure+HttpOnly -> high
        )
    }
    ctx: dict = {}
    mod = CookieAnalyzer(get_default_config())

    with patch("reconx.modules.cookies.fetch_url", _make_fetch(headers)):
        res = asyncio.run(mod.run("https://example.com", ctx))

    assert res.status == "completed"
    assert res.result_count == 3
    # Results are written back into the shared context under the module name.
    assert "cookies" in ctx
    assert len(ctx["cookies"]) == 3
    assert [c.name for c in ctx["cookies"]] == [c.name for c in res.results]

    sess = _by_name(res.results, "sessionid")
    assert sess.secure is False
    assert sess.samesite == "lax"
    assert sess.severity == "medium"  # sensitive + exactly one issue (missing Secure)
    assert len(sess.issues) == 1

    prefs = _by_name(res.results, "prefs")
    assert prefs.issues == []
    assert prefs.severity == "low"

    csrf = _by_name(res.results, "_csrf")
    assert csrf.secure is False
    assert csrf.httponly is False
    assert csrf.severity == "high"  # sensitive + >= 2 issues
    assert len(csrf.issues) >= 2


def test_non_https_target_does_not_flag_missing_secure():
    """On an http:// origin, a missing Secure flag is not itself an issue."""
    headers = {"Set-Cookie": "plain=1; HttpOnly; SameSite=Lax"}
    mod = CookieAnalyzer(get_default_config())

    with patch("reconx.modules.cookies.fetch_url", _make_fetch(headers)):
        res = asyncio.run(mod.run("http://example.com", {}))

    assert res.result_count == 1
    cookie = res.results[0]
    assert cookie.secure is False
    # Over plain HTTP we do not raise the "Missing Secure" issue; with
    # HttpOnly + SameSite=Lax present there should be no issues at all.
    assert cookie.issues == []
    assert cookie.severity == "low"
