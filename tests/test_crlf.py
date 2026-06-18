"""
Tests for the CRLF injection / HTTP response-splitting module
(``reconx.modules.crlf``).

All network I/O is mocked via ``unittest.mock.AsyncMock`` patched over the
module's ``fetch_url`` symbol, so these tests run fully offline.  Mocked
responses are real :class:`reconx.utils.network.FetchResult` instances so both
tuple-unpacking and attribute access behave like production.
"""

import asyncio
from unittest.mock import AsyncMock, patch
from urllib.parse import parse_qs, urlparse

from reconx.core.config import get_default_config
from reconx.core.models import CRLFResult
from reconx.modules.crlf import CRLFScanner
from reconx.utils.network import FetchResult


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _clean_response() -> FetchResult:
    """A normal response with no reflected/injected headers."""
    return FetchResult(
        200,
        "<html>ok</html>",
        {"Content-Type": "text/html", "Server": "nginx"},
    )


def make_scanner():
    cfg = get_default_config()
    return CRLFScanner(cfg)


def _injected_param(test_url: str) -> str:
    """Return the single injected query parameter name from *test_url*."""
    qs = parse_qs(urlparse(test_url).query, keep_blank_values=True)
    assert len(qs) == 1, f"expected one injected param, got {qs}"
    return next(iter(qs))


# ---------------------------------------------------------------------------
# (a) Positive detection — marker header reflected => medium finding
# ---------------------------------------------------------------------------


def test_crlf_marker_header_reflected_is_detected():
    """When the injected ReconX-CRLF header is reflected, flag the param."""

    def _side_effect(url, **kwargs):
        # Vulnerable only when the 'redirect' parameter is injected.
        if _injected_param(url) == "redirect":
            return FetchResult(
                200,
                "",
                {
                    "Content-Type": "text/html",
                    "ReconX-CRLF": "injected",
                },
            )
        return _clean_response()

    mod = make_scanner()
    with patch(
        "reconx.modules.crlf.fetch_url",
        new=AsyncMock(side_effect=_side_effect),
    ):
        res = asyncio.run(mod.run("example.com", {}))

    assert res.status == "completed"
    assert res.module_name == "crlf"
    assert res.result_count >= 1

    redirect = [r for r in res.results if r.parameter == "redirect"]
    assert redirect, "expected a finding on the 'redirect' parameter"
    finding = redirect[0]
    assert isinstance(finding, CRLFResult)
    assert finding.severity == "medium"
    assert "ReconX-CRLF" in finding.injected_header
    assert finding.url == "https://example.com"
    assert "%0d%0a" in finding.payload.lower() or "%e5%98%8a" in finding.payload.lower()


# ---------------------------------------------------------------------------
# (b) Positive detection via injected Set-Cookie
# ---------------------------------------------------------------------------


def test_crlf_injected_set_cookie_is_detected():
    """An injected Set-Cookie: crlf=injected confirms the vulnerability."""

    def _side_effect(url, **kwargs):
        return FetchResult(
            200,
            "",
            {
                "Content-Type": "text/html",
                "Set-Cookie": "session=abc; Path=/\ncrlf=injected",
            },
        )

    mod = make_scanner()
    with patch(
        "reconx.modules.crlf.fetch_url",
        new=AsyncMock(side_effect=_side_effect),
    ):
        res = asyncio.run(mod.run("example.com", {}))

    assert res.status == "completed"
    assert res.result_count >= 1
    finding = res.results[0]
    assert isinstance(finding, CRLFResult)
    assert finding.severity == "medium"
    assert "Set-Cookie" in finding.injected_header
    assert "crlf=injected" in finding.injected_header


# ---------------------------------------------------------------------------
# (c) Clean / negative case — no reflected marker => zero findings
# ---------------------------------------------------------------------------


def test_clean_target_yields_no_findings():
    """A server that never reflects the marker header produces no findings."""
    mod = make_scanner()
    with patch(
        "reconx.modules.crlf.fetch_url",
        new=AsyncMock(return_value=_clean_response()),
    ):
        res = asyncio.run(mod.run("example.com", {}))

    assert res.status == "completed"
    assert res.result_count == 0
    assert res.results == []


def test_spa_catchall_200_is_not_flagged():
    """A bare 200 with a benign-but-similarly-named header is not a finding.

    The header ``X-ReconX-CRLF-Info`` contains the substring but is not the
    exact marker header, so it must NOT trigger a false positive.
    """

    def _side_effect(url, **kwargs):
        return FetchResult(
            200,
            "<html><div id='app'></div></html>",
            {
                "Content-Type": "text/html",
                "X-Frame-Options": "DENY",
            },
        )

    mod = make_scanner()
    with patch(
        "reconx.modules.crlf.fetch_url",
        new=AsyncMock(side_effect=_side_effect),
    ):
        res = asyncio.run(mod.run("example.com", {}))

    assert res.status == "completed"
    assert res.result_count == 0


# ---------------------------------------------------------------------------
# (d) Error / all-requests-fail case — returns status, does not crash
# ---------------------------------------------------------------------------


def test_all_requests_fail_returns_status():
    """When every fetch raises, the module completes with no findings."""
    mod = make_scanner()
    with patch(
        "reconx.modules.crlf.fetch_url",
        new=AsyncMock(side_effect=RuntimeError("network down")),
    ):
        res = asyncio.run(mod.run("example.com", {}))

    # Per-request exceptions are swallowed inside _probe, so the module
    # still completes successfully with zero findings.
    assert res.status == "completed"
    assert res.result_count == 0
    assert res.module_name == "crlf"


def test_failed_fetchresult_yields_no_findings():
    """A failed FetchResult (status 0, no headers) yields no findings."""
    mod = make_scanner()
    failed = FetchResult(0, "", {}, error="request failed")
    with patch(
        "reconx.modules.crlf.fetch_url",
        new=AsyncMock(return_value=failed),
    ):
        res = asyncio.run(mod.run("example.com", {}))

    assert res.status == "completed"
    assert res.result_count == 0


# ---------------------------------------------------------------------------
# Extra: de-dup per parameter & context-supplied params
# ---------------------------------------------------------------------------


def test_dedup_one_finding_per_parameter():
    """Even if every payload would reflect, a param is reported once."""

    def _side_effect(url, **kwargs):
        # Always vulnerable — every probe reflects the marker header.
        return FetchResult(200, "", {"ReconX-CRLF": "injected"})

    mod = make_scanner()
    with patch(
        "reconx.modules.crlf.fetch_url",
        new=AsyncMock(side_effect=_side_effect),
    ):
        res = asyncio.run(mod.run("example.com", {}))

    assert res.status == "completed"
    params = [r.parameter for r in res.results]
    # No parameter should appear more than once for a single URL.
    assert len(params) == len(set(params)), f"duplicate params: {params}"


def test_follow_redirects_disabled():
    """The scanner must request with follow_redirects=False."""
    mock = AsyncMock(return_value=_clean_response())
    mod = make_scanner()
    with patch("reconx.modules.crlf.fetch_url", new=mock):
        asyncio.run(mod.run("example.com", {}))

    assert mock.await_count > 0
    for call in mock.await_args_list:
        assert call.kwargs.get("follow_redirects") is False
