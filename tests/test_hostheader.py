"""
Tests for the Host Header Injection / poisoning module
(``reconx.modules.hostheader``).

All network I/O is mocked via ``unittest.mock.AsyncMock`` patched over the
module's ``fetch_url`` symbol, so these tests run fully offline.  Mocked
responses are real :class:`reconx.utils.network.FetchResult` instances so both
tuple-unpacking and attribute access behave like production.
"""

import asyncio
from unittest.mock import AsyncMock, patch

from reconx.core.config import get_default_config
from reconx.core.models import HostHeaderResult
from reconx.modules.hostheader import (
    MARKER_HOST,
    HostHeaderScanner,
)
from reconx.utils.network import FetchResult


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def make_scanner():
    cfg = get_default_config()
    return HostHeaderScanner(cfg)


def _clean_page() -> FetchResult:
    """A benign 200 page that never reflects the marker host."""
    return FetchResult(
        200,
        "<html><body><h1>Welcome</h1>"
        "<a href='https://example.com/home'>home</a></body></html>",
        {"Content-Type": "text/html"},
    )


# ---------------------------------------------------------------------------
# (a) Positive detection — marker reflected in the Location header => high
# ---------------------------------------------------------------------------


def test_location_header_poisoning_detected():
    """A Location header echoing the injected host => high-severity finding."""

    def _side_effect(url, **kwargs):
        injected = kwargs.get("headers", {})
        # The app reflects the supplied X-Forwarded-Host into the redirect.
        if injected.get("X-Forwarded-Host") == MARKER_HOST:
            return FetchResult(
                302,
                "",
                {"Location": f"https://{MARKER_HOST}/reset?token=abc"},
            )
        return _clean_page()

    mod = make_scanner()
    with patch(
        "reconx.modules.hostheader.fetch_url",
        new=AsyncMock(side_effect=_side_effect),
    ):
        res = asyncio.run(mod.run("https://example.com/login", {}))

    assert res.status == "completed"
    assert res.result_count >= 1

    highs = [r for r in res.results if r.severity == "high"]
    assert highs, "expected at least one high-severity Location finding"
    finding = highs[0]
    assert isinstance(finding, HostHeaderResult)
    assert finding.technique == "x-forwarded-host"
    assert finding.reflected is True
    assert finding.severity == "high"
    assert MARKER_HOST in finding.evidence
    assert "X-Forwarded-Host" in finding.payload


# ---------------------------------------------------------------------------
# (b) Clean / negative case — nothing reflects => zero findings
# ---------------------------------------------------------------------------


def test_clean_target_yields_no_findings():
    """A server that ignores host headers entirely produces no findings."""
    mod = make_scanner()
    with patch(
        "reconx.modules.hostheader.fetch_url",
        new=AsyncMock(return_value=_clean_page()),
    ):
        res = asyncio.run(mod.run("example.com", {}))

    assert res.status == "completed"
    assert res.result_count == 0
    assert res.results == []


def test_bare_200_with_safe_redirect_not_flagged():
    """A 302 that only ever redirects to the real host must not be flagged."""

    def _side_effect(url, **kwargs):
        # Always redirect to the legitimate host, ignoring the injected header.
        return FetchResult(302, "", {"Location": "https://example.com/dash"})

    mod = make_scanner()
    with patch(
        "reconx.modules.hostheader.fetch_url",
        new=AsyncMock(side_effect=_side_effect),
    ):
        res = asyncio.run(mod.run("example.com", {}))

    assert res.status == "completed"
    assert res.result_count == 0


def test_marker_as_plain_text_not_flagged():
    """The marker appearing as bare text (not an absolute URL) is ignored."""

    body = (
        "<html><body>Blocked host: evil.reconx.test is not allowed."
        "</body></html>"
    )

    def _side_effect(url, **kwargs):
        return FetchResult(200, body, {"Content-Type": "text/html"})

    mod = make_scanner()
    with patch(
        "reconx.modules.hostheader.fetch_url",
        new=AsyncMock(side_effect=_side_effect),
    ):
        res = asyncio.run(mod.run("example.com", {}))

    # The marker is only present as plain text, not inside an absolute URL.
    assert res.status == "completed"
    assert res.result_count == 0


# ---------------------------------------------------------------------------
# (c) Error / all-requests-fail case — returns cleanly without crashing
# ---------------------------------------------------------------------------


def test_all_requests_fail_returns_status():
    """When every fetch raises, the module completes with no findings."""
    mod = make_scanner()
    with patch(
        "reconx.modules.hostheader.fetch_url",
        new=AsyncMock(side_effect=RuntimeError("network down")),
    ):
        res = asyncio.run(mod.run("example.com", {}))

    # Per-request exceptions are swallowed in _check_technique, so the module
    # still completes successfully with zero findings.
    assert res.status == "completed"
    assert res.result_count == 0
    assert res.module_name == "hostheader"


def test_failed_fetchresult_yields_no_findings():
    """A failed FetchResult (status 0, no headers) yields no findings."""
    mod = make_scanner()
    failed = FetchResult(0, "", {}, error="request failed")
    with patch(
        "reconx.modules.hostheader.fetch_url",
        new=AsyncMock(return_value=failed),
    ):
        res = asyncio.run(mod.run("example.com", {}))

    assert res.status == "completed"
    assert res.result_count == 0


# ---------------------------------------------------------------------------
# (d) Field / severity correctness — body reflection is medium, plus de-dup
# ---------------------------------------------------------------------------


def test_body_reflection_is_medium_severity():
    """Marker reflected inside an absolute URL in the body => medium finding."""

    body = (
        "<html><head>"
        f"<link rel='canonical' href='https://{MARKER_HOST}/login'>"
        "</head><body>hi</body></html>"
    )

    def _side_effect(url, **kwargs):
        injected = kwargs.get("headers", {})
        # Only the host-override technique poisons the body here.
        if injected.get("Host") == MARKER_HOST:
            return FetchResult(200, body, {"Content-Type": "text/html"})
        return _clean_page()

    mod = make_scanner()
    with patch(
        "reconx.modules.hostheader.fetch_url",
        new=AsyncMock(side_effect=_side_effect),
    ):
        res = asyncio.run(mod.run("example.com", {}))

    mediums = [r for r in res.results if r.severity == "medium"]
    assert mediums, "expected a medium-severity body-reflection finding"
    finding = mediums[0]
    assert finding.technique == "host-override"
    assert finding.reflected is True
    assert finding.severity == "medium"
    assert MARKER_HOST in finding.evidence
    assert finding.url == "https://example.com"


def test_dedup_one_result_per_technique_and_context_written():
    """Every technique that reflects yields exactly one (deduped) finding.

    Also verifies the module writes its results into ``context['hostheader']``.
    """

    def _side_effect(url, **kwargs):
        # Every technique poisons the Location header => without dedup we could
        # get duplicates; with dedup we get one finding per technique.
        return FetchResult(
            301, "", {"Location": f"https://{MARKER_HOST}/"}
        )

    context: dict = {}
    mod = make_scanner()
    with patch(
        "reconx.modules.hostheader.fetch_url",
        new=AsyncMock(side_effect=_side_effect),
    ):
        res = asyncio.run(mod.run("example.com", context))

    techniques = [r.technique for r in res.results]
    assert len(techniques) == len(set(techniques)), "duplicate techniques present"
    # All findings here are Location-header based => high severity.
    assert all(r.severity == "high" for r in res.results)
    assert all(r.reflected is True for r in res.results)

    # Context is populated under the module name with the same findings.
    assert "hostheader" in context
    assert context["hostheader"] == res.results
    assert res.result_count == len(res.results)
