"""
Tests for the CORS misconfiguration detection module (``reconx.modules.cors``).

All network I/O is mocked via ``unittest.mock.AsyncMock`` patched over the
module's ``fetch_url`` symbol, so these tests run fully offline.  Mocked
responses are real :class:`reconx.utils.network.FetchResult` instances so both
tuple-unpacking and attribute access behave like production.
"""

import asyncio

from unittest.mock import AsyncMock, patch

from reconx.core.config import get_default_config
from reconx.modules.cors import CORSScanner
from reconx.utils.network import FetchResult


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

# The base origin the scanner derives for target "example.com".
BASE_URL = "https://example.com"
HOST = "example.com"

# Crafted origins the scanner is expected to send.
EVIL = "https://evil.example.org"
NULL = "null"
SUFFIX = f"https://{HOST}.evil.org"
PREFIX = f"https://evil{HOST}"
SUBDOMAIN = f"https://sub.{HOST}"


def _no_cors_response() -> FetchResult:
    """A response with no CORS headers at all."""
    return FetchResult(200, "<html>ok</html>", {"Content-Type": "text/html"})


def make_scanner():
    cfg = get_default_config()
    return CORSScanner(cfg)


# ---------------------------------------------------------------------------
# (a) Positive detection — reflected origin with credentials => high
# ---------------------------------------------------------------------------


def test_reflected_origin_with_credentials_is_high():
    """Server reflecting an arbitrary attacker origin + creds => high severity."""

    def _side_effect(url, **kwargs):
        origin = kwargs.get("headers", {}).get("Origin", "")
        if origin == EVIL:
            return FetchResult(
                200,
                "{}",
                {
                    "Access-Control-Allow-Origin": EVIL,
                    "Access-Control-Allow-Credentials": "true",
                },
            )
        return _no_cors_response()

    mod = make_scanner()
    with patch(
        "reconx.modules.cors.fetch_url",
        new=AsyncMock(side_effect=_side_effect),
    ):
        res = asyncio.run(mod.run("example.com", {}))

    assert res.status == "completed"
    assert res.result_count >= 1

    reflected = [r for r in res.results if r.misconfig_type == "reflected-origin"]
    assert reflected, "expected a reflected-origin finding"
    finding = reflected[0]
    assert finding.vulnerable is True
    assert finding.severity == "high"
    assert finding.acac is True
    assert finding.acao == EVIL
    assert finding.origin_tested == EVIL
    assert EVIL in finding.evidence


# ---------------------------------------------------------------------------
# (b) Clean / negative case — strict same-origin policy, zero findings
# ---------------------------------------------------------------------------


def test_clean_target_yields_no_findings():
    """A server that never reflects untrusted origins produces no findings."""

    def _side_effect(url, **kwargs):
        # Only ever trusts its own legitimate origin, never the probes.
        return FetchResult(
            200,
            "{}",
            {
                "Access-Control-Allow-Origin": "https://example.com",
                "Access-Control-Allow-Credentials": "true",
            },
        )

    mod = make_scanner()
    with patch(
        "reconx.modules.cors.fetch_url",
        new=AsyncMock(side_effect=_side_effect),
    ):
        res = asyncio.run(mod.run("example.com", {}))

    assert res.status == "completed"
    assert res.result_count == 0
    assert res.results == []


def test_no_cors_headers_yields_no_findings():
    """Endpoints returning no CORS headers must produce no results."""
    mod = make_scanner()
    with patch(
        "reconx.modules.cors.fetch_url",
        new=AsyncMock(return_value=_no_cors_response()),
    ):
        res = asyncio.run(mod.run("example.com", {}))

    assert res.status == "completed"
    assert res.result_count == 0


# ---------------------------------------------------------------------------
# (c) Error / all-requests-fail case — returns status, does not crash
# ---------------------------------------------------------------------------


def test_all_requests_fail_returns_status():
    """When every fetch raises, the module returns cleanly with no findings."""
    mod = make_scanner()
    with patch(
        "reconx.modules.cors.fetch_url",
        new=AsyncMock(side_effect=RuntimeError("network down")),
    ):
        res = asyncio.run(mod.run("example.com", {}))

    # Per-request exceptions are swallowed inside _check_url, so the module
    # still completes successfully with zero findings.
    assert res.status == "completed"
    assert res.result_count == 0
    assert res.module_name == "cors"


def test_failed_fetchresult_yields_no_findings():
    """A failed FetchResult (status 0, no headers) yields no findings."""
    mod = make_scanner()
    failed = FetchResult(0, "", {}, error="request failed")
    with patch(
        "reconx.modules.cors.fetch_url",
        new=AsyncMock(return_value=failed),
    ):
        res = asyncio.run(mod.run("example.com", {}))

    assert res.status == "completed"
    assert res.result_count == 0


# ---------------------------------------------------------------------------
# (d) Field / severity correctness on specific misconfig types
# ---------------------------------------------------------------------------


def test_wildcard_with_credentials_is_critical():
    """ACAO '*' with credentials => critical, vulnerable True."""

    def _side_effect(url, **kwargs):
        return FetchResult(
            200,
            "{}",
            {
                "access-control-allow-origin": "*",
                "access-control-allow-credentials": "TRUE",  # case-insensitive
            },
        )

    mod = make_scanner()
    with patch(
        "reconx.modules.cors.fetch_url",
        new=AsyncMock(side_effect=_side_effect),
    ):
        res = asyncio.run(mod.run("example.com", {}))

    assert res.status == "completed"
    wc = [r for r in res.results if r.misconfig_type == "wildcard-with-credentials"]
    assert wc, "expected a wildcard-with-credentials finding"
    finding = wc[0]
    assert finding.severity == "critical"
    assert finding.vulnerable is True
    assert finding.acac is True
    assert finding.acao == "*"


def test_wildcard_without_credentials_is_info_not_vulnerable():
    """ACAO '*' without credentials => info, vulnerable False."""

    def _side_effect(url, **kwargs):
        return FetchResult(
            200,
            "{}",
            {"Access-Control-Allow-Origin": "*"},
        )

    mod = make_scanner()
    with patch(
        "reconx.modules.cors.fetch_url",
        new=AsyncMock(side_effect=_side_effect),
    ):
        res = asyncio.run(mod.run("example.com", {}))

    assert res.status == "completed"
    wc = [r for r in res.results if r.misconfig_type == "wildcard"]
    assert wc, "expected a wildcard (info) finding"
    finding = wc[0]
    assert finding.severity == "info"
    assert finding.vulnerable is False
    assert finding.acac is False


def test_null_origin_without_credentials_is_medium():
    """ACAO 'null' without credentials => null-origin, medium severity."""

    def _side_effect(url, **kwargs):
        origin = kwargs.get("headers", {}).get("Origin", "")
        if origin == NULL:
            return FetchResult(
                200,
                "{}",
                {"Access-Control-Allow-Origin": "null"},
            )
        return _no_cors_response()

    mod = make_scanner()
    with patch(
        "reconx.modules.cors.fetch_url",
        new=AsyncMock(side_effect=_side_effect),
    ):
        res = asyncio.run(mod.run("example.com", {}))

    assert res.status == "completed"
    nulls = [r for r in res.results if r.misconfig_type == "null-origin"]
    assert nulls, "expected a null-origin finding"
    finding = nulls[0]
    assert finding.severity == "medium"
    assert finding.vulnerable is True
    assert finding.acao == "null"
    assert finding.origin_tested == NULL


def test_suffix_match_detected_high():
    """Server reflecting '<host>.evil.org' => suffix-match, high severity."""

    def _side_effect(url, **kwargs):
        origin = kwargs.get("headers", {}).get("Origin", "")
        if origin == SUFFIX:
            return FetchResult(
                200,
                "{}",
                {"Access-Control-Allow-Origin": SUFFIX},
            )
        return _no_cors_response()

    mod = make_scanner()
    with patch(
        "reconx.modules.cors.fetch_url",
        new=AsyncMock(side_effect=_side_effect),
    ):
        res = asyncio.run(mod.run("example.com", {}))

    suffix = [r for r in res.results if r.misconfig_type == "suffix-match"]
    assert suffix, "expected a suffix-match finding"
    assert suffix[0].severity == "high"
    assert suffix[0].vulnerable is True


def test_dedup_one_result_per_type_per_url():
    """The same misconfig on every probe is reported once per (url, type)."""

    # Reflect whatever origin is sent => every probe would otherwise produce
    # a reflected-style finding, but baseline/suffix/prefix/subdomain are
    # distinct types. Here we force ACAO '*' on every probe so dedup applies.
    def _side_effect(url, **kwargs):
        return FetchResult(
            200,
            "{}",
            {
                "Access-Control-Allow-Origin": "*",
                "Access-Control-Allow-Credentials": "true",
            },
        )

    mod = make_scanner()
    with patch(
        "reconx.modules.cors.fetch_url",
        new=AsyncMock(side_effect=_side_effect),
    ):
        res = asyncio.run(mod.run("example.com", {}))

    wc = [r for r in res.results if r.misconfig_type == "wildcard-with-credentials"]
    # One base URL probe set => exactly one wildcard-with-credentials per url.
    # The base URL maps to a single url, so dedup yields exactly one.
    by_url = {}
    for r in wc:
        by_url.setdefault(r.url, 0)
        by_url[r.url] += 1
    assert all(count == 1 for count in by_url.values())
