"""
Tests for the WAF (Web Application Firewall) detection module.

All network I/O is mocked via ``reconx.utils.network.FetchResult`` instances
so the tests run fully offline.  The real :class:`WAFScanner` is exercised
end-to-end through its ``run()`` entry point.
"""

import asyncio
from unittest.mock import AsyncMock, patch

from reconx.core.config import get_default_config
from reconx.core.models import WAFResult
from reconx.modules.waf import WAFScanner, MALICIOUS_QUERY
from reconx.utils.network import FetchResult


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

CLEAN_BODY = "<html><body><h1>Welcome to example.com</h1></body></html>"


def _make_module():
    return WAFScanner(get_default_config())


def _is_payload_url(url: str) -> bool:
    """True if the URL is the malicious probe (carries the noisy query)."""
    return MALICIOUS_QUERY.split("?", 1)[-1].split("&", 1)[0] in url or "?" in url


# ---------------------------------------------------------------------------
# (a) Positive detection — Cloudflare via the cf-ray header
# ---------------------------------------------------------------------------


def test_cloudflare_detected_high_confidence():
    """A cf-ray header on the baseline response yields a high-confidence
    Cloudflare detection."""

    def _side_effect(url, *args, **kwargs):
        headers = {
            "Server": "cloudflare",
            "CF-RAY": "7d1a2b3c4d5e6f7a-LHR",
            "Content-Type": "text/html",
        }
        return FetchResult(200, CLEAN_BODY, headers)

    mod = _make_module()
    with patch("reconx.modules.waf.fetch_url", new=AsyncMock(side_effect=_side_effect)):
        res = asyncio.run(mod.run("example.com", {}))

    assert res.status == "completed"
    assert res.result_count == 1
    finding = res.results[0]
    assert finding.waf_name == "Cloudflare"
    assert finding.manufacturer == "Cloudflare Inc."
    assert finding.detected is True
    assert finding.confidence == "high"  # header match -> high
    assert "cf-ray" in finding.evidence.lower()


# ---------------------------------------------------------------------------
# (b) Clean / negative case — no WAF, no findings
# ---------------------------------------------------------------------------


def test_clean_site_no_waf():
    """A plain site with benign headers and identical baseline/payload status
    produces zero findings."""

    def _side_effect(url, *args, **kwargs):
        headers = {"Server": "nginx/1.25.1", "Content-Type": "text/html"}
        return FetchResult(200, CLEAN_BODY, headers)

    mod = _make_module()
    with patch("reconx.modules.waf.fetch_url", new=AsyncMock(side_effect=_side_effect)):
        res = asyncio.run(mod.run("example.com", {}))

    assert res.status == "completed"
    assert res.result_count == 0
    assert res.results == []


# ---------------------------------------------------------------------------
# (c) Error / all-requests-fail — fetch_url raises, module survives
# ---------------------------------------------------------------------------


def test_all_probes_fail_returns_status_without_crashing():
    """When every fetch_url call raises, the module must not crash; it returns
    a completed result with zero findings (failed probes are skipped)."""

    mod = _make_module()
    with patch(
        "reconx.modules.waf.fetch_url",
        new=AsyncMock(side_effect=RuntimeError("network down")),
    ):
        res = asyncio.run(mod.run("example.com", {}))

    # Probe-level failures are swallowed -> completed with no findings.
    assert res.status == "completed"
    assert res.result_count == 0
    assert res.results == []


def test_run_level_exception_returns_error_status():
    """If something unexpected blows up inside run() (here: a bad config that
    makes normalisation/analysis raise), the module returns status='error'."""

    mod = _make_module()
    # Force an exception inside run() by making module_options access explode.
    with patch.object(
        type(mod),
        "_normalise_target",
        side_effect=ValueError("boom"),
    ):
        res = asyncio.run(mod.run("example.com", {}))

    assert res.status == "error"
    assert res.error is not None
    assert "boom" in res.error
    assert res.result_count == 0


# ---------------------------------------------------------------------------
# (d) Field / trigger correctness — payload-triggered generic fallback
# ---------------------------------------------------------------------------


def test_generic_fallback_on_payload_block():
    """No named WAF, but the malicious probe is blocked (403) while the
    baseline is 200 -> Generic/Unknown WAF, low confidence, trigger=payload."""

    def _side_effect(url, *args, **kwargs):
        if "?" in url:  # malicious probe
            return FetchResult(403, "Forbidden", {"Server": "nginx"})
        return FetchResult(200, CLEAN_BODY, {"Server": "nginx"})

    mod = _make_module()
    with patch("reconx.modules.waf.fetch_url", new=AsyncMock(side_effect=_side_effect)):
        res = asyncio.run(mod.run("example.com", {}))

    assert res.status == "completed"
    assert res.result_count == 1
    finding = res.results[0]
    assert isinstance(finding, WAFResult)
    assert finding.waf_name == "Generic/Unknown WAF"
    assert finding.confidence == "low"
    assert finding.trigger == "payload"
    assert finding.detected is True
    assert "403" in finding.evidence


# ---------------------------------------------------------------------------
# Extra: cookie-based detection (Imperva) only on the payload response
# ---------------------------------------------------------------------------


def test_imperva_cookie_detection_trigger_payload():
    """Imperva sets an incap_ses cookie only when the payload trips it; the
    trigger must reflect the payload probe and confidence must be high."""

    def _side_effect(url, *args, **kwargs):
        if "?" in url:  # malicious probe trips Incapsula
            headers = {
                "Server": "nginx",
                "Set-Cookie": "incap_ses_123=abcdef; path=/",
                "X-Iinfo": "1-23456789-23456790 0NNN RT(...)",
            }
            return FetchResult(200, "Request blocked", headers)
        return FetchResult(200, CLEAN_BODY, {"Server": "nginx"})

    mod = _make_module()
    with patch("reconx.modules.waf.fetch_url", new=AsyncMock(side_effect=_side_effect)):
        res = asyncio.run(mod.run("example.com", {}))

    assert res.status == "completed"
    names = [r.waf_name for r in res.results]
    assert "Imperva Incapsula" in names
    imperva = next(r for r in res.results if r.waf_name == "Imperva Incapsula")
    assert imperva.manufacturer == "Imperva"
    assert imperva.confidence == "high"
    assert imperva.trigger == "payload"


# ---------------------------------------------------------------------------
# Extra: dedup — same WAF matching on both responses yields a single result
# ---------------------------------------------------------------------------


def test_single_result_per_waf_name():
    """Cloudflare evidence on both baseline and payload still yields exactly
    one Cloudflare finding (deduped per waf_name)."""

    def _side_effect(url, *args, **kwargs):
        headers = {"Server": "cloudflare", "CF-Ray": "abc-LHR"}
        return FetchResult(200, CLEAN_BODY, headers)

    mod = _make_module()
    with patch("reconx.modules.waf.fetch_url", new=AsyncMock(side_effect=_side_effect)):
        res = asyncio.run(mod.run("example.com", {}))

    cloudflare = [r for r in res.results if r.waf_name == "Cloudflare"]
    assert len(cloudflare) == 1
