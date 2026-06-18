"""
Offline tests for the ParamMiner (paramminer) hidden-parameter module.

All HTTP I/O is patched at the module's ``fetch_url`` seam so these tests run
fully offline and deterministically. The fake ``fetch_url`` echoes the query
string back into the response body, which lets us simulate parameter
reflection for arbitrary canary tokens.
"""

from __future__ import annotations

import asyncio
from unittest.mock import AsyncMock, patch
from urllib.parse import parse_qs, urlparse

from reconx.core.config import get_default_config
from reconx.core.models import ModuleResult, ParamResult
from reconx.modules.paramminer import ParamMiner
from reconx.utils.network import FetchResult

BASE_LEN = 500
BASE_BODY = "x" * BASE_LEN


def _make_module():
    cfg = get_default_config()
    return ParamMiner(cfg)


# ---------------------------------------------------------------------------
# (a) Positive detection — a specific param's canary is reflected.
# ---------------------------------------------------------------------------

def test_reflected_param_detected():
    """A param whose canary echoes into the body is discovered as 'reflected'."""

    async def fake_fetch(url, *args, **kwargs):
        qs = parse_qs(urlparse(url).query, keep_blank_values=True)
        body = BASE_BODY
        # Simulate a server that reflects ONLY the value of the 'debug' param.
        if "debug" in qs:
            body = BASE_BODY + " reflected=" + qs["debug"][0]
        return FetchResult(200, body, {"Content-Type": "text/html"})

    mod = _make_module()
    with patch(
        "reconx.modules.paramminer.fetch_url",
        AsyncMock(side_effect=fake_fetch),
    ):
        res = asyncio.run(mod.run("example.com", {}))

    assert isinstance(res, ModuleResult)
    assert res.status == "completed"
    assert res.result_count == 1
    found = res.results[0]
    assert isinstance(found, ParamResult)
    assert found.parameter == "debug"
    assert found.evidence == "reflected"
    assert found.method == "GET"
    assert found.status_code == 200
    assert found.url == "https://example.com"


# ---------------------------------------------------------------------------
# (b) Clean negative — static page, identical responses => zero findings.
# ---------------------------------------------------------------------------

def test_clean_negative_no_findings():
    """A static page that never reflects/changes yields no parameters."""

    async def fake_fetch(url, *args, **kwargs):
        # Always the same status + body regardless of params -> no signal.
        return FetchResult(200, BASE_BODY, {"Content-Type": "text/html"})

    mod = _make_module()
    with patch(
        "reconx.modules.paramminer.fetch_url",
        AsyncMock(side_effect=fake_fetch),
    ):
        res = asyncio.run(mod.run("https://example.com", {}))

    assert res.status == "completed"
    assert res.result_count == 0
    assert res.results == []


# ---------------------------------------------------------------------------
# (c) All I/O fails — module returns gracefully with a status, no crash.
# ---------------------------------------------------------------------------

def test_all_io_fails_returns_gracefully():
    """When every request fails (status 0), the module completes with 0 findings."""

    async def fail_fetch(url, *args, **kwargs):
        return FetchResult(0, "", {}, error="request failed")

    mod = _make_module()
    with patch(
        "reconx.modules.paramminer.fetch_url",
        AsyncMock(side_effect=fail_fetch),
    ):
        res = asyncio.run(mod.run("example.com", {}))

    assert isinstance(res, ModuleResult)
    assert res.status == "completed"  # graceful: baseline failed, no work to do
    assert res.result_count == 0


def test_fetch_raises_does_not_crash():
    """An exception inside the I/O seam is swallowed; module still returns."""

    mod = _make_module()
    with patch(
        "reconx.modules.paramminer.fetch_url",
        AsyncMock(side_effect=RuntimeError("boom")),
    ):
        res = asyncio.run(mod.run("example.com", {}))

    assert isinstance(res, ModuleResult)
    assert res.status in {"completed", "error"}
    assert res.result_count == 0


# ---------------------------------------------------------------------------
# (d) Field / evidence correctness — length-change path & length_delta sign.
# ---------------------------------------------------------------------------

def test_length_change_evidence_and_delta():
    """A param that grows the body (no reflection) is flagged 'length-change'."""

    async def fake_fetch(url, *args, **kwargs):
        qs = parse_qs(urlparse(url).query, keep_blank_values=True)
        # 'page' makes the body much LARGER but does NOT reflect the canary.
        if "page" in qs:
            return FetchResult(200, BASE_BODY + ("y" * 300), {"Content-Type": "text/html"})
        return FetchResult(200, BASE_BODY, {"Content-Type": "text/html"})

    mod = _make_module()
    with patch(
        "reconx.modules.paramminer.fetch_url",
        AsyncMock(side_effect=fake_fetch),
    ):
        res = asyncio.run(mod.run("example.com", {}))

    assert res.status == "completed"
    assert res.result_count == 1
    found = res.results[0]
    assert found.parameter == "page"
    assert found.evidence == "length-change"
    # Body grew by 300 bytes relative to the baseline (500 -> 800).
    assert found.length_delta == 300
    assert found.status_code == 200


def test_status_change_evidence():
    """A param that flips the status code (no reflection) -> 'status-change'."""

    async def fake_fetch(url, *args, **kwargs):
        qs = parse_qs(urlparse(url).query, keep_blank_values=True)
        if "admin" in qs:
            # Same-length body so only the status differs from baseline.
            return FetchResult(403, BASE_BODY, {"Content-Type": "text/html"})
        return FetchResult(200, BASE_BODY, {"Content-Type": "text/html"})

    mod = _make_module()
    with patch(
        "reconx.modules.paramminer.fetch_url",
        AsyncMock(side_effect=fake_fetch),
    ):
        res = asyncio.run(mod.run("example.com", {}))

    assert res.status == "completed"
    assert res.result_count == 1
    found = res.results[0]
    assert found.parameter == "admin"
    assert found.evidence == "status-change"
    assert found.status_code == 403


def test_context_is_populated():
    """On success the module writes its results under context['paramminer']."""

    async def fake_fetch(url, *args, **kwargs):
        qs = parse_qs(urlparse(url).query, keep_blank_values=True)
        body = BASE_BODY
        if "token" in qs:
            body = BASE_BODY + " echo=" + qs["token"][0]
        return FetchResult(200, body, {"Content-Type": "text/html"})

    mod = _make_module()
    ctx: dict = {}
    with patch(
        "reconx.modules.paramminer.fetch_url",
        AsyncMock(side_effect=fake_fetch),
    ):
        res = asyncio.run(mod.run("example.com", ctx))

    assert "paramminer" in ctx
    assert len(ctx["paramminer"]) == res.result_count == 1
    assert ctx["paramminer"][0].parameter == "token"
    assert ctx["paramminer"][0].evidence == "reflected"
