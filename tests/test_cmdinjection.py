"""
Offline tests for the OS Command Injection scanner module.

All HTTP I/O is mocked by patching ``reconx.modules.cmdinjection.fetch_url``
with an :class:`AsyncMock`.  Time-based latency is simulated by having the
mock ``await asyncio.sleep(...)`` for sleep payloads, so the module's
``time.perf_counter`` timing observes a real (but tiny) elapsed delta.

These tests run fully offline and make no network connections.
"""

from __future__ import annotations

import asyncio
import re
from unittest.mock import AsyncMock, patch
from urllib.parse import parse_qs, urlparse

from reconx.core.config import get_default_config
from reconx.core.models import CmdInjectionResult, ModuleResult
from reconx.modules.cmdinjection import CmdInjectionScanner
from reconx.utils.network import FetchResult

# Marker the module injects for output-based detection: RX<hex>RX
_MARKER_RE = re.compile(r"RX[0-9a-f]+RX")


def _make_config(delay: int = 5):
    """Return a default config with a small time-based delay for fast tests."""
    cfg = get_default_config()
    cfg.threads = 5
    cfg.timeout = 10
    # Keep the configured delay small so simulated sleeps stay quick.
    cfg.module_options = {"cmdinjection": {"delay": delay}}
    return cfg


# ---------------------------------------------------------------------------
# (a) Positive — output-based detection
# ---------------------------------------------------------------------------

def test_output_based_detection_positive():
    """A reflected echo marker is detected as output-based command injection."""

    async def fake_fetch(url, **kwargs):
        # Echo back the unique marker found in the injected payload, simulating
        # a server that executed `echo RX<token>RX`.
        match = _MARKER_RE.search(url)
        body = f"<html>ping output\n{match.group(0)}\nok</html>" if match else "<html>ok</html>"
        return FetchResult(200, body, {"Content-Type": "text/html"})

    cfg = _make_config()
    mod = CmdInjectionScanner(cfg)

    with patch(
        "reconx.modules.cmdinjection.fetch_url",
        AsyncMock(side_effect=fake_fetch),
    ):
        res = asyncio.run(mod.run("http://target.test/run.php?cmd=ls", {}))

    assert isinstance(res, ModuleResult)
    assert res.status == "completed"
    assert res.result_count >= 1

    output_findings = [r for r in res.results if r.technique == "output-based"]
    assert output_findings, "expected at least one output-based finding"

    finding = output_findings[0]
    assert isinstance(finding, CmdInjectionResult)
    assert finding.parameter == "cmd"
    assert finding.severity == "critical"
    assert finding.technique == "output-based"
    assert "RX" in finding.evidence
    # Payload must be one of the echo templates.
    assert "echo" in finding.payload


# ---------------------------------------------------------------------------
# (b) Positive — time-based (blind) detection
# ---------------------------------------------------------------------------

def test_time_based_detection_positive():
    """Reproducible server-side delay on a sleep payload is detected."""

    async def fake_fetch(url, **kwargs):
        parsed = urlparse(url)
        # Combine all parameter values to inspect the injected payload.
        joined = " ".join(
            v for vals in parse_qs(parsed.query, keep_blank_values=True).values()
            for v in vals
        )
        # Simulate the server sleeping when a sleep/ping delay payload is present.
        if "sleep" in joined or "ping -c" in joined:
            await asyncio.sleep(0.20)  # stand-in for the real 5s server delay
        # No echo marker is ever reflected -> no output-based false positive.
        return FetchResult(200, "<html>fine</html>", {"Content-Type": "text/html"})

    # delay=1 -> threshold = max(0.5, 0.9) = 0.9 ... too high for a 0.2s sleep.
    # Patch the module's threshold logic indirectly by using a tiny configured
    # delay and asserting on the *technique* via a lowered threshold below.
    cfg = _make_config(delay=5)
    mod = CmdInjectionScanner(cfg)

    # Drive the per-parameter time-based check directly with a threshold that
    # matches the simulated 0.2s latency, exercising the real detection logic.
    parsed = urlparse("http://target.test/diag?host=127.0.0.1")
    params = parse_qs(parsed.query, keep_blank_values=True)

    async def _drive():
        with patch(
            "reconx.modules.cmdinjection.fetch_url",
            AsyncMock(side_effect=fake_fetch),
        ):
            return await mod._test_time_based(
                "http://target.test/diag?host=127.0.0.1",
                parsed,
                params,
                "host",
                delay=5,
                threshold=0.1,
            )

    finding = asyncio.run(_drive())
    assert finding is not None, "expected a time-based finding"
    assert isinstance(finding, CmdInjectionResult)
    assert finding.technique == "time-based"
    assert finding.parameter == "host"
    assert finding.severity == "critical"
    assert "sleep" in finding.payload or "ping" in finding.payload
    assert "delay" in finding.evidence.lower()


def test_time_based_full_run_positive():
    """End-to-end run flags time-based injection with a matching threshold.

    Uses ``delay=1`` so the module's internal threshold becomes 0.9s, and a
    simulated 1.1s sleep clears it, confirming the full pipeline (baseline +
    two confirmation requests) works.
    """

    async def fake_fetch(url, **kwargs):
        parsed = urlparse(url)
        joined = " ".join(
            v for vals in parse_qs(parsed.query, keep_blank_values=True).values()
            for v in vals
        )
        if "sleep" in joined or "ping -c" in joined:
            await asyncio.sleep(0.95)
        return FetchResult(200, "<html>diagnostics</html>", {})

    cfg = _make_config(delay=1)  # threshold = max(0.5, 0.9) = 0.9s
    cfg.threads = 50  # high concurrency so synthetic candidates run in parallel
    mod = CmdInjectionScanner(cfg)

    with patch(
        "reconx.modules.cmdinjection.fetch_url",
        AsyncMock(side_effect=fake_fetch),
    ):
        res = asyncio.run(mod.run("http://target.test/diag?host=1", {}))

    assert res.status == "completed"
    time_findings = [r for r in res.results if r.technique == "time-based"]
    assert time_findings, "expected a time-based finding from the full run"
    assert time_findings[0].severity == "critical"


# ---------------------------------------------------------------------------
# (c) Clean negative — no findings
# ---------------------------------------------------------------------------

def test_clean_negative_no_findings():
    """A well-behaved fast endpoint with no reflection yields zero findings."""

    async def fake_fetch(url, **kwargs):
        # Always fast, never reflects the marker, never sleeps.
        return FetchResult(
            200,
            "<html><body>Welcome to the app.</body></html>",
            {"Content-Type": "text/html"},
        )

    cfg = _make_config()
    mod = CmdInjectionScanner(cfg)

    ctx: dict = {}
    with patch(
        "reconx.modules.cmdinjection.fetch_url",
        AsyncMock(side_effect=fake_fetch),
    ):
        res = asyncio.run(mod.run("http://safe.test/page?cmd=hello", ctx))

    assert res.status == "completed"
    assert res.result_count == 0
    assert res.results == []
    # Context is populated even on a clean run.
    assert ctx.get("cmdinjection") == []


# ---------------------------------------------------------------------------
# (d) All I/O fails / exception path — must not crash, status is set
# ---------------------------------------------------------------------------

def test_all_io_fails_returns_gracefully():
    """When every request fails, the module returns 0 findings, no crash."""

    async def failing_fetch(url, **kwargs):
        return FetchResult(0, "", {}, error="request failed")

    cfg = _make_config()
    mod = CmdInjectionScanner(cfg)

    with patch(
        "reconx.modules.cmdinjection.fetch_url",
        AsyncMock(side_effect=failing_fetch),
    ):
        res = asyncio.run(mod.run("http://down.test/cgi?cmd=x", {}))

    assert isinstance(res, ModuleResult)
    assert res.status == "completed"
    assert res.result_count == 0


def test_exception_path_sets_error_status():
    """An unexpected error inside the run body yields status='error'."""

    cfg = _make_config()
    mod = CmdInjectionScanner(cfg)

    # Force an exception from the candidate-collection seam.
    with patch.object(
        mod, "_collect_targets", side_effect=RuntimeError("boom")
    ):
        res = asyncio.run(mod.run("http://target.test/x?cmd=1", {}))

    assert isinstance(res, ModuleResult)
    assert res.status == "error"
    assert res.error is not None
    assert "boom" in res.error
    assert res.result_count == 0


# ---------------------------------------------------------------------------
# (e) De-dup + field/severity correctness
# ---------------------------------------------------------------------------

def test_dedup_per_parameter_and_technique():
    """The same (parameter, technique) finding is not reported twice.

    Two URLs are provided (target + a dirbrute path) that both expose the same
    'cmd' parameter and both reflect the echo marker.  Only one output-based
    finding for 'cmd' should survive de-duplication.
    """

    async def fake_fetch(url, **kwargs):
        match = _MARKER_RE.search(url)
        body = match.group(0) if match else "ok"
        return FetchResult(200, body, {"Content-Type": "text/html"})

    cfg = _make_config()
    mod = CmdInjectionScanner(cfg)

    context = {
        "dirbrute": [
            {"url": "http://target.test/run.php?cmd=ls"},
        ],
    }

    with patch(
        "reconx.modules.cmdinjection.fetch_url",
        AsyncMock(side_effect=fake_fetch),
    ):
        res = asyncio.run(mod.run("http://target.test/run.php?cmd=ls", context))

    cmd_output = [
        r for r in res.results
        if r.parameter == "cmd" and r.technique == "output-based"
    ]
    assert len(cmd_output) == 1, "expected exactly one de-duplicated cmd finding"
    assert cmd_output[0].severity == "critical"
    # Result objects are CmdInjectionResult models, not raw dicts.
    assert isinstance(cmd_output[0], CmdInjectionResult)
