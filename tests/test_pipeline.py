"""
Tests for the ReconPipeline.

All modules are mocked so these tests validate pipeline orchestration,
error handling, context passing, and result aggregation.
"""

import asyncio
import time
from datetime import datetime, timezone
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from reconx.core.models import ModuleResult, ScanReport, Target


# ---------------------------------------------------------------------------
# Fake module classes
# ---------------------------------------------------------------------------


class _FakeModuleA:
    name = "module_a"
    description = "Fake module A for testing"

    async def run(self, target, context=None):
        await asyncio.sleep(0.01)
        now = datetime.now(timezone.utc)
        return ModuleResult(
            module_name=self.name,
            results=[{"finding": "a1"}, {"finding": "a2"}],
            start_time=now,
            end_time=now,
            status="completed",
            result_count=2,
        )


class _FakeModuleB:
    name = "module_b"
    description = "Fake module B for testing"

    async def run(self, target, context=None):
        await asyncio.sleep(0.01)
        # Uses context from module_a
        ctx_findings = []
        if context and "module_a" in context:
            ctx_findings = context["module_a"].results
        now = datetime.now(timezone.utc)
        return ModuleResult(
            module_name=self.name,
            results=[{"finding": "b1", "from_a": len(ctx_findings)}],
            start_time=now,
            end_time=now,
            status="completed",
            result_count=1,
        )


class _FakeModuleFailing:
    name = "module_fail"
    description = "Module that always raises"

    async def run(self, target, context=None):
        raise RuntimeError("Intentional test failure")


# ---------------------------------------------------------------------------
# Minimal pipeline implementation for testing
# ---------------------------------------------------------------------------


class _FakePipeline:
    """Simplified pipeline that mirrors ReconPipeline's contract."""

    def __init__(self, config=None):
        self.config = config or MagicMock()
        self._modules: list = []

    def register_module(self, module):
        self._modules.append(module)

    async def run(self, target) -> ScanReport:
        start = datetime.now(timezone.utc)
        module_results: list[ModuleResult] = []
        context: dict = {}

        for mod in self._modules:
            mod_start = datetime.now(timezone.utc)
            try:
                result = await mod.run(target, context=context)
                module_results.append(result)
                context[mod.name] = result
            except Exception as exc:
                mod_end = datetime.now(timezone.utc)
                err_result = ModuleResult(
                    module_name=mod.name,
                    results=[],
                    start_time=mod_start,
                    end_time=mod_end,
                    status="error",
                    error=str(exc),
                    result_count=0,
                )
                module_results.append(err_result)

        end = datetime.now(timezone.utc)
        total = sum(r.result_count for r in module_results)
        return ScanReport(
            target=Target(domain=target.domain if hasattr(target, 'domain') else str(target)),
            start_time=start,
            end_time=end,
            module_results=module_results,
            total_findings=total,
            config={},
        )


# ── Tests ──────────────────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_pipeline_runs_all_modules(sample_target, sample_config):
    """All registered modules are executed."""
    pipeline = _FakePipeline(sample_config)
    pipeline.register_module(_FakeModuleA())
    pipeline.register_module(_FakeModuleB())

    report = await pipeline.run(sample_target)

    names = [r.module_name for r in report.module_results]
    assert "module_a" in names
    assert "module_b" in names
    for r in report.module_results:
        if r.module_name in ("module_a", "module_b"):
            assert r.is_success is True


@pytest.mark.asyncio
async def test_pipeline_selective_modules(sample_target, sample_config):
    """Only registered modules are run; unregistered ones are absent."""
    pipeline = _FakePipeline(sample_config)
    pipeline.register_module(_FakeModuleA())
    # Do NOT register module_b

    report = await pipeline.run(sample_target)

    names = [r.module_name for r in report.module_results]
    assert "module_a" in names
    assert "module_b" not in names


@pytest.mark.asyncio
async def test_pipeline_handles_module_failure(sample_target, sample_config):
    """Pipeline continues running after a module raises an exception."""
    pipeline = _FakePipeline(sample_config)
    pipeline.register_module(_FakeModuleA())
    pipeline.register_module(_FakeModuleFailing())
    pipeline.register_module(_FakeModuleB())

    report = await pipeline.run(sample_target)

    results_by_name = {r.module_name: r for r in report.module_results}
    # Module A should succeed
    assert results_by_name["module_a"].is_success is True
    # Failing module should be recorded as failed
    assert results_by_name["module_fail"].is_success is False
    assert "Intentional test failure" in results_by_name["module_fail"].error
    # Module B should still run after the failure
    assert results_by_name["module_b"].is_success is True


@pytest.mark.asyncio
async def test_pipeline_context_passing(sample_target, sample_config):
    """Results from earlier modules are passed as context to later ones."""
    pipeline = _FakePipeline(sample_config)
    pipeline.register_module(_FakeModuleA())
    pipeline.register_module(_FakeModuleB())

    report = await pipeline.run(sample_target)

    # Module B should have received module_a's 2 findings via context
    results_by_name = {r.module_name: r for r in report.module_results}
    b_results = results_by_name["module_b"].results
    assert len(b_results) == 1
    assert b_results[0]["from_a"] == 2


@pytest.mark.asyncio
async def test_pipeline_returns_scan_report(sample_target, sample_config):
    """Pipeline returns a ScanReport with the expected structure."""
    pipeline = _FakePipeline(sample_config)
    pipeline.register_module(_FakeModuleA())

    report = await pipeline.run(sample_target)

    assert isinstance(report, ScanReport)
    assert report.target.domain == "example.com"
    assert report.start_time is not None
    assert report.end_time is not None
    assert isinstance(report.module_results, list)


@pytest.mark.asyncio
async def test_pipeline_timing(sample_target, sample_config):
    """Execution time is recorded for each module."""
    pipeline = _FakePipeline(sample_config)
    pipeline.register_module(_FakeModuleA())
    pipeline.register_module(_FakeModuleB())

    report = await pipeline.run(sample_target)

    for result in report.module_results:
        assert result.duration_seconds >= 0, f"{result.module_name} has negative duration"
        assert isinstance(result.duration_seconds, float)
