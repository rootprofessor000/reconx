"""
Shared pytest fixtures for ReconX tests.
"""

import asyncio
from datetime import datetime
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest


# ---------------------------------------------------------------------------
# Lightweight stand-ins for core models so tests don't break if the real
# core/ package is still being built by another agent.
# ---------------------------------------------------------------------------


class _SimpleModel:
    """Tiny base that behaves enough like a Pydantic model for tests."""

    def __init__(self, **kwargs: Any):
        for k, v in kwargs.items():
            setattr(self, k, v)

    def model_dump(self) -> dict:
        return {k: v for k, v in self.__dict__.items() if not k.startswith("_")}


# Try importing the real models; fall back to lightweight stubs.
try:
    from reconx.core.models import Target, ScanReport, ModuleResult  # noqa: F401
except ImportError:

    class Target(_SimpleModel):  # type: ignore[no-redef]
        def __init__(self, domain: str = "example.com", **kw: Any):
            super().__init__(domain=domain, ip=kw.get("ip"), scope=kw.get("scope", []))

    class ModuleResult(_SimpleModel):  # type: ignore[no-redef]
        def __init__(self, **kw: Any):
            defaults = dict(
                module_name="test",
                success=True,
                results=[],
                error=None,
                execution_time=0.0,
                result_count=0,
            )
            defaults.update(kw)
            super().__init__(**defaults)

    class ScanReport(_SimpleModel):  # type: ignore[no-redef]
        def __init__(self, **kw: Any):
            defaults = dict(
                target=Target(),
                scan_id="test-scan-001",
                start_time=datetime.now(),
                end_time=None,
                module_results={},
                config={},
                metadata={},
            )
            defaults.update(kw)
            super().__init__(**defaults)

        @property
        def duration(self):
            if self.end_time and self.start_time:
                return (self.end_time - self.start_time).total_seconds()
            return None

        def summary(self):
            return {
                "target": self.target.domain,
                "scan_id": self.scan_id,
                "modules": len(self.module_results),
                "findings": sum(
                    m.result_count for m in self.module_results.values()
                ),
            }


try:
    from reconx.core.config import ScanConfig, get_default_config  # noqa: F401
except ImportError:

    class ScanConfig(_SimpleModel):  # type: ignore[no-redef]
        def __init__(self, **kw: Any):
            defaults = dict(
                threads=50,
                timeout=10,
                rate_limit=0.0,
                user_agent="test-agent",
                ports=[80, 443],
                modules={},
            )
            defaults.update(kw)
            super().__init__(**defaults)

    def get_default_config() -> "ScanConfig":  # type: ignore[no-redef]
        return ScanConfig()


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture
def sample_target():
    """Return a Target for example.com."""
    return Target(domain="example.com")


@pytest.fixture
def sample_config():
    """Return a ScanConfig with sensible defaults."""
    return get_default_config()


@pytest.fixture
def mock_http_response():
    """Factory fixture that creates a mock aiohttp ClientResponse.

    Usage::

        resp = mock_http_response(status=200, body='{"data": []}', headers={})
    """

    def _factory(
        status: int = 200,
        body: str = "",
        headers: dict | None = None,
        cookies: dict | None = None,
    ) -> MagicMock:
        resp = MagicMock()
        resp.status = status
        resp.headers = headers or {}
        resp.cookies = cookies or {}
        resp.text = AsyncMock(return_value=body)
        resp.json = AsyncMock(
            return_value=(
                __import__("json").loads(body) if body.strip().startswith(("{", "[")) else {}
            )
        )
        resp.read = AsyncMock(return_value=body.encode())
        resp.__aenter__ = AsyncMock(return_value=resp)
        resp.__aexit__ = AsyncMock(return_value=False)
        return resp

    return _factory


@pytest.fixture
def event_loop():
    """Provide an event loop for pytest-asyncio."""
    loop = asyncio.new_event_loop()
    yield loop
    loop.close()
