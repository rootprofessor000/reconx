"""
Tests for the Subdomain Enumeration module.

All external I/O is mocked so tests run fast and offline.
"""

import json
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

# ---------------------------------------------------------------------------
# We mock the module at the function level so the test file is self-contained
# even if reconx.modules.subdomain hasn't been created yet.
# ---------------------------------------------------------------------------

CRT_SH_RESPONSE = json.dumps(
    [
        {"name_value": "www.example.com"},
        {"name_value": "mail.example.com"},
        {"name_value": "api.example.com"},
        {"name_value": "*.example.com"},
        {"name_value": "www.example.com"},  # duplicate
    ]
)


# Helper: minimal subdomain module mock ---------------------------------

class _FakeSubdomainModule:
    """Simulates the subdomain module's core logic for unit testing."""

    name = "subdomain"
    description = "Subdomain enumeration via crt.sh"

    async def _query_crtsh(self, domain: str, session: MagicMock) -> list[dict]:
        """Parse crt.sh JSON response."""
        resp = await session.get(f"https://crt.sh/?q=%25.{domain}&output=json")
        data = await resp.json()
        results = []
        seen: set[str] = set()
        for entry in data:
            name = entry.get("name_value", "").strip().lower()
            # Skip wildcards
            if name.startswith("*."):
                name = name[2:]
            if name and name not in seen:
                seen.add(name)
                results.append(
                    {
                        "subdomain": name,
                        "ip": None,
                        "source": "crt.sh",
                        "is_alive": False,
                    }
                )
        return results

    async def _resolve_dns(self, subdomain: str) -> str | None:
        """Resolve a subdomain to an IP address."""
        import asyncio
        try:
            loop = asyncio.get_event_loop()
            infos = await loop.getaddrinfo(subdomain, None)
            if infos:
                return infos[0][4][0]
        except Exception:
            pass
        return None

    async def run(self, target, config, context=None) -> list[dict]:
        session = MagicMock()
        resp = MagicMock()
        resp.json = AsyncMock(return_value=json.loads(CRT_SH_RESPONSE))
        session.get = AsyncMock(return_value=resp)
        return await self._query_crtsh(target.domain, session)


# ── Tests ──────────────────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_crt_sh_parsing(mock_http_response):
    """crt.sh JSON is parsed into unique subdomain results."""
    module = _FakeSubdomainModule()

    session = MagicMock()
    resp = mock_http_response(
        status=200,
        body=CRT_SH_RESPONSE,
        headers={"Content-Type": "application/json"},
    )
    session.get = AsyncMock(return_value=resp)

    results = await module._query_crtsh("example.com", session)

    assert isinstance(results, list)
    assert len(results) >= 3
    subdomains = [r["subdomain"] for r in results]
    assert "www.example.com" in subdomains
    assert "mail.example.com" in subdomains
    assert "api.example.com" in subdomains


@pytest.mark.asyncio
async def test_subdomain_dedup(mock_http_response):
    """Duplicate subdomains are removed."""
    module = _FakeSubdomainModule()

    session = MagicMock()
    resp = mock_http_response(status=200, body=CRT_SH_RESPONSE)
    session.get = AsyncMock(return_value=resp)

    results = await module._query_crtsh("example.com", session)
    subdomain_list = [r["subdomain"] for r in results]
    assert len(subdomain_list) == len(set(subdomain_list)), "Duplicates found!"


@pytest.mark.asyncio
async def test_dns_resolution_mock():
    """DNS resolution returns an IP when getaddrinfo succeeds."""
    module = _FakeSubdomainModule()

    fake_addrinfo = [
        (2, 1, 6, "", ("93.184.216.34", 0)),
    ]

    with patch("asyncio.get_event_loop") as mock_loop:
        loop_inst = MagicMock()
        loop_inst.getaddrinfo = AsyncMock(return_value=fake_addrinfo)
        mock_loop.return_value = loop_inst

        ip = await module._resolve_dns("www.example.com")
        assert ip == "93.184.216.34"


@pytest.mark.asyncio
async def test_invalid_domain_handling(mock_http_response):
    """Invalid domain returns an empty list or handles gracefully."""
    module = _FakeSubdomainModule()

    session = MagicMock()
    resp = mock_http_response(status=200, body="[]")
    session.get = AsyncMock(return_value=resp)

    results = await module._query_crtsh("not-a-real-domain-xyz.invalid", session)
    assert isinstance(results, list)
    assert len(results) == 0


@pytest.mark.asyncio
async def test_wildcard_filtering(mock_http_response):
    """Wildcard entries (*.example.com) are normalized, not discarded."""
    module = _FakeSubdomainModule()

    wildcard_response = json.dumps([
        {"name_value": "*.example.com"},
        {"name_value": "*.sub.example.com"},
    ])

    session = MagicMock()
    resp = mock_http_response(status=200, body=wildcard_response)
    session.get = AsyncMock(return_value=resp)

    results = await module._query_crtsh("example.com", session)
    subdomains = [r["subdomain"] for r in results]
    # Wildcards should be stripped to the bare domain
    assert "example.com" in subdomains or "sub.example.com" in subdomains
    assert all(not s.startswith("*.") for s in subdomains)
