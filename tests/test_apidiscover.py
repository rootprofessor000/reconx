"""
Offline tests for the API/schema discovery module (``apidiscover``).

All HTTP I/O is mocked at the module's ``fetch_url`` seam so the suite runs
fast and fully offline.  Each probe URL gets a deterministic canned response
keyed by its path, allowing precise control over positive and negative cases.
"""

from __future__ import annotations

import asyncio
import json
from unittest.mock import AsyncMock, patch

from reconx.core.config import get_default_config
from reconx.core.models import APIEndpointResult, ModuleResult
from reconx.modules.apidiscover import APIDiscoverer
from reconx.utils.network import FetchResult

# ---------------------------------------------------------------------------
# Canned bodies
# ---------------------------------------------------------------------------

OPENAPI_BODY = json.dumps(
    {
        "openapi": "3.0.1",
        "info": {"title": "Demo API", "version": "1.0"},
        "paths": {"/users": {"get": {}}},
    }
)

SWAGGER_BODY = json.dumps(
    {
        "swagger": "2.0",
        "info": {"title": "Legacy API", "version": "1.0"},
        "paths": {},
    }
)

SWAGGER_UI_HTML = (
    "<!DOCTYPE html><html><head><title>API Docs</title>"
    '<link rel="stylesheet" href="/swagger-ui.css"></head>'
    '<body><div id="swagger-ui"></div></body></html>'
)

WSDL_BODY = (
    '<?xml version="1.0" encoding="UTF-8"?>'
    '<wsdl:definitions xmlns:wsdl="http://schemas.xmlsoap.org/wsdl/" '
    'name="CalculatorService">'
    "<wsdl:service name=\"Calculator\"></wsdl:service>"
    "</wsdl:definitions>"
)

GRAPHQL_INTROSPECTION_BODY = json.dumps(
    {"data": {"__schema": {"queryType": {"name": "Query"}}}}
)

GRAPHQL_DISABLED_BODY = json.dumps(
    {"errors": [{"message": "GraphQL introspection is not allowed"}]}
)

# A generic SPA catch-all page that must NOT be flagged.
SPA_CATCHALL_HTML = (
    "<!DOCTYPE html><html><head><title>Welcome</title></head>"
    '<body><div id="root"></div><script src="/app.js"></script></body></html>'
)

JSON_CT = {"Content-Type": "application/json"}
HTML_CT = {"Content-Type": "text/html; charset=utf-8"}
XML_CT = {"Content-Type": "text/xml"}


def _path_of(url: str) -> str:
    """Return the path+query portion of a URL after the host."""
    from urllib.parse import urlparse

    parsed = urlparse(url)
    suffix = parsed.path
    if parsed.query:
        suffix += "?" + parsed.query
    return suffix


def _make_side_effect(route: dict[str, FetchResult], default: FetchResult):
    """Build an AsyncMock side-effect that routes by URL path.

    The returned callable ignores extra kwargs (method, headers, …) except
    that POST requests are matched against ``"POST <path>"`` keys first, then
    fall back to the plain path, then to *default*.
    """

    async def _side_effect(url: str, *args, **kwargs):  # noqa: ANN001
        method = kwargs.get("method", "GET").upper()
        path = _path_of(url)
        if method == "POST":
            keyed = route.get("POST " + path)
            if keyed is not None:
                return keyed
        return route.get(path, default)

    return _side_effect


def _empty() -> FetchResult:
    return FetchResult(0, "", {}, url="", error="request failed")


def _not_found() -> FetchResult:
    return FetchResult(404, "Not Found", HTML_CT)


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------


def test_positive_detection_multiple_types():
    """A site exposing OpenAPI, Swagger-UI, WSDL and a live GraphQL endpoint
    yields one finding per type with correct classification."""
    cfg = get_default_config()
    mod = APIDiscoverer(cfg)

    route = {
        "/openapi.json": FetchResult(200, OPENAPI_BODY, JSON_CT),
        "/swagger.json": FetchResult(200, SWAGGER_BODY, JSON_CT),
        "/swagger-ui.html": FetchResult(200, SWAGGER_UI_HTML, HTML_CT),
        "/?wsdl": FetchResult(200, WSDL_BODY, XML_CT),
        # GraphQL introspection enabled (POST).
        "POST /graphql": FetchResult(200, GRAPHQL_INTROSPECTION_BODY, JSON_CT),
    }
    side_effect = _make_side_effect(route, default=_not_found())

    with patch(
        "reconx.modules.apidiscover.fetch_url",
        AsyncMock(side_effect=side_effect),
    ):
        res = asyncio.run(mod.run("example.com", {}))

    assert isinstance(res, ModuleResult)
    assert res.status == "completed"
    assert res.result_count >= 4

    by_type = {r.api_type: r for r in res.results}
    assert "openapi" in by_type
    assert "swagger" in by_type
    assert "swagger-ui" in by_type
    assert "wsdl" in by_type
    assert "graphql" in by_type

    # GraphQL field/severity correctness.
    gql = by_type["graphql"]
    assert gql.introspection is True
    assert gql.sensitive is True
    assert gql.severity == "medium"
    assert "__schema" in gql.evidence

    # OpenAPI field/severity correctness.
    oa = by_type["openapi"]
    assert oa.sensitive is True
    assert oa.severity == "low"
    assert oa.status_code == 200


def test_negative_clean_site_zero_findings():
    """A site that returns only 404s and SPA catch-all pages produces no
    findings (no flagging on bare 200 / SPA pages)."""
    cfg = get_default_config()
    mod = APIDiscoverer(cfg)

    # Everything (including /api, /graphql GET) returns an SPA shell or 404,
    # and the GraphQL POST returns an SPA page too (no __schema).
    spa = FetchResult(200, SPA_CATCHALL_HTML, HTML_CT)

    async def _side_effect(url, *args, **kwargs):  # noqa: ANN001
        # Never include the schema markers -> nothing should be flagged.
        return spa

    with patch(
        "reconx.modules.apidiscover.fetch_url",
        AsyncMock(side_effect=_side_effect),
    ):
        res = asyncio.run(mod.run("https://clean.example.com", {}))

    assert res.status == "completed"
    assert res.result_count == 0
    assert res.results == []


def test_graphql_introspection_disabled_not_flagged():
    """A GraphQL endpoint with introspection disabled is NOT reported as
    graphql (no __schema in the body)."""
    cfg = get_default_config()
    mod = APIDiscoverer(cfg)

    route = {
        "POST /graphql": FetchResult(200, GRAPHQL_DISABLED_BODY, JSON_CT),
        "POST /api/graphql": FetchResult(200, GRAPHQL_DISABLED_BODY, JSON_CT),
        "POST /v1/graphql": FetchResult(200, GRAPHQL_DISABLED_BODY, JSON_CT),
        "/graphql": FetchResult(200, "{}", JSON_CT),
        "/graphiql": FetchResult(200, "{}", JSON_CT),
    }
    side_effect = _make_side_effect(route, default=_not_found())

    with patch(
        "reconx.modules.apidiscover.fetch_url",
        AsyncMock(side_effect=side_effect),
    ):
        res = asyncio.run(mod.run("example.com", {}))

    assert res.status == "completed"
    assert all(r.api_type != "graphql" for r in res.results)
    assert res.result_count == 0


def test_all_io_fails_returns_without_crashing():
    """Every probe failing (transport-level error / status 0) must not crash;
    the module returns a completed result with zero findings."""
    cfg = get_default_config()
    mod = APIDiscoverer(cfg)

    async def _side_effect(url, *args, **kwargs):  # noqa: ANN001
        return _empty()

    with patch(
        "reconx.modules.apidiscover.fetch_url",
        AsyncMock(side_effect=_side_effect),
    ):
        res = asyncio.run(mod.run("example.com", {}))

    assert res.status == "completed"
    assert res.result_count == 0


def test_fetch_raises_exception_is_swallowed():
    """If fetch_url itself raises for every probe, the module still returns a
    valid ModuleResult (exceptions are skipped, not propagated)."""
    cfg = get_default_config()
    mod = APIDiscoverer(cfg)

    with patch(
        "reconx.modules.apidiscover.fetch_url",
        AsyncMock(side_effect=RuntimeError("network down")),
    ):
        res = asyncio.run(mod.run("example.com", {}))

    assert isinstance(res, ModuleResult)
    assert res.status == "completed"
    assert res.result_count == 0


def test_context_populated_and_dedup():
    """Results are written to context[name] and de-duped per (url, api_type)."""
    cfg = get_default_config()
    mod = APIDiscoverer(cfg)

    route = {
        "/openapi.json": FetchResult(200, OPENAPI_BODY, JSON_CT),
    }
    side_effect = _make_side_effect(route, default=_not_found())

    context: dict = {}
    with patch(
        "reconx.modules.apidiscover.fetch_url",
        AsyncMock(side_effect=side_effect),
    ):
        res = asyncio.run(mod.run("example.com", context))

    assert "apidiscover" in context
    assert context["apidiscover"] == res.results
    assert res.result_count == 1
    finding = res.results[0]
    assert isinstance(finding, APIEndpointResult)
    assert finding.api_type == "openapi"
    assert finding.url.endswith("/openapi.json")

    # No duplicate (url, api_type) pairs.
    keys = [(r.url, r.api_type) for r in res.results]
    assert len(keys) == len(set(keys))
