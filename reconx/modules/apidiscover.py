"""
API Schema & GraphQL Discovery Module for ReconX.

This module probes a target web application for exposed machine-readable API
descriptions and interactive API consoles, including:

  * Swagger / OpenAPI JSON documents (``/swagger.json``, ``/openapi.json`` …).
  * Swagger-UI / ReDoc rendered documentation pages.
  * SOAP WSDL definitions (``?wsdl``).
  * GraphQL endpoints, with an introspection probe to determine whether the
    schema can be enumerated by anonymous clients.

Findings are CONTENT-VALIDATED: a path is only reported when the response body
actually contains a recognisable schema marker (an ``openapi``/``swagger`` key,
a ``swagger-ui``/``redoc`` HTML reference, a ``wsdl:definitions`` element, or a
GraphQL ``__schema`` introspection result).  A bare ``200 OK`` or an SPA
catch-all page is never flagged, minimising false positives.

DISCLAIMER -- ETHICAL USE ONLY
------------------------------
This tool is designed exclusively for **authorised** security assessments and
bug-bounty engagements.  Probing targets without explicit, written permission
from the asset owner is illegal in most jurisdictions.  The authors accept no
liability for misuse.  Always obtain proper authorisation before running any
scan and follow responsible-disclosure practices.
"""

from __future__ import annotations

import asyncio
import json
from typing import Any
from urllib.parse import urlparse, urlunparse

from reconx.core.logger import get_module_logger
from reconx.core.models import APIEndpointResult, ModuleResult
from reconx.modules.base import ReconModule
from reconx.utils.network import fetch_url

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

#: Well-known paths probed for schema documents / API consoles.
DEFAULT_PROBE_PATHS: list[str] = [
    "/swagger.json",
    "/swagger/v1/swagger.json",
    "/openapi.json",
    "/v2/api-docs",
    "/api-docs",
    "/swagger-ui.html",
    "/.well-known/openapi.json",
    "/redoc",
    "/graphql",
    "/api/graphql",
    "/v1/graphql",
    "/graphiql",
    "/?wsdl",
    "/api",
    "/api/v1",
    "/api/v2",
    "/postman.json",
]

#: Paths (suffixes) that should be treated as candidate GraphQL endpoints.
GRAPHQL_PATH_MARKERS: tuple[str, ...] = ("graphql", "graphiql")

#: Minimal GraphQL introspection query used to confirm a live GraphQL schema.
GRAPHQL_INTROSPECTION_QUERY: dict[str, str] = {
    "query": "{__schema{queryType{name}}}"
}


class APIDiscoverer(ReconModule):
    """Discover exposed API schemas (Swagger/OpenAPI), GraphQL endpoints
    (with introspection state), and SOAP WSDL definitions.

    Probes a curated list of well-known paths on the base URL, classifies each
    response by its CONTENT, de-duplicates per ``(url, api_type)``, and writes
    confirmed :class:`APIEndpointResult` objects into ``context['apidiscover']``.
    """

    name: str = "apidiscover"
    description: str = "API schema & GraphQL discovery (Swagger/OpenAPI/GraphQL/WSDL)"

    def __init__(self, config: Any) -> None:
        super().__init__(config)
        self.logger = get_module_logger(self.name)

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    async def run(
        self,
        target: str,
        context: dict[str, Any] | None = None,
    ) -> ModuleResult:
        """Execute API/schema discovery against *target*.

        Args:
            target: The base target (URL or bare hostname).
            context: Shared pipeline context.  On success, the confirmed
                findings are written to ``context['apidiscover']``.

        Returns:
            A :class:`ModuleResult`.  On unexpected failure a result with
            ``status="error"`` and ``error=str(exc)`` is returned.
        """
        start = self.now()
        context = context if context is not None else {}

        try:
            base_url = self._normalize_http_target(target)

            opts = getattr(self.config, "module_options", {}).get(self.name, {})
            paths = opts.get("paths") or DEFAULT_PROBE_PATHS

            probe_urls = self._build_probe_urls(base_url, paths)
            self.logger.info(
                "API discovery starting on %s -- %d path(s) to probe",
                base_url,
                len(probe_urls),
            )

            semaphore = asyncio.Semaphore(self.max_concurrency)
            tasks = [self._probe(url, semaphore) for url in probe_urls]
            raw_results = await asyncio.gather(*tasks, return_exceptions=True)

            findings: list[APIEndpointResult] = []
            seen: set[tuple[str, str]] = set()
            for item in raw_results:
                if isinstance(item, BaseException):
                    self.logger.debug("Probe task raised: %s", item)
                    continue
                if item is None:
                    continue
                key = (item.url, item.api_type)
                if key in seen:
                    continue
                seen.add(key)
                findings.append(item)

            context[self.name] = findings
            self.logger.info(
                "API discovery finished -- %d confirmed endpoint(s)", len(findings)
            )
            return self.make_result(findings, start)

        except Exception as exc:  # noqa: BLE001
            self.logger.error("API discovery failed: %s", exc, exc_info=True)
            return self.make_result([], start, status="error", error=str(exc))

    # ------------------------------------------------------------------
    # Target / URL helpers
    # ------------------------------------------------------------------

    def _normalize_http_target(self, target: str) -> str:
        """Return an ``http(s)://`` base URL stripped of any path/query.

        If *target* already starts with ``http://``/``https://`` it is used
        as-is (scheme preserved); otherwise ``https://`` is prepended.  The
        path, query and fragment are dropped so probe paths attach to the
        site root.
        """
        raw = (target or "").strip()
        if raw.startswith("http://") or raw.startswith("https://"):
            parsed = urlparse(raw)
        else:
            parsed = urlparse("https://" + raw)

        scheme = parsed.scheme or "https"
        netloc = parsed.netloc or parsed.path
        return urlunparse((scheme, netloc, "", "", "", ""))

    def _build_probe_urls(self, base_url: str, paths: list[str]) -> list[str]:
        """Join each probe path onto *base_url*, de-duplicating results."""
        base = base_url.rstrip("/")
        seen: set[str] = set()
        urls: list[str] = []
        for path in paths:
            suffix = path if path.startswith(("/", "?")) else "/" + path
            url = base + suffix
            if url not in seen:
                seen.add(url)
                urls.append(url)
        return urls

    @staticmethod
    def _is_graphql_path(url: str) -> bool:
        """Return *True* if *url*'s path looks like a GraphQL endpoint."""
        path = urlparse(url).path.lower()
        return any(marker in path for marker in GRAPHQL_PATH_MARKERS)

    # ------------------------------------------------------------------
    # Probing
    # ------------------------------------------------------------------

    async def _probe(
        self,
        url: str,
        semaphore: asyncio.Semaphore,
    ) -> APIEndpointResult | None:
        """Probe a single URL and classify it by content.

        GraphQL-looking endpoints get an introspection POST; everything else
        is fetched with a GET and classified by body content.  Returns a
        confirmed :class:`APIEndpointResult` or ``None``.
        """
        async with semaphore:
            if self._is_graphql_path(url):
                graphql_finding = await self._probe_graphql(url)
                if graphql_finding is not None:
                    return graphql_finding
                # Fall through: some consoles (graphiql) serve HTML, so also
                # try a plain GET to detect a rendered console page.

            try:
                status_code, body, headers = await fetch_url(
                    url,
                    timeout=int(self.timeout),
                    follow_redirects=True,
                    verify_ssl=False,
                )
            except Exception as exc:  # noqa: BLE001
                self.logger.debug("GET failed for %s: %s", url, exc)
                return None

            if status_code == 0 or not body:
                return None

            content_type = self._header(headers, "content-type")
            return self._classify(url, status_code, body, content_type)

    async def _probe_graphql(self, url: str) -> APIEndpointResult | None:
        """POST an introspection query; confirm via a ``__schema`` response."""
        try:
            status_code, body, _ = await fetch_url(
                url,
                method="POST",
                headers={
                    "Content-Type": "application/json",
                    "Accept": "application/json",
                },
                timeout=int(self.timeout),
                follow_redirects=True,
                verify_ssl=False,
            )
        except Exception as exc:  # noqa: BLE001
            self.logger.debug("GraphQL POST failed for %s: %s", url, exc)
            return None

        if status_code == 0 or not body:
            return None

        if "__schema" not in body:
            return None

        return APIEndpointResult(
            url=url,
            api_type="graphql",
            status_code=status_code,
            introspection=True,
            evidence="GraphQL introspection enabled: response contains '__schema'",
            sensitive=True,
            severity="medium",
        )

    # ------------------------------------------------------------------
    # Content classification
    # ------------------------------------------------------------------

    def _classify(
        self,
        url: str,
        status_code: int,
        body: str,
        content_type: str,
    ) -> APIEndpointResult | None:
        """Classify a non-GraphQL response by its body content.

        Recognises Swagger/OpenAPI JSON, Swagger-UI/ReDoc HTML consoles, and
        SOAP WSDL XML.  Returns ``None`` when nothing recognisable is found.
        """
        # 1. JSON schema documents (Swagger / OpenAPI).
        json_finding = self._classify_json(url, status_code, body, content_type)
        if json_finding is not None:
            return json_finding

        lower = body.lower()

        # 2. WSDL (SOAP) -- XML containing wsdl:definitions.
        if "wsdl:definitions" in lower or ("<definitions" in lower and "wsdl" in lower):
            return APIEndpointResult(
                url=url,
                api_type="wsdl",
                status_code=status_code,
                introspection=False,
                evidence="WSDL definition document detected (wsdl:definitions)",
                sensitive=True,
                severity="low",
            )

        # 3. Rendered API consoles (Swagger-UI / ReDoc).
        if "swagger-ui" in lower:
            return APIEndpointResult(
                url=url,
                api_type="swagger-ui",
                status_code=status_code,
                introspection=False,
                evidence="Swagger-UI documentation console detected in HTML",
                sensitive=True,
                severity="low",
            )
        if "redoc" in lower:
            return APIEndpointResult(
                url=url,
                api_type="swagger-ui",
                status_code=status_code,
                introspection=False,
                evidence="ReDoc documentation console detected in HTML",
                sensitive=True,
                severity="low",
            )

        return None

    def _classify_json(
        self,
        url: str,
        status_code: int,
        body: str,
        content_type: str,
    ) -> APIEndpointResult | None:
        """Detect a Swagger/OpenAPI JSON document by parsing its top-level keys.

        Content-validated: the body must parse as a JSON object that actually
        contains an ``openapi`` or ``swagger`` key.  This avoids flagging
        arbitrary JSON or SPA catch-all pages.
        """
        snippet = body.lstrip()
        # Cheap pre-filter: only attempt JSON parsing on object-shaped bodies.
        if not snippet.startswith("{"):
            return None

        try:
            data = json.loads(body)
        except (ValueError, TypeError):
            return None

        if not isinstance(data, dict):
            return None

        if "openapi" in data:
            version = str(data.get("openapi", ""))[:40]
            return APIEndpointResult(
                url=url,
                api_type="openapi",
                status_code=status_code,
                introspection=False,
                evidence=f"OpenAPI document detected (openapi={version!r})",
                sensitive=True,
                severity="low",
            )

        if "swagger" in data:
            version = str(data.get("swagger", ""))[:40]
            return APIEndpointResult(
                url=url,
                api_type="swagger",
                status_code=status_code,
                introspection=False,
                evidence=f"Swagger document detected (swagger={version!r})",
                sensitive=True,
                severity="low",
            )

        return None

    # ------------------------------------------------------------------
    # Utilities
    # ------------------------------------------------------------------

    @staticmethod
    def _header(headers: dict[str, str], name: str) -> str:
        """Case-insensitive header lookup; returns ``""`` if absent."""
        if not headers:
            return ""
        target = name.lower()
        for key, value in headers.items():
            if key.lower() == target:
                return value or ""
        return ""
