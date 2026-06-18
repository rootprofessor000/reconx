"""
CRLF Injection / HTTP Response Splitting Detection Module for ReconX.

This module probes a target's URL parameters with payloads that attempt to
inject carriage-return / line-feed (CR/LF) sequences into the server's HTTP
response.  If the application copies user-controlled input into a response
header without sanitising it, the injected CR/LF terminates the current header
and lets an attacker add arbitrary response headers (e.g. ``Set-Cookie``),
which can lead to header injection, response splitting, cache poisoning, or
session fixation.

Detection strategy
------------------
For each candidate parameter the scanner injects a payload carrying a unique
marker header (``ReconX-CRLF: injected``) using several CR/LF encodings,
including a unicode-overlong bypass (``%E5%98%8A%E5%98%8D``).  After each
request the *response* headers are inspected case-insensitively: if the marker
header is reflected back, or an injected ``Set-Cookie: crlf=injected`` cookie
appears, the parameter is flagged as vulnerable (severity ``medium``).
Redirects are NOT followed so the raw, immediate response headers are examined.

DISCLAIMER — ETHICAL USE ONLY
------------------------------
This tool is designed exclusively for **authorised** security assessments.
Scanning targets without explicit, written permission from the asset owner
is illegal in most jurisdictions.  The authors accept no liability for
misuse.  Always obtain proper authorisation before running any scan.
"""

from __future__ import annotations

import asyncio
from typing import Any
from urllib.parse import parse_qs, urlencode, urlparse, urlunparse

from reconx.core.logger import get_module_logger
from reconx.core.models import CRLFResult, ModuleResult
from reconx.modules.base import ReconModule
from reconx.utils.network import fetch_url

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

#: Built-in parameter names that commonly carry attacker-influenced values
#: that may flow into response headers (redirects, language, host, etc.).
BUILTIN_PARAMS: list[str] = [
    "redirect",
    "url",
    "next",
    "page",
    "q",
    "search",
    "lang",
    "return",
    "site",
    "host",
    "r",
    "u",
]

#: The marker header name we attempt to inject (always lower-cased for checks).
MARKER_HEADER: str = "reconx-crlf"

#: The marker header value used to confirm the injection landed.
MARKER_VALUE: str = "injected"

#: The injected cookie name/value used for the Set-Cookie variant.
MARKER_COOKIE_NAME: str = "crlf"
MARKER_COOKIE_VALUE: str = "injected"

#: CR/LF injection payloads carrying the marker header.  Each terminates the
#: current header line and appends an attacker-controlled header.
CRLF_PAYLOADS: list[str] = [
    "%0d%0aReconX-CRLF: injected",
    "%0aReconX-CRLF: injected",
    "%0d%0aSet-Cookie: crlf=injected",
    # Unicode/overlong bypass — some servers decode these to CR/LF.
    "%E5%98%8A%E5%98%8DReconX-CRLF: injected",
]

#: Hard cap on the number of URLs probed to keep the scan bounded.
MAX_URLS: int = 50


class CRLFScanner(ReconModule):
    """CRLF injection / HTTP response-splitting scanner.

    Tests candidate query parameters (a built-in list plus any parameters
    surfaced by upstream modules via ``context``) for CR/LF injection by
    attempting to inject a uniquely-named marker header and then inspecting
    the response headers for its presence.

    Writes its results into ``context['crlf']``.
    """

    name: str = "crlf"
    description: str = "CRLF injection / HTTP response splitting detection"

    def __init__(self, config: Any) -> None:
        super().__init__(config)
        self.logger = get_module_logger(self.name)

    # -- public API ----------------------------------------------------------

    async def run(
        self,
        target: str,
        context: dict[str, Any] | None = None,
    ) -> ModuleResult:
        """Execute the CRLF-injection scan against *target*.

        Parameters
        ----------
        target:
            The target domain or base URL (e.g. ``example.com`` or
            ``https://example.com``).
        context:
            Shared context dict.  Parameter names discovered by upstream
            modules are merged with the built-in candidate list.  Results
            are written back to ``context['crlf']``.

        Returns
        -------
        ModuleResult
            Aggregated results of the scan.
        """
        start = self.now()
        context = context if context is not None else {}
        results: list[CRLFResult] = []

        try:
            base_url = self._normalise_target(target)
            params = self._collect_params(context)
            urls = self._collect_urls(base_url, context)
            self.logger.info(
                "CRLF scan starting — %d URL(s), %d candidate param(s)",
                len(urls),
                len(params),
            )

            semaphore = asyncio.Semaphore(self.max_concurrency)
            tasks = [
                self._check_url(url, params, semaphore) for url in urls
            ]
            raw_results = await asyncio.gather(*tasks, return_exceptions=True)

            for item in raw_results:
                if isinstance(item, BaseException):
                    self.logger.warning("Task raised an exception: %s", item)
                    continue
                if isinstance(item, list):
                    results.extend(item)

            context[self.name] = results
            self.logger.info(
                "CRLF scan finished — %d finding(s)", len(results)
            )
            return self.make_result(results, start)

        except Exception as exc:  # noqa: BLE001
            self.logger.error("CRLF scan failed: %s", exc, exc_info=True)
            return self.make_result(
                results, start, status="error", error=str(exc)
            )

    # -- target / candidate collection --------------------------------------

    def _normalise_target(self, target: str) -> str:
        """Normalise *target* into an ``http(s)://`` base URL.

        If *target* already starts with ``http://`` or ``https://`` it is
        used as-is, otherwise ``https://`` is prepended.
        """
        target = (target or "").strip()
        if target.startswith(("http://", "https://")):
            return target
        return f"https://{target}"

    def _opts(self) -> dict[str, Any]:
        """Read module-specific options defensively."""
        return getattr(self.config, "module_options", {}).get(self.name, {})

    def _collect_params(self, context: dict[str, Any]) -> list[str]:
        """Build the de-duplicated list of candidate parameter names.

        Combines the built-in list, any extra params from config, and any
        parameter names surfaced by upstream modules in *context*.
        """
        seen: set[str] = set()
        params: list[str] = []

        def _add(name: str) -> None:
            name = str(name).strip()
            if name and name.lower() not in seen:
                seen.add(name.lower())
                params.append(name)

        for name in BUILTIN_PARAMS:
            _add(name)

        opts = self._opts()
        for name in opts.get("parameters", []) or []:
            _add(name)

        # Parameters discovered by an upstream parameter-mining module.
        for entry in context.get("paramminer", []) or []:
            name = getattr(entry, "parameter", None)
            if name is None and isinstance(entry, dict):
                name = entry.get("parameter")
            if name:
                _add(name)

        return params

    def _collect_urls(self, base_url: str, context: dict[str, Any]) -> list[str]:
        """Build a bounded, de-duplicated list of base URLs to test.

        Includes the *base_url* itself plus any URLs surfaced by the
        ``dirbrute`` module.  Existing query strings are discarded — this
        scanner injects its own candidate parameters.
        """
        seen: set[str] = set()
        urls: list[str] = []

        def _add(url: str) -> None:
            url = self._strip_query(url)
            if url and url not in seen:
                seen.add(url)
                urls.append(url)

        _add(base_url)

        for entry in context.get("dirbrute", []) or []:
            if isinstance(entry, str):
                url = entry
            elif isinstance(entry, dict):
                url = entry.get("url", "")
            else:
                url = getattr(entry, "url", "")
            if url:
                _add(url)

        return urls[:MAX_URLS]

    @staticmethod
    def _strip_query(url: str) -> str:
        """Drop the query and fragment from *url* (keep scheme/host/path)."""
        parsed = urlparse(url)
        return urlunparse(
            (parsed.scheme, parsed.netloc, parsed.path, "", "", "")
        )

    # -- per-URL testing -----------------------------------------------------

    async def _check_url(
        self,
        url: str,
        params: list[str],
        semaphore: asyncio.Semaphore,
    ) -> list[CRLFResult]:
        """Test every candidate parameter on *url* for CRLF injection.

        De-duplicates findings per parameter: once a parameter is confirmed
        vulnerable we stop trying further payloads for it.
        """
        findings: list[CRLFResult] = []
        seen_params: set[str] = set()

        for param in params:
            if param in seen_params:
                continue
            for payload in CRLF_PAYLOADS:
                test_url = self._inject(url, param, payload)
                result = await self._probe(test_url, url, param, payload, semaphore)
                if result is not None:
                    findings.append(result)
                    seen_params.add(param)
                    self.logger.info(
                        "CRLF injection confirmed: %s param=%s", url, param
                    )
                    break  # next parameter

        return findings

    def _inject(self, url: str, param: str, payload: str) -> str:
        """Build a test URL with *payload* injected as *param*'s value.

        The payload is intentionally NOT URL-encoded again — the payloads are
        already percent-encoded CR/LF sequences that must reach the server
        verbatim, so they are spliced directly into the query string.
        """
        parsed = urlparse(url)
        return urlunparse(
            (
                parsed.scheme,
                parsed.netloc,
                parsed.path,
                parsed.params,
                f"{param}={payload}",
                parsed.fragment,
            )
        )

    async def _probe(
        self,
        test_url: str,
        original_url: str,
        param: str,
        payload: str,
        semaphore: asyncio.Semaphore,
    ) -> CRLFResult | None:
        """Issue a single request and inspect the response headers.

        Returns a :class:`CRLFResult` if the injected marker header (or the
        injected ``Set-Cookie`` cookie) is reflected in the response,
        otherwise ``None``.
        """
        async with semaphore:
            try:
                status_code, _body, headers = await fetch_url(
                    test_url,
                    method="GET",
                    headers={},
                    timeout=int(self.timeout),
                    follow_redirects=False,
                    verify_ssl=False,
                )
            except Exception as exc:  # noqa: BLE001
                self.logger.warning("Failed to fetch %s: %s", test_url, exc)
                return None

        if status_code == 0 or not headers:
            return None

        injected = self._detect_injection(headers)
        if injected is None:
            return None

        evidence = (
            f"Injected response header reflected via parameter '{param}': "
            f"{injected}"
        )
        return CRLFResult(
            url=original_url,
            parameter=param,
            payload=payload,
            injected_header=injected,
            evidence=evidence,
            severity="medium",
        )

    @staticmethod
    def _detect_injection(headers: dict[str, str]) -> str | None:
        """Return the injected header name/value string if found, else ``None``.

        Inspection is fully case-insensitive.  Two signals confirm injection:

        1. The marker header ``ReconX-CRLF: injected`` is present.
        2. An injected ``Set-Cookie: crlf=injected`` cookie is present.
        """
        # Normalise header keys to lower-case for case-insensitive lookups.
        lowered: dict[str, str] = {}
        for key, value in headers.items():
            lowered[str(key).lower()] = str(value)

        # 1. Direct marker header.
        marker = lowered.get(MARKER_HEADER)
        if marker is not None and MARKER_VALUE in marker.lower():
            return f"ReconX-CRLF: {marker}"

        # 2. Injected Set-Cookie.
        cookie = lowered.get("set-cookie")
        if cookie:
            needle = f"{MARKER_COOKIE_NAME}={MARKER_COOKIE_VALUE}"
            if needle in cookie.lower():
                return f"Set-Cookie: {MARKER_COOKIE_NAME}={MARKER_COOKIE_VALUE}"

        return None
