"""
CORS (Cross-Origin Resource Sharing) Misconfiguration Detection Module for ReconX.

This module probes a target's HTTP endpoints with a series of crafted
``Origin`` request headers and inspects the resulting
``Access-Control-Allow-Origin`` (ACAO) and
``Access-Control-Allow-Credentials`` (ACAC) response headers to identify
exploitable CORS misconfigurations.

Detections performed (each only reported when it indicates a genuine issue):
  1. reflected-origin          — server reflects an arbitrary attacker origin.
  2. null-origin               — server trusts the ``null`` origin.
  3. wildcard-with-credentials — ``ACAO: *`` combined with credentials (critical).
  4. wildcard                   — ``ACAO: *`` without credentials (informational).
  5. suffix-match               — origin trusted via a sloppy suffix check.
  6. prefix-match               — origin trusted via a sloppy prefix check.
  7. trusted-subdomain         — an attacker-controllable subdomain is reflected.

DISCLAIMER — ETHICAL USE ONLY
------------------------------
This tool is designed exclusively for **authorised** security assessments.
Scanning targets without explicit, written permission from the asset owner
is illegal in most jurisdictions.  The authors accept no liability for
misuse.  Always obtain proper authorisation before running any scan.
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

from reconx.core.logger import get_module_logger
from reconx.core.models import CORSResult, ModuleResult
from reconx.modules.base import ReconModule
from reconx.utils.network import fetch_url

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

#: A clearly attacker-controlled origin used for reflection testing.
EVIL_ORIGIN: str = "https://evil.example.org"

#: The literal ``null`` origin (sandboxed iframes, redirects, local files).
NULL_ORIGIN: str = "null"

#: Small, bounded built-in list of endpoints to probe in addition to the base.
DEFAULT_ENDPOINTS: list[str] = ["/", "/api", "/api/v1"]

#: Hard cap on the number of endpoints probed to keep the scan bounded.
MAX_ENDPOINTS: int = 8


# ---------------------------------------------------------------------------
# Module
# ---------------------------------------------------------------------------


class CORSScanner(ReconModule):
    """Cross-origin resource sharing (CORS) misconfiguration scanner.

    For the base URL (and a small, bounded set of endpoints discovered via
    ``context['dirbrute']`` or a built-in default list) this module sends
    requests with a variety of crafted ``Origin`` headers and analyses the
    CORS-related response headers to surface exploitable misconfigurations.

    Writes its results into ``context['cors']``.
    """

    name: str = "cors"
    description: str = "Cross-origin resource sharing (CORS) misconfiguration detection"

    def __init__(self, config: Any) -> None:
        super().__init__(config)
        self.logger = get_module_logger(self.name)

    # -- public API ----------------------------------------------------------

    async def run(
        self,
        target: str,
        context: dict[str, Any] | None = None,
    ) -> ModuleResult:
        """Execute the CORS misconfiguration scan against *target*.

        Parameters
        ----------
        target:
            The target domain or base URL (e.g. ``example.com`` or
            ``https://example.com``).
        context:
            Shared context dict.  If ``context['dirbrute']`` is present its
            entries are included (bounded) in the probe set.  Results are
            written back to ``context['cors']``.

        Returns
        -------
        ModuleResult
            Aggregated results of the scan.
        """
        start = self.now()
        context = context if context is not None else {}
        results: list[CORSResult] = []

        try:
            base_url = self._normalise_target(target)
            urls = self._collect_urls(base_url, context)
            self.logger.info("CORS scan starting — %d URL(s) to check", len(urls))

            semaphore = asyncio.Semaphore(self.max_concurrency)
            tasks = [self._check_url(url, semaphore) for url in urls]
            raw_results = await asyncio.gather(*tasks, return_exceptions=True)

            for item in raw_results:
                if isinstance(item, BaseException):
                    self.logger.warning("Task raised an exception: %s", item)
                    continue
                if isinstance(item, list):
                    results.extend(item)

            context[self.name] = results
            self.logger.info(
                "CORS scan finished — %d finding(s)", len(results)
            )
            return self.make_result(results, start)

        except Exception as exc:  # noqa: BLE001
            self.logger.error("CORS scan failed: %s", exc, exc_info=True)
            return self.make_result([], start, status="error", error=str(exc))

    # -- private helpers -----------------------------------------------------

    @staticmethod
    def _normalise_target(target: str) -> str:
        """Normalise *target* to a base URL with a scheme."""
        target = target.strip()
        if target.startswith("http://") or target.startswith("https://"):
            return target
        return "https://" + target

    def _collect_urls(self, base_url: str, context: dict[str, Any]) -> list[str]:
        """Build a bounded, de-duplicated list of URLs to probe.

        Includes the base URL itself, a small built-in endpoint list, and any
        URLs surfaced by ``context['dirbrute']`` (capped at ``MAX_ENDPOINTS``).
        """
        seen: set[str] = set()
        urls: list[str] = []

        def _add(url: str) -> None:
            if not url:
                return
            normalised = url.rstrip("/")
            if normalised not in seen and len(urls) < MAX_ENDPOINTS:
                seen.add(normalised)
                urls.append(url)

        # Base URL always first.
        _add(base_url)

        # Built-in bounded endpoint list, joined onto the base origin.
        parsed = urlparse(base_url)
        origin = f"{parsed.scheme}://{parsed.netloc}"
        for path in DEFAULT_ENDPOINTS:
            _add(origin + path)

        # Endpoints discovered upstream by the dirbrute module.
        dirbrute_results = context.get("dirbrute", [])
        for entry in dirbrute_results:
            if isinstance(entry, dict):
                url = entry.get("url", "")
            elif isinstance(entry, str):
                url = entry
            else:
                url = getattr(entry, "url", "")
            _add(url)

        return urls

    def _build_origins(self, url: str) -> dict[str, str]:
        """Build the mapping of {origin -> probe-label} for a given URL.

        Labels:
            * ``baseline``  — a benign attacker origin (also reveals wildcard).
            * ``null``      — the literal ``null`` origin.
            * ``suffix``    — ``https://<host>.evil.org`` (suffix-match probe).
            * ``prefix``    — ``https://evil<host>`` (prefix-match probe).
            * ``subdomain`` — ``https://sub.<registrable-domain>`` probe.
        """
        host = urlparse(url).hostname or ""
        registrable = self._registrable_domain(host)

        origins: dict[str, str] = {
            EVIL_ORIGIN: "baseline",
            NULL_ORIGIN: "null",
            f"https://{host}.evil.org": "suffix",
            f"https://evil{host}": "prefix",
        }
        if registrable:
            origins[f"https://sub.{registrable}"] = "subdomain"
        return origins

    @staticmethod
    def _registrable_domain(host: str) -> str:
        """Return the (naive) registrable domain — the last two labels.

        This is a heuristic suitable for the common ``example.com`` case; it
        does not consult the public-suffix list.
        """
        if not host:
            return ""
        labels = host.split(".")
        if len(labels) >= 2:
            return ".".join(labels[-2:])
        return host

    async def _check_url(
        self,
        url: str,
        semaphore: asyncio.Semaphore,
    ) -> list[CORSResult]:
        """Probe a single URL with each crafted Origin and classify results."""
        async with semaphore:
            origins = self._build_origins(url)
            results: list[CORSResult] = []
            seen_types: set[str] = set()

            for origin, label in origins.items():
                try:
                    resp = await fetch_url(
                        url,
                        headers={"Origin": origin},
                        timeout=int(self.timeout),
                    )
                except Exception as exc:  # noqa: BLE001
                    self.logger.warning(
                        "Failed to fetch %s (Origin=%s): %s", url, origin, exc
                    )
                    continue

                headers = getattr(resp, "headers", {}) or {}
                acao = self._header_value(headers, "access-control-allow-origin")
                acac_raw = self._header_value(
                    headers, "access-control-allow-credentials"
                )
                acac = (acac_raw or "").strip().lower() == "true"

                # Endpoints with no CORS headers at all produce no results.
                if acao is None:
                    continue

                finding = self._classify(
                    url=url,
                    origin=origin,
                    label=label,
                    acao=acao,
                    acac=acac,
                )
                if finding is None:
                    continue

                # De-duplicate: at most one result per (url, misconfig_type).
                if finding.misconfig_type in seen_types:
                    continue
                seen_types.add(finding.misconfig_type)
                results.append(finding)

            return results

    @staticmethod
    def _header_value(headers: dict[str, str], target_key: str) -> str | None:
        """Case-insensitive header lookup; returns ``None`` if absent."""
        target_key = target_key.lower()
        for key, value in headers.items():
            if key.lower() == target_key:
                return value
        return None

    def _classify(
        self,
        *,
        url: str,
        origin: str,
        label: str,
        acao: str,
        acac: bool,
    ) -> CORSResult | None:
        """Map an (origin, ACAO, ACAC) observation to a CORSResult, or None.

        Returns ``None`` when the observation does not constitute a finding.
        """
        acao_stripped = acao.strip()
        acac_text = "true" if acac else "false"

        def _result(misconfig_type: str, vulnerable: bool, severity: str) -> CORSResult:
            evidence = (
                f"Sent Origin: {origin}; received "
                f"Access-Control-Allow-Origin: {acao_stripped}, "
                f"Access-Control-Allow-Credentials: {acac_text}"
            )
            return CORSResult(
                url=url,
                origin_tested=origin,
                acao=acao_stripped,
                acac=acac,
                vulnerable=vulnerable,
                misconfig_type=misconfig_type,
                severity=severity,
                evidence=evidence,
            )

        # Wildcard ACAO — can appear in response to any probe (e.g. baseline).
        if acao_stripped == "*":
            if acac:
                return _result("wildcard-with-credentials", True, "critical")
            # Browsers forbid credentials with "*"; report as informational.
            return _result("wildcard", False, "info")

        # null origin trusted.
        if label == "null":
            if acao_stripped == NULL_ORIGIN:
                return _result("null-origin", True, "high" if acac else "medium")
            return None

        # Reflected arbitrary attacker origin (baseline probe).
        if label == "baseline":
            if acao_stripped == origin:
                return _result("reflected-origin", True, "high" if acac else "medium")
            return None

        # Suffix-match: server trusts "<host>.evil.org".
        if label == "suffix":
            if acao_stripped == origin:
                return _result("suffix-match", True, "high")
            return None

        # Prefix-match: server trusts "evil<host>".
        if label == "prefix":
            if acao_stripped == origin:
                return _result("prefix-match", True, "high")
            return None

        # Trusted-subdomain: attacker-controllable-looking subdomain reflected.
        if label == "subdomain":
            if acao_stripped == origin:
                return _result("trusted-subdomain", True, "medium")
            return None

        return None
