"""
Wayback / Archived URL Harvester Module for ReconX.

This module performs *passive* reconnaissance by harvesting historical and
archived URLs for a target domain from public, third-party data sources.  No
traffic is ever sent to the target itself — every request goes only to the
public archive APIs:

  1. Wayback Machine CDX API (web.archive.org) — historical crawl index.
  2. AlienVault OTX (otx.alienvault.com) — passively observed URL list.

Harvested URLs are deduplicated, capped, and flagged as *interesting* when
they reference sensitive file extensions (``.json``/``.xml``/``.sql``/
``.bak``/``.config``/``.env``/``.log``/``.zip``) or suggestive keywords
(``api``/``admin``/``token=``/``key=``/query strings).  Such URLs are
high-value starting points for further authorised testing.

⚠️  ETHICAL USE DISCLAIMER:
    This tool is intended for **authorised** security testing, bug-bounty
    research, and educational purposes ONLY.  You MUST have explicit, written
    permission from the owner of any in-scope asset before acting on the data
    it surfaces.  Although this module only queries public archives, acting on
    discovered URLs against a system you are not authorised to test is illegal
    in most jurisdictions.  The authors assume no liability for misuse.  Always
    follow responsible-disclosure practices.
"""

from __future__ import annotations

import asyncio
import json
import time
from typing import Any
from urllib.parse import urlparse

from reconx.core.logger import get_module_logger
from reconx.core.models import ArchivedURLResult, ModuleResult
from reconx.modules.base import ReconModule
from reconx.utils.network import fetch_url

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

#: Default hard cap on the total number of unique URLs emitted.
_DEFAULT_MAX_URLS: int = 5000

#: Default per-source result limits (passed to the respective APIs).
_DEFAULT_WAYBACK_LIMIT: int = 10000
_DEFAULT_OTX_LIMIT: int = 500

#: File extensions that frequently expose secrets, backups, or config data.
SENSITIVE_EXTENSIONS: tuple[str, ...] = (
    ".json",
    ".xml",
    ".sql",
    ".bak",
    ".config",
    ".env",
    ".log",
    ".zip",
)

#: Substrings/keywords in a URL that hint at sensitive functionality.
SENSITIVE_KEYWORDS: tuple[str, ...] = (
    "api",
    "admin",
    "token=",
    "key=",
)


def _is_interesting(url: str) -> bool:
    """Return ``True`` when *url* looks security-relevant.

    A URL is considered interesting if its path ends in (or contains) a
    sensitive extension, contains a sensitive keyword, or carries a query
    string (``?``) — query parameters are common injection / IDOR surfaces.

    Args:
        url: The candidate URL string.

    Returns:
        ``True`` if the URL is flagged as interesting, else ``False``.
    """
    lowered = url.lower()

    # Any query string makes the URL worth a closer look.
    if "?" in lowered:
        return True

    for ext in SENSITIVE_EXTENSIONS:
        if ext in lowered:
            return True

    for keyword in SENSITIVE_KEYWORDS:
        if keyword in lowered:
            return True

    return False


class WaybackHarvester(ReconModule):
    """Harvest historical / archived URLs from passive data sources.

    Queries the Wayback Machine CDX API and AlienVault OTX for URLs that have
    been observed for the target domain, deduplicates them, caps the total,
    and flags interesting ones.  Results are written to ``context['wayback']``.

    Attributes:
        name: Module identifier string.
        description: Human-readable module description.
    """

    name: str = "wayback"
    description: str = "Historical/archived URL harvesting from passive sources"

    def __init__(self, config: Any) -> None:
        """Initialise the harvester.

        Args:
            config: A ``ScanConfig`` instance providing ``timeout`` and
                ``threads``.  Optional per-module overrides may be supplied
                under ``config.module_options['wayback']``.
        """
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
        """Harvest archived URLs for *target* from passive sources.

        Args:
            target: The target domain (or URL — the host is extracted).
            context: Shared pipeline context.  On success the harvested
                results are written to ``context['wayback']``.

        Returns:
            A ``ModuleResult`` summarising the harvested URLs.
        """
        start = self.now()
        context = context if context is not None else {}

        try:
            opts = getattr(self.config, "module_options", {}).get(self.name, {})
            max_urls = int(opts.get("max_urls", _DEFAULT_MAX_URLS))
            wayback_limit = int(opts.get("wayback_limit", _DEFAULT_WAYBACK_LIMIT))
            otx_limit = int(opts.get("otx_limit", _DEFAULT_OTX_LIMIT))

            domain = self._extract_host(target)
            self.logger.info("Wayback harvest starting for domain %s", domain)

            t0 = time.perf_counter()
            semaphore = asyncio.Semaphore(self.max_concurrency)

            tasks = [
                self._harvest_wayback(domain, wayback_limit, semaphore),
                self._harvest_otx(domain, otx_limit, semaphore),
            ]
            source_outputs = await asyncio.gather(*tasks, return_exceptions=True)

            # Collect (url, source) pairs; later sources do not overwrite the
            # source attribution of an already-seen URL.
            seen: set[str] = set()
            results: list[ArchivedURLResult] = []
            for output in source_outputs:
                if isinstance(output, BaseException):
                    self.logger.warning("A passive source failed: %s", output)
                    continue
                for entry in output:
                    url = entry.get("url", "")
                    if not url or url in seen:
                        continue
                    seen.add(url)
                    results.append(
                        ArchivedURLResult(
                            url=url,
                            timestamp=entry.get("timestamp"),
                            source=entry.get("source", self.name),
                            status_code=entry.get("status_code"),
                            mime_type=entry.get("mime_type"),
                            interesting=_is_interesting(url),
                        )
                    )
                    if len(results) >= max_urls:
                        break
                if len(results) >= max_urls:
                    self.logger.info("Reached URL cap of %d — truncating", max_urls)
                    break

            elapsed = time.perf_counter() - t0
            context[self.name] = results
            self.logger.info(
                "Wayback harvest finished — %d unique URL(s) in %.2fs",
                len(results),
                elapsed,
            )
            return self.make_result(results, start)

        except Exception as exc:  # noqa: BLE001
            self.logger.error("Wayback harvest failed: %s", exc, exc_info=True)
            return self.make_result([], start, status="error", error=str(exc))

    # ------------------------------------------------------------------
    # Target normalisation
    # ------------------------------------------------------------------

    @staticmethod
    def _extract_host(target: str) -> str:
        """Reduce *target* to a bare hostname.

        Strips any scheme, path, query, port, and trailing dot so that the
        result is suitable for interpolation into the archive query URLs.

        Args:
            target: A domain or full URL.

        Returns:
            The bare hostname.
        """
        candidate = target.strip()
        if "://" in candidate:
            candidate = urlparse(candidate).netloc or candidate.split("://", 1)[1]
        else:
            # Strip any stray path component on a scheme-less input.
            candidate = candidate.split("/", 1)[0]
        # Drop credentials and port if present.
        candidate = candidate.split("@")[-1]
        candidate = candidate.split(":")[0]
        return candidate.rstrip(".").lower()

    # ------------------------------------------------------------------
    # Passive source harvesters (HTTP I/O seam — patched in tests)
    # ------------------------------------------------------------------

    async def _harvest_wayback(
        self,
        domain: str,
        limit: int,
        semaphore: asyncio.Semaphore,
    ) -> list[dict[str, Any]]:
        """Query the Wayback Machine CDX API for archived URLs.

        The CDX API returns a JSON array of rows where the FIRST row is a
        header row (column names) that must be skipped.

        Args:
            domain: The bare target domain.
            limit: Maximum number of rows to request from the API.
            semaphore: Concurrency limiter shared across sources.

        Returns:
            A list of ``{"url", "timestamp", "status_code", "mime_type",
            "source"}`` dicts (possibly empty).
        """
        url = (
            "http://web.archive.org/cdx/search/cdx?"
            f"url=*.{domain}/*&output=json"
            "&fl=original,timestamp,statuscode,mimetype"
            f"&collapse=urlkey&limit={limit}"
        )
        entries: list[dict[str, Any]] = []
        try:
            async with semaphore:
                status_code, body, _ = await fetch_url(
                    url,
                    method="GET",
                    headers={},
                    timeout=int(self.timeout),
                    follow_redirects=True,
                    verify_ssl=False,
                )
        except Exception as exc:  # noqa: BLE001
            self.logger.warning("Wayback CDX request failed: %s", exc)
            return entries

        if not status_code or status_code >= 400 or not body:
            return entries

        try:
            rows = json.loads(body)
        except (json.JSONDecodeError, ValueError) as exc:
            self.logger.warning("Wayback CDX returned non-JSON body: %s", exc)
            return entries

        if not isinstance(rows, list) or len(rows) <= 1:
            return entries

        # First row is the column header — skip it.
        for row in rows[1:]:
            if not isinstance(row, (list, tuple)) or not row:
                continue
            original = str(row[0]) if len(row) > 0 else ""
            if not original:
                continue
            timestamp = str(row[1]) if len(row) > 1 and row[1] else None
            status_raw = row[2] if len(row) > 2 else None
            mime = str(row[3]) if len(row) > 3 and row[3] else None

            parsed_status: int | None = None
            if status_raw not in (None, "", "-"):
                try:
                    parsed_status = int(status_raw)
                except (TypeError, ValueError):
                    parsed_status = None

            entries.append(
                {
                    "url": original,
                    "timestamp": timestamp,
                    "status_code": parsed_status,
                    "mime_type": mime,
                    "source": "wayback",
                }
            )
        return entries

    async def _harvest_otx(
        self,
        domain: str,
        limit: int,
        semaphore: asyncio.Semaphore,
    ) -> list[dict[str, Any]]:
        """Query the AlienVault OTX passive URL list for *domain*.

        The OTX endpoint returns a JSON object with a ``url_list`` array of
        objects each carrying a ``url`` field.

        Args:
            domain: The bare target domain.
            limit: Maximum number of URLs to request.
            semaphore: Concurrency limiter shared across sources.

        Returns:
            A list of ``{"url", "source"}`` dicts (possibly empty).
        """
        url = (
            "https://otx.alienvault.com/api/v1/indicators/domain/"
            f"{domain}/url_list?limit={limit}&page=1"
        )
        entries: list[dict[str, Any]] = []
        try:
            async with semaphore:
                status_code, body, _ = await fetch_url(
                    url,
                    method="GET",
                    headers={},
                    timeout=int(self.timeout),
                    follow_redirects=True,
                    verify_ssl=False,
                )
        except Exception as exc:  # noqa: BLE001
            self.logger.warning("OTX request failed: %s", exc)
            return entries

        if not status_code or status_code >= 400 or not body:
            return entries

        try:
            data = json.loads(body)
        except (json.JSONDecodeError, ValueError) as exc:
            self.logger.warning("OTX returned non-JSON body: %s", exc)
            return entries

        if not isinstance(data, dict):
            return entries

        url_list = data.get("url_list", [])
        if not isinstance(url_list, list):
            return entries

        for item in url_list:
            if isinstance(item, dict):
                found = item.get("url", "")
            elif isinstance(item, str):
                found = item
            else:
                found = ""
            if found:
                entries.append({"url": str(found), "source": "otx"})
        return entries
