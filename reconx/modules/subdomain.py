"""
reconx.modules.subdomain
~~~~~~~~~~~~~~~~~~~~~~~~~

Multi-source subdomain enumeration module.

Discovers subdomains through three independent methods executed
concurrently:

1. **DNS brute force** — dictionary-based A-record resolution.
2. **Certificate Transparency** — queries the crt.sh public log.
3. **Web Archive** — extracts hostnames from the Wayback Machine CDX API.

Results are deduplicated, validated via DNS, and checked for liveness.
"""

from __future__ import annotations

import asyncio
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Set
from urllib.parse import urlparse

import aiodns
import aiohttp

from reconx.modules.base import ReconModule
from reconx.core.models import SubdomainResult, ModuleResult
from reconx.core.logger import get_module_logger
from reconx.utils.network import resolve_domain, fetch_url, check_alive


class SubdomainEnumerator(ReconModule):
    """Multi-source subdomain enumeration combining DNS brute force,
    Certificate Transparency logs, and Web Archive data."""

    name: str = "subdomain"
    description: str = "Multi-source subdomain enumeration"

    # ─── DNS Brute Force ─────────────────────────────────────────

    async def dns_bruteforce(self, domain: str, wordlist_path: str) -> Set[str]:
        """Resolve subdomain candidates from a wordlist via DNS A-record queries.

        Parameters
        ----------
        domain:
            Base domain to enumerate (e.g. ``example.com``).
        wordlist_path:
            Absolute path to a newline-delimited wordlist of subdomain prefixes.

        Returns
        -------
        set[str]
            Discovered subdomains that resolved successfully.
        """
        discovered: Set[str] = set()
        semaphore = asyncio.Semaphore(self.max_concurrency)

        try:
            path = Path(wordlist_path)
            if not path.is_file():
                self.logger.warning("Wordlist not found: %s", wordlist_path)
                return discovered
            prefixes = path.read_text(encoding="utf-8", errors="ignore").splitlines()
        except OSError as exc:
            self.logger.error("Failed to read wordlist %s: %s", wordlist_path, exc)
            return discovered

        async def _probe(prefix: str) -> None:
            prefix = prefix.strip()
            if not prefix or prefix.startswith("#"):
                return
            candidate = f"{prefix}.{domain}"
            async with semaphore:
                ips = await resolve_domain(candidate, "A", timeout=self.timeout)
                if ips:
                    discovered.add(candidate)

        tasks = [asyncio.create_task(_probe(p)) for p in prefixes]
        await asyncio.gather(*tasks, return_exceptions=True)

        self.logger.info(
            "[dns_bruteforce] Found %d subdomains for %s", len(discovered), domain
        )
        return discovered

    # ─── Certificate Transparency (crt.sh) ───────────────────────

    async def crt_sh_enum(self, domain: str) -> Set[str]:
        """Query crt.sh Certificate Transparency logs for subdomains.

        Parameters
        ----------
        domain:
            Base domain (e.g. ``example.com``).

        Returns
        -------
        set[str]
            Unique subdomains extracted from CT log entries.
        """
        discovered: Set[str] = set()
        url = f"https://crt.sh/?q=%25.{domain}&output=json"

        try:
            connector = aiohttp.TCPConnector(ssl=False)
            timeout = aiohttp.ClientTimeout(total=30)
            async with aiohttp.ClientSession(
                connector=connector, timeout=timeout
            ) as session:
                async with session.get(url) as resp:
                    if resp.status != 200:
                        self.logger.warning(
                            "[crt_sh] HTTP %d from crt.sh for %s", resp.status, domain
                        )
                        return discovered
                    data = await resp.json(content_type=None)
        except asyncio.TimeoutError:
            self.logger.warning("[crt_sh] Timeout querying crt.sh for %s", domain)
            return discovered
        except (aiohttp.ClientError, ValueError) as exc:
            self.logger.warning("[crt_sh] Error querying crt.sh for %s: %s", domain, exc)
            return discovered

        if not isinstance(data, list):
            return discovered

        domain_lower = domain.lower()
        for entry in data:
            name_value = entry.get("name_value", "")
            for name in name_value.split("\n"):
                name = name.strip().lower()
                # Remove leading wildcard
                if name.startswith("*."):
                    name = name[2:]
                if name.endswith(f".{domain_lower}") or name == domain_lower:
                    discovered.add(name)

        self.logger.info(
            "[crt_sh] Found %d subdomains for %s", len(discovered), domain
        )
        return discovered

    # ─── Web Archive (Wayback Machine CDX) ───────────────────────

    async def web_archive_enum(self, domain: str) -> Set[str]:
        """Extract subdomains from the Wayback Machine CDX API.

        Parameters
        ----------
        domain:
            Base domain (e.g. ``example.com``).

        Returns
        -------
        set[str]
            Unique subdomains found in archived URLs.
        """
        discovered: Set[str] = set()
        url = (
            f"https://web.archive.org/cdx/search/cdx"
            f"?url=*.{domain}/*&output=json&fl=original&collapse=urlkey"
        )

        try:
            connector = aiohttp.TCPConnector(ssl=False)
            timeout = aiohttp.ClientTimeout(total=30)
            async with aiohttp.ClientSession(
                connector=connector, timeout=timeout
            ) as session:
                async with session.get(url) as resp:
                    if resp.status != 200:
                        self.logger.warning(
                            "[web_archive] HTTP %d from Wayback for %s",
                            resp.status,
                            domain,
                        )
                        return discovered
                    data = await resp.json(content_type=None)
        except asyncio.TimeoutError:
            self.logger.warning("[web_archive] Timeout querying Wayback for %s", domain)
            return discovered
        except (aiohttp.ClientError, ValueError) as exc:
            self.logger.warning(
                "[web_archive] Error querying Wayback for %s: %s", domain, exc
            )
            return discovered

        if not isinstance(data, list) or len(data) < 2:
            return discovered

        domain_lower = domain.lower()
        # First row is the header (["original"])
        for row in data[1:]:
            if not row:
                continue
            raw_url = row[0] if isinstance(row, list) else str(row)
            try:
                hostname = urlparse(raw_url).hostname
                if hostname:
                    hostname = hostname.lower()
                    if hostname.endswith(f".{domain_lower}") or hostname == domain_lower:
                        discovered.add(hostname)
            except Exception:  # noqa: BLE001
                continue

        self.logger.info(
            "[web_archive] Found %d subdomains for %s", len(discovered), domain
        )
        return discovered

    # ─── Module Entry Point ──────────────────────────────────────

    async def run(self, target: str, context: Dict[str, Any]) -> ModuleResult:
        """Execute all enumeration sources, validate, and populate context.

        Parameters
        ----------
        target:
            Base domain to enumerate (e.g. ``example.com``).
        context:
            Shared pipeline context.  This method sets
            ``context['subdomains']`` (list of subdomain strings).

        Returns
        -------
        ModuleResult
        """
        start_time = self.now()
        self.logger.info("Starting subdomain enumeration for %s", target)

        # Locate bundled wordlist
        from reconx.wordlists import SUBDOMAINS_TOP500

        wordlist_path = str(SUBDOMAINS_TOP500.resolve())

        # Run all three sources concurrently
        results = await asyncio.gather(
            self.dns_bruteforce(target, wordlist_path),
            self.crt_sh_enum(target),
            self.web_archive_enum(target),
            return_exceptions=True,
        )

        all_subdomains: Set[str] = set()
        source_names = ["dns_bruteforce", "crt_sh", "web_archive"]
        source_map: Dict[str, str] = {}  # subdomain -> first source

        for source_name, result in zip(source_names, results):
            if isinstance(result, BaseException):
                self.logger.error(
                    "Source %s failed: %s", source_name, result
                )
                continue
            for sub in result:
                if sub not in all_subdomains:
                    source_map[sub] = source_name
                all_subdomains.add(sub)

        self.logger.info(
            "Total unique subdomains before validation: %d", len(all_subdomains)
        )

        # Validate each subdomain via DNS + liveness check
        semaphore = asyncio.Semaphore(self.max_concurrency)
        subdomain_results: List[SubdomainResult] = []

        async def _validate(subdomain: str) -> SubdomainResult:
            async with semaphore:
                ips = await resolve_domain(subdomain, "A", timeout=self.timeout)
                cnames = await resolve_domain(subdomain, "CNAME", timeout=self.timeout)
                alive = False
                if ips:
                    alive = await check_alive(subdomain, timeout=self.timeout)
                return SubdomainResult(
                    subdomain=subdomain,
                    ip_addresses=ips,
                    source=source_map.get(subdomain, "unknown"),
                    is_alive=alive,
                    cname_chain=cnames,
                )

        validation_tasks = [
            asyncio.create_task(_validate(sub)) for sub in sorted(all_subdomains)
        ]
        for completed in asyncio.as_completed(validation_tasks):
            try:
                result = await completed
                subdomain_results.append(result)
            except Exception as exc:  # noqa: BLE001
                self.logger.debug("Validation error: %s", exc)

        # Populate context for downstream modules
        context["subdomains"] = [r.subdomain for r in subdomain_results if r.ip_addresses]

        self.logger.info(
            "Subdomain enumeration complete: %d validated (%d alive)",
            len(subdomain_results),
            sum(1 for r in subdomain_results if r.is_alive),
        )

        return self.make_result(subdomain_results, start_time)
