"""
reconx.modules.subtakeover
~~~~~~~~~~~~~~~~~~~~~~~~~~

Subdomain takeover vulnerability detection module.

Checks discovered subdomains against a fingerprint database of ~20
cloud/hosting services.  A potential takeover is flagged when:

1. The subdomain's CNAME chain points to a known service, **and**
2. The HTTP response body contains the service's error fingerprint.
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

import aiodns
import aiohttp

from reconx.modules.base import ReconModule
from reconx.core.models import SubTakeoverResult, ModuleResult
from reconx.core.logger import get_module_logger
from reconx.utils.network import resolve_domain, fetch_url


# ──────────────────────────────────────────────────────────────────────
# Service fingerprint database
# ──────────────────────────────────────────────────────────────────────

FINGERPRINTS: List[Dict[str, Any]] = [
    {
        "service": "GitHub Pages",
        "cnames": ["github.io", "github.map.fastly.net"],
        "fingerprints": [
            "There isn't a GitHub Pages site here.",
            "For root URLs (like http://example.com/) you must provide an index.html file",
        ],
        "nxdomain": True,
    },
    {
        "service": "Heroku",
        "cnames": ["herokuapp.com", "herokussl.com", "herokudns.com"],
        "fingerprints": [
            "No such app",
            "There's nothing here, yet.",
            "herokucdn.com/error-pages/no-such-app.html",
        ],
        "nxdomain": False,
    },
    {
        "service": "AWS S3",
        "cnames": ["s3.amazonaws.com", "s3-website", ".s3."],
        "fingerprints": [
            "NoSuchBucket",
            "The specified bucket does not exist",
        ],
        "nxdomain": True,
    },
    {
        "service": "Shopify",
        "cnames": ["myshopify.com"],
        "fingerprints": [
            "Sorry, this shop is currently unavailable.",
            "Only one step left!",
        ],
        "nxdomain": False,
    },
    {
        "service": "Tumblr",
        "cnames": ["tumblr.com", "domains.tumblr.com"],
        "fingerprints": [
            "There's nothing here.",
            "Whatever you were looking for doesn't currently exist at this address.",
        ],
        "nxdomain": False,
    },
    {
        "service": "Ghost",
        "cnames": ["ghost.io"],
        "fingerprints": [
            "The thing you were looking for is no longer here, or never was",
        ],
        "nxdomain": False,
    },
    {
        "service": "Surge.sh",
        "cnames": ["surge.sh"],
        "fingerprints": ["project not found"],
        "nxdomain": True,
    },
    {
        "service": "Bitbucket",
        "cnames": ["bitbucket.io"],
        "fingerprints": ["Repository not found"],
        "nxdomain": False,
    },
    {
        "service": "Pantheon",
        "cnames": ["pantheonsite.io"],
        "fingerprints": [
            "404 error unknown site",
            "The Gods are at a loss",
        ],
        "nxdomain": False,
    },
    {
        "service": "Fastly",
        "cnames": ["fastly.net"],
        "fingerprints": ["Fastly error: unknown domain"],
        "nxdomain": True,
    },
    {
        "service": "WordPress.com",
        "cnames": ["wordpress.com"],
        "fingerprints": ["Do you want to register"],
        "nxdomain": False,
    },
    {
        "service": "Zendesk",
        "cnames": ["zendesk.com"],
        "fingerprints": [
            "Help Center Closed",
            "this help center no longer exists",
        ],
        "nxdomain": False,
    },
    {
        "service": "Freshdesk",
        "cnames": ["freshdesk.com"],
        "fingerprints": ["May be this is still fresh"],
        "nxdomain": False,
    },
    {
        "service": "Unbounce",
        "cnames": ["unbouncepages.com"],
        "fingerprints": [
            "The requested URL was not found on this server",
            "The requested URL / was not found",
        ],
        "nxdomain": True,
    },
    {
        "service": "Statuspage",
        "cnames": ["statuspage.io"],
        "fingerprints": [
            "You are being redirected",
            "statuspage.io",
        ],
        "nxdomain": False,
    },
    {
        "service": "Fly.io",
        "cnames": ["fly.dev", "edgeapp.net"],
        "fingerprints": ["404 Not Found"],
        "nxdomain": True,
    },
    {
        "service": "Cargo Collective",
        "cnames": ["cargocollective.com"],
        "fingerprints": ["404 Not Found"],
        "nxdomain": True,
    },
    {
        "service": "Strikingly",
        "cnames": ["s.strikinglydns.com"],
        "fingerprints": [
            "page not found",
            "But if you are looking",
        ],
        "nxdomain": False,
    },
    {
        "service": "HubSpot",
        "cnames": ["sites.hubspot.net"],
        "fingerprints": ["Domain not found"],
        "nxdomain": False,
    },
    {
        "service": "Netlify",
        "cnames": ["netlify.app", "netlify.com"],
        "fingerprints": ["Not Found - Request ID"],
        "nxdomain": True,
    },
]


class SubdomainTakeover(ReconModule):
    """Detect potential subdomain takeover vulnerabilities by matching
    CNAME records and HTTP response fingerprints against known services."""

    name: str = "subtakeover"
    description: str = "Subdomain takeover vulnerability detection"

    # ─── CNAME chain resolution ──────────────────────────────────

    async def resolve_cname_chain(
        self,
        domain: str,
        max_depth: int = 10,
    ) -> List[str]:
        """Recursively resolve the full CNAME chain for *domain*.

        Parameters
        ----------
        domain:
            The subdomain to resolve.
        max_depth:
            Maximum recursion depth to prevent loops.

        Returns
        -------
        list[str]
            Ordered list of CNAME targets.
        """
        chain: List[str] = []
        visited: set = set()
        current = domain

        for _ in range(max_depth):
            if current in visited:
                break  # loop detected
            visited.add(current)

            cnames = await resolve_domain(current, "CNAME", timeout=self.timeout)
            if not cnames:
                break

            cname = cnames[0].rstrip(".")
            chain.append(cname)
            current = cname

        return chain

    # ─── Single subdomain check ──────────────────────────────────

    async def check_subdomain(self, subdomain: str) -> SubTakeoverResult:
        """Check *subdomain* for takeover vulnerability.

        Parameters
        ----------
        subdomain:
            Fully-qualified subdomain to test.

        Returns
        -------
        SubTakeoverResult
        """
        cname_chain = await self.resolve_cname_chain(subdomain)
        cname_str = cname_chain[-1] if cname_chain else None

        if not cname_chain:
            return SubTakeoverResult(
                subdomain=subdomain,
                vulnerable=False,
                service="none",
                cname=None,
                evidence="No CNAME record found",
                confidence="low",
            )

        # Match CNAME against fingerprint database
        matched_service: Optional[Dict[str, Any]] = None
        matched_cname: Optional[str] = None

        for fp in FINGERPRINTS:
            for cname in cname_chain:
                cname_lower = cname.lower()
                for svc_cname in fp["cnames"]:
                    if svc_cname.lower() in cname_lower:
                        matched_service = fp
                        matched_cname = cname
                        break
                if matched_service:
                    break
            if matched_service:
                break

        if not matched_service:
            return SubTakeoverResult(
                subdomain=subdomain,
                vulnerable=False,
                service="unknown",
                cname=cname_str,
                evidence=f"CNAME chain: {' → '.join(cname_chain)}",
                confidence="low",
            )

        # Fetch the subdomain URL and check body fingerprints
        body_match = False
        evidence = ""

        for scheme in ("https", "http"):
            url = f"{scheme}://{subdomain}"
            response = await fetch_url(url, timeout=10.0)
            body = response.get("body", "")

            if response.get("error"):
                continue

            for fingerprint in matched_service["fingerprints"]:
                if fingerprint.lower() in body.lower():
                    body_match = True
                    evidence = fingerprint
                    break

            if body_match:
                break

        if body_match:
            # High confidence: CNAME + body match
            return SubTakeoverResult(
                subdomain=subdomain,
                vulnerable=True,
                service=matched_service["service"],
                cname=matched_cname,
                evidence=evidence,
                confidence="high",
            )
        else:
            # Medium confidence: CNAME match only
            return SubTakeoverResult(
                subdomain=subdomain,
                vulnerable=False,
                service=matched_service["service"],
                cname=matched_cname,
                evidence=f"CNAME matches {matched_service['service']} but body fingerprint not found",
                confidence="medium",
            )

    # ─── Module entry point ──────────────────────────────────────

    async def run(self, target: str, context: Dict[str, Any]) -> ModuleResult:
        """Check all discovered subdomains for takeover vulnerabilities.

        Parameters
        ----------
        target:
            Primary target domain.
        context:
            Pipeline context.  Reads ``context['subdomains']``.
            Sets ``context['takeovers']``.

        Returns
        -------
        ModuleResult
        """
        start_time = self.now()
        self.logger.info("Starting subdomain takeover detection for %s", target)

        # Collect subdomains to check
        subdomains: List[str] = context.get("subdomains", [])
        if not subdomains:
            subdomains = [target]
            self.logger.info("No subdomains in context; checking target only")

        semaphore = asyncio.Semaphore(self.max_concurrency)
        all_results: List[SubTakeoverResult] = []

        async def _check(sub: str) -> SubTakeoverResult:
            async with semaphore:
                return await self.check_subdomain(sub)

        tasks = [asyncio.create_task(_check(sub)) for sub in subdomains]
        for coro in asyncio.as_completed(tasks):
            try:
                result = await coro
                all_results.append(result)
                if result.vulnerable:
                    self.logger.warning(
                        "⚠️  VULNERABLE: %s → %s (%s)",
                        result.subdomain,
                        result.service,
                        result.evidence,
                    )
            except Exception as exc:  # noqa: BLE001
                self.logger.debug("Takeover check error: %s", exc)

        context["takeovers"] = all_results

        vulnerable_count = sum(1 for r in all_results if r.vulnerable)
        self.logger.info(
            "Takeover detection complete: %d checked, %d potentially vulnerable",
            len(all_results),
            vulnerable_count,
        )

        return self.make_result(all_results, start_time)
