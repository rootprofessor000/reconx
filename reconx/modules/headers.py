"""
reconx.modules.headers
~~~~~~~~~~~~~~~~~~~~~~

HTTP security headers analysis module.

Evaluates a target URL against the recommended set of HTTP security
headers, assigns a numeric score (0–100) and letter grade (A+ through
F), and reports information-leaking headers.
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from reconx.modules.base import ReconModule
from reconx.core.models import HeadersResult, ModuleResult
from reconx.core.logger import get_module_logger
from reconx.utils.network import fetch_url


# ──────────────────────────────────────────────────────────────────────
# Scoring configuration
# ──────────────────────────────────────────────────────────────────────

SECURITY_HEADERS: Dict[str, Dict[str, Any]] = {
    "Strict-Transport-Security": {
        "points": 10,
        "recommendation": (
            "Add HSTS header: Strict-Transport-Security: "
            "max-age=31536000; includeSubDomains; preload"
        ),
    },
    "Content-Security-Policy": {
        "points": 10,
        "recommendation": (
            "Implement a Content-Security-Policy to prevent XSS and "
            "data injection attacks.  Start with a report-only policy."
        ),
    },
    "X-Frame-Options": {
        "points": 10,
        "recommendation": (
            "Add X-Frame-Options: DENY or SAMEORIGIN to prevent "
            "clickjacking attacks."
        ),
    },
    "X-Content-Type-Options": {
        "points": 10,
        "recommendation": (
            "Add X-Content-Type-Options: nosniff to prevent "
            "MIME-type sniffing."
        ),
    },
    "Referrer-Policy": {
        "points": 10,
        "recommendation": (
            "Add Referrer-Policy: strict-origin-when-cross-origin "
            "to control referrer information leakage."
        ),
    },
    "Permissions-Policy": {
        "points": 10,
        "recommendation": (
            "Add Permissions-Policy to control browser feature access "
            "(camera, microphone, geolocation, etc.)."
        ),
    },
    "X-XSS-Protection": {
        "points": 5,
        "recommendation": (
            "Add X-XSS-Protection: 0 (modern recommendation) or "
            "1; mode=block (legacy).  Note: deprecated in modern browsers "
            "in favour of CSP."
        ),
    },
    "Cross-Origin-Opener-Policy": {
        "points": 10,
        "recommendation": (
            "Add Cross-Origin-Opener-Policy: same-origin to isolate "
            "the browsing context group."
        ),
    },
    "Cross-Origin-Resource-Policy": {
        "points": 10,
        "recommendation": (
            "Add Cross-Origin-Resource-Policy: same-origin or same-site "
            "to protect resources from cross-origin reads."
        ),
    },
    "Cross-Origin-Embedder-Policy": {
        "points": 10,
        "recommendation": (
            "Add Cross-Origin-Embedder-Policy: require-corp for "
            "cross-origin isolation (needed for SharedArrayBuffer)."
        ),
    },
    "Cache-Control": {
        "points": 5,
        "recommendation": (
            "Set Cache-Control: no-store for pages containing "
            "sensitive data to prevent caching by proxies and browsers."
        ),
    },
}

# Headers that leak implementation details
INFO_HEADERS: Dict[str, str] = {
    "Server": "Server header reveals web server software and version.",
    "X-Powered-By": "X-Powered-By header reveals backend technology.",
    "X-AspNet-Version": "Reveals ASP.NET framework version.",
    "X-AspNetMvc-Version": "Reveals ASP.NET MVC version.",
    "X-Generator": "Reveals CMS or site generator.",
    "X-Drupal-Cache": "Reveals Drupal CMS usage.",
    "X-Drupal-Dynamic-Cache": "Reveals Drupal CMS usage.",
    "X-Varnish": "Reveals Varnish cache usage and request IDs.",
    "X-Backend-Server": "Reveals internal backend server name.",
    "X-Debug-Token": "Debug token may expose sensitive information.",
}

# Letter-grade thresholds (inclusive lower bound)
GRADE_THRESHOLDS: List[Tuple[str, int]] = [
    ("A+", 95),
    ("A", 85),
    ("B", 70),
    ("C", 55),
    ("D", 40),
    ("F", 0),
]


class SecurityHeadersAnalyzer(ReconModule):
    """Analyse HTTP security headers and produce a scored report."""

    name: str = "headers"
    description: str = "HTTP security headers analysis"

    # ─── Grading ─────────────────────────────────────────────────

    @staticmethod
    def calculate_grade(score: int) -> str:
        """Return letter grade for a numeric *score* (0–100).

        Parameters
        ----------
        score:
            Aggregate score based on present/absent security headers.

        Returns
        -------
        str
            Letter grade: ``A+``, ``A``, ``B``, ``C``, ``D``, or ``F``.
        """
        for grade, threshold in GRADE_THRESHOLDS:
            if score >= threshold:
                return grade
        return "F"

    # ─── Single-URL analysis ─────────────────────────────────────

    async def analyze_url(self, url: str) -> HeadersResult:
        """Fetch *url* and analyse its HTTP security headers.

        Parameters
        ----------
        url:
            Full URL (must include scheme).

        Returns
        -------
        HeadersResult
            Scored result with present/missing headers, info leaks,
            and actionable recommendations.
        """
        response = await fetch_url(url, timeout=self.timeout)
        if response.get("error"):
            return HeadersResult(
                url=url,
                score=0,
                grade="F",
                present_headers={},
                missing_headers=list(SECURITY_HEADERS.keys()),
                info_leaks={},
                recommendations=[
                    f"Could not fetch URL ({response['error']}). "
                    "Ensure the target is reachable."
                ],
            )

        resp_headers = response.get("headers", {})
        # Build a case-insensitive lookup
        headers_lower: Dict[str, Tuple[str, str]] = {}
        for key, value in resp_headers.items():
            headers_lower[key.lower()] = (key, value)

        score = 0
        present: Dict[str, str] = {}
        missing: List[str] = []
        recommendations: List[str] = []

        for header_name, config in SECURITY_HEADERS.items():
            entry = headers_lower.get(header_name.lower())
            if entry:
                present[header_name] = entry[1]
                score += config["points"]
            else:
                missing.append(header_name)
                recommendations.append(config["recommendation"])

        # Check for information-leaking headers
        info_leaks: Dict[str, str] = {}
        for header_name, description in INFO_HEADERS.items():
            entry = headers_lower.get(header_name.lower())
            if entry:
                info_leaks[header_name] = entry[1]
                recommendations.append(
                    f"Remove or suppress {header_name} header: {description} "
                    f"Current value: '{entry[1]}'"
                )

        grade = self.calculate_grade(score)

        return HeadersResult(
            url=url,
            score=score,
            grade=grade,
            present_headers=present,
            missing_headers=missing,
            info_leaks=info_leaks,
            recommendations=recommendations,
        )

    # ─── Module entry point ──────────────────────────────────────

    async def run(self, target: str, context: Dict[str, Any]) -> ModuleResult:
        """Analyse security headers for the target and subdomains.

        Parameters
        ----------
        target:
            Primary target (domain or URL).
        context:
            Pipeline context.  Reads ``context['subdomains']``.
            Sets ``context['headers']``.

        Returns
        -------
        ModuleResult
        """
        start_time = self.now()
        self.logger.info("Starting security header analysis for %s", target)

        # Build URL list
        urls: List[str] = []
        if target.startswith(("http://", "https://")):
            urls.append(target)
        else:
            urls.append(f"https://{target}")

        subdomains: List[str] = context.get("subdomains", [])
        for sub in subdomains[:30]:
            if sub != target:
                urls.append(f"https://{sub}")

        # Analyse all URLs concurrently
        semaphore = asyncio.Semaphore(self.max_concurrency)
        all_results: List[HeadersResult] = []

        async def _analyze(url: str) -> HeadersResult:
            async with semaphore:
                return await self.analyze_url(url)

        tasks = [asyncio.create_task(_analyze(u)) for u in urls]
        for coro in asyncio.as_completed(tasks):
            try:
                result = await coro
                all_results.append(result)
                self.logger.info(
                    "  %s → Score: %d/100 (Grade: %s)",
                    result.url, result.score, result.grade,
                )
            except Exception as exc:  # noqa: BLE001
                self.logger.warning("Header analysis error: %s", exc)

        context["headers"] = all_results

        # Summary log
        if all_results:
            avg = sum(r.score for r in all_results) / len(all_results)
            self.logger.info(
                "Header analysis complete: %d URLs, avg score %.1f/100",
                len(all_results), avg,
            )

        return self.make_result(all_results, start_time)
