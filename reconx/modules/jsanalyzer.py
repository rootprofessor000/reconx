"""
reconx.modules.jsanalyzer
~~~~~~~~~~~~~~~~~~~~~~~~~

JavaScript file analysis module for secrets and endpoint extraction.

Downloads JavaScript files referenced by a target page, scans them
for leaked secrets (API keys, tokens, passwords), API endpoints,
dangerous code patterns, and source-map references.
"""

from __future__ import annotations

import asyncio
import re
from datetime import datetime, timezone
from html.parser import HTMLParser
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import urljoin, urlparse

import aiohttp

from reconx.modules.base import ReconModule
from reconx.core.models import JSAnalysisResult, ModuleResult
from reconx.core.logger import get_module_logger
from reconx.utils.network import fetch_url


# ──────────────────────────────────────────────────────────────────────
# Secret-detection patterns (~26 types)
# ──────────────────────────────────────────────────────────────────────

SECRET_PATTERNS: Dict[str, str] = {
    "AWS Access Key": r"AKIA[0-9A-Z]{16}",
    "AWS Secret Key": (
        r"""(?:aws_secret_access_key|AWS_SECRET_ACCESS_KEY)"""
        r"""["']?\s*[:=]\s*["']?([A-Za-z0-9/+=]{40})"""
    ),
    "Google API Key": r"AIza[0-9A-Za-z\-_]{35}",
    "Google OAuth Client ID": (
        r"[0-9]+-[0-9A-Za-z_]{32}\.apps\.googleusercontent\.com"
    ),
    "GitHub Token": r"ghp_[0-9a-zA-Z]{36}",
    "GitHub OAuth": r"gho_[0-9a-zA-Z]{36}",
    "Slack Token": r"xox[baprs]-[0-9a-zA-Z\-]+",
    "Slack Webhook": (
        r"https://hooks\.slack\.com/services/"
        r"T[0-9A-Z]{8,}/B[0-9A-Z]{8,}/[0-9A-Za-z]{24}"
    ),
    "JWT Token": (
        r"eyJ[A-Za-z0-9\-_]+\.eyJ[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_.+/=]*"
    ),
    "Private Key": r"-----BEGIN\s(?:RSA\s|EC\s|DSA\s|OPENSSH\s)?PRIVATE\sKEY-----",
    "Firebase URL": r"[a-z0-9.-]+\.firebaseio\.com",
    "Firebase API Key": r"""(?:firebase|FIREBASE).*?["'][A-Za-z0-9_]{39}["']""",
    "Stripe Secret Key": r"sk_live_[0-9a-zA-Z]{24,}",
    "Stripe Publishable Key": r"pk_live_[0-9a-zA-Z]{24,}",
    "Twilio Account SID": r"AC[0-9a-fA-F]{32}",
    "Twilio API Key": r"SK[0-9a-fA-F]{32}",
    "Mailgun API Key": r"key-[0-9a-zA-Z]{32}",
    "SendGrid API Key": (
        r"SG\.[0-9A-Za-z\-_]{22}\.[0-9A-Za-z\-_]{43}"
    ),
    "Heroku API Key": (
        r"[hH][eE][rR][oO][kK][uU].*?"
        r"[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}"
    ),
    "Square Access Token": r"sq0atp-[0-9A-Za-z\-_]{22}",
    "Square OAuth Secret": r"sq0csp-[0-9A-Za-z\-_]{43}",
    "PayPal Braintree": (
        r"access_token\$production\$[0-9a-z]{16}\$[0-9a-f]{32}"
    ),
    "Generic Password": (
        r"""(?:password|passwd|pwd)\s*[=:]\s*["'][^"']{3,50}["']"""
    ),
    "Generic API Key": (
        r"""(?:api[_\-]?key|apikey|api_secret)\s*[=:]\s*["'][^"']{8,80}["']"""
    ),
    "Generic Secret": (
        r"""(?:secret|token|auth)\s*[=:]\s*["'][0-9a-zA-Z\-_./+=]{16,80}["']"""
    ),
    "Authorization Header": (
        r"""(?:Authorization|Bearer)\s*[=:]\s*["'][A-Za-z0-9\-._~+/]+={0,2}["']"""
    ),
}

# Compiled patterns (lazy init)
_COMPILED_SECRETS: Optional[Dict[str, re.Pattern]] = None  # type: ignore[type-arg]


def _get_compiled_secrets() -> Dict[str, re.Pattern]:  # type: ignore[type-arg]
    global _COMPILED_SECRETS
    if _COMPILED_SECRETS is None:
        _COMPILED_SECRETS = {
            name: re.compile(pattern, re.IGNORECASE)
            for name, pattern in SECRET_PATTERNS.items()
        }
    return _COMPILED_SECRETS


# ──────────────────────────────────────────────────────────────────────
# Endpoint extraction patterns
# ──────────────────────────────────────────────────────────────────────

ENDPOINT_PATTERNS: List[re.Pattern] = [  # type: ignore[type-arg]
    re.compile(r"""["'](/api/v?[0-9]*/[a-zA-Z0-9/_\-]+)["']"""),
    re.compile(r"""["'](/v[0-9]+/[a-zA-Z0-9/_\-]+)["']"""),
    re.compile(r"""["'](/[a-zA-Z0-9/_\-]+\.(?:json|xml|yaml|graphql))["']"""),
    re.compile(r"""["'](https?://[^"'\s]{10,200})["']"""),
    re.compile(
        r"""["'](/(?:admin|dashboard|internal|private|debug|config|"""
        r"""settings|graphql|ws|socket|webhook)[/a-zA-Z0-9_\-]*)["']"""
    ),
]

# ──────────────────────────────────────────────────────────────────────
# Dangerous / interesting JS patterns
# ──────────────────────────────────────────────────────────────────────

INTERESTING_PATTERNS: Dict[str, re.Pattern] = {  # type: ignore[type-arg]
    "eval()": re.compile(r"\beval\s*\("),
    "innerHTML assignment": re.compile(r"\.innerHTML\s*="),
    "document.write": re.compile(r"\bdocument\.write\s*\("),
    "postMessage": re.compile(r"\.postMessage\s*\("),
    "addEventListener message": re.compile(
        r"""addEventListener\s*\(\s*["']message"""
    ),
    "dangerouslySetInnerHTML": re.compile(r"dangerouslySetInnerHTML"),
    "window.location manipulation": re.compile(r"window\.location\s*="),
    "document.cookie access": re.compile(r"document\.cookie"),
    "localStorage access": re.compile(r"localStorage\."),
    "XMLHttpRequest": re.compile(r"new\s+XMLHttpRequest"),
    "fetch API": re.compile(r"\bfetch\s*\("),
}


# ──────────────────────────────────────────────────────────────────────
# HTML parser for <script src="...">
# ──────────────────────────────────────────────────────────────────────

class _ScriptSrcParser(HTMLParser):
    """Extract ``src`` attributes from ``<script>`` tags."""

    def __init__(self) -> None:
        super().__init__()
        self.srcs: List[str] = []

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        if tag.lower() == "script":
            for attr_name, attr_value in attrs:
                if attr_name.lower() == "src" and attr_value:
                    self.srcs.append(attr_value)


class JSAnalyzer(ReconModule):
    """Analyse JavaScript files for leaked secrets, API endpoints,
    and dangerous code patterns."""

    name: str = "jsanalyzer"
    description: str = "JavaScript file analysis for secrets and endpoints"

    # ─── JS URL extraction ───────────────────────────────────────

    def extract_js_urls(self, html: str, base_url: str) -> List[str]:
        """Extract and resolve all ``<script src>`` URLs from *html*.

        Parameters
        ----------
        html:
            Raw HTML source.
        base_url:
            Base URL for resolving relative paths.

        Returns
        -------
        list[str]
            Unique, fully-qualified JS file URLs.
        """
        parser = _ScriptSrcParser()
        try:
            parser.feed(html)
        except Exception:  # noqa: BLE001
            pass

        seen: Set[str] = set()
        urls: List[str] = []
        for src in parser.srcs:
            full_url = urljoin(base_url, src)
            if full_url not in seen:
                seen.add(full_url)
                urls.append(full_url)
        return urls

    # ─── JS file fetcher ─────────────────────────────────────────

    async def fetch_js(self, url: str) -> Optional[str]:
        """Download a JavaScript file and return its content.

        Parameters
        ----------
        url:
            Full URL to the JS file.

        Returns
        -------
        str | None
            File content, or ``None`` on failure.
        """
        response = await fetch_url(url, timeout=self.timeout)
        if response.get("error"):
            self.logger.debug("Failed to fetch JS %s: %s", url, response["error"])
            return None
        return response.get("body", "")

    # ─── Secret scanning ─────────────────────────────────────────

    def scan_for_secrets(
        self, content: str, url: str
    ) -> List[Dict[str, str]]:
        """Scan *content* for secret patterns.

        Parameters
        ----------
        content:
            Full JavaScript file content.
        url:
            File URL (for logging).

        Returns
        -------
        list[dict]
            Each dict has keys ``type``, ``value``, and ``line``.
        """
        findings: List[Dict[str, str]] = []
        compiled = _get_compiled_secrets()

        lines = content.split("\n")
        for line_num, line in enumerate(lines, start=1):
            for secret_type, pattern in compiled.items():
                for m in pattern.finditer(line):
                    value = m.group(0)[:100]  # truncate long matches
                    findings.append({
                        "type": secret_type,
                        "value": value,
                        "line": str(line_num),
                    })

        if findings:
            self.logger.info(
                "  %s: %d potential secrets found", url, len(findings)
            )
        return findings

    # ─── Endpoint extraction ─────────────────────────────────────

    def extract_endpoints(self, content: str) -> List[str]:
        """Extract API endpoints and URLs from JavaScript content.

        Parameters
        ----------
        content:
            Full JavaScript file content.

        Returns
        -------
        list[str]
            Sorted unique endpoints.
        """
        endpoints: Set[str] = set()
        for pattern in ENDPOINT_PATTERNS:
            for m in pattern.finditer(content):
                endpoint = m.group(1) if m.lastindex else m.group(0)
                # Filter out obvious noise
                if len(endpoint) > 5 and not endpoint.endswith((".png", ".jpg", ".gif", ".svg", ".css", ".woff", ".woff2", ".ttf", ".eot")):
                    endpoints.add(endpoint)
        return sorted(endpoints)

    # ─── Interesting patterns ────────────────────────────────────

    def find_interesting_patterns(
        self, content: str
    ) -> List[Dict[str, str]]:
        """Find dangerous JavaScript code patterns.

        Parameters
        ----------
        content:
            Full JavaScript file content.

        Returns
        -------
        list[dict]
            Each dict has keys ``pattern``, ``context``, ``line_number``.
        """
        findings: List[Dict[str, str]] = []
        lines = content.split("\n")

        for line_num, line in enumerate(lines, start=1):
            for pattern_name, pattern in INTERESTING_PATTERNS.items():
                if pattern.search(line):
                    # Extract surrounding context (50 chars around match)
                    match = pattern.search(line)
                    if match:
                        start = max(0, match.start() - 25)
                        end = min(len(line), match.end() + 25)
                        context_str = line[start:end].strip()
                    else:
                        context_str = line[:50].strip()

                    findings.append({
                        "pattern": pattern_name,
                        "context": context_str,
                        "line_number": str(line_num),
                    })
        return findings

    # ─── Source map detection ────────────────────────────────────

    def find_source_maps(self, content: str, url: str) -> List[str]:
        """Detect source-map references in JavaScript content.

        Parameters
        ----------
        content:
            Full JavaScript file content.
        url:
            File URL for resolving relative paths.

        Returns
        -------
        list[str]
            Fully-qualified source-map URLs.
        """
        maps: Set[str] = set()

        # //# sourceMappingURL=... directive
        for m in re.finditer(
            r"//[#@]\s*sourceMappingURL\s*=\s*(\S+)", content
        ):
            map_ref = m.group(1)
            if not map_ref.startswith("data:"):
                maps.add(urljoin(url, map_ref))

        # .map file reference in the URL itself
        if url.endswith(".js"):
            maps.add(url + ".map")

        return list(maps)

    # ─── Analyse a single JS file ───────────────────────────────

    async def analyze_js_file(self, url: str) -> Optional[JSAnalysisResult]:
        """Download and analyse a single JavaScript file.

        Parameters
        ----------
        url:
            Full URL to the JS file.

        Returns
        -------
        JSAnalysisResult | None
            Analysis result, or ``None`` if the file could not be fetched.
        """
        content = await self.fetch_js(url)
        if content is None:
            return None

        secrets = self.scan_for_secrets(content, url)
        endpoints = self.extract_endpoints(content)
        interesting = self.find_interesting_patterns(content)
        source_maps = self.find_source_maps(content, url)

        return JSAnalysisResult(
            url=url,
            size_bytes=len(content.encode("utf-8", errors="replace")),
            secrets_found=secrets,
            endpoints_found=endpoints,
            interesting_patterns=interesting,
            source_maps=source_maps,
        )

    # ─── Module entry point ──────────────────────────────────────

    async def run(self, target: str, context: Dict[str, Any]) -> ModuleResult:
        """Discover and analyse JavaScript files on the target.

        Parameters
        ----------
        target:
            Primary target (domain or URL).
        context:
            Pipeline context.  Reads ``context['subdomains']``.
            Sets ``context['js_analysis']``.

        Returns
        -------
        ModuleResult
        """
        start_time = self.now()
        self.logger.info("Starting JavaScript analysis for %s", target)

        # Build base URLs
        base_urls: List[str] = []
        if target.startswith(("http://", "https://")):
            base_urls.append(target)
        else:
            base_urls.append(f"https://{target}")

        # Add subdomains (limit to first 10)
        subdomains: List[str] = context.get("subdomains", [])
        for sub in subdomains[:10]:
            if sub != target:
                base_urls.append(f"https://{sub}")

        # Collect JS URLs from all pages
        all_js_urls: Set[str] = set()

        for base_url in base_urls:
            response = await fetch_url(base_url, timeout=self.timeout)
            if response.get("error"):
                self.logger.debug("Failed to fetch %s: %s", base_url, response["error"])
                continue

            body = response.get("body", "")
            final_url = response.get("url", base_url)
            js_urls = self.extract_js_urls(body, final_url)
            all_js_urls.update(js_urls)

        self.logger.info(
            "Found %d unique JavaScript files to analyse", len(all_js_urls)
        )

        # Analyse each JS file concurrently
        semaphore = asyncio.Semaphore(self.max_concurrency)
        all_results: List[JSAnalysisResult] = []

        async def _analyze(url: str) -> Optional[JSAnalysisResult]:
            async with semaphore:
                return await self.analyze_js_file(url)

        tasks = [asyncio.create_task(_analyze(u)) for u in sorted(all_js_urls)]
        for coro in asyncio.as_completed(tasks):
            try:
                result = await coro
                if result:
                    all_results.append(result)
            except Exception as exc:  # noqa: BLE001
                self.logger.debug("JS analysis error: %s", exc)

        context["js_analysis"] = all_results

        # Summary
        total_secrets = sum(len(r.secrets_found) for r in all_results)
        total_endpoints = sum(len(r.endpoints_found) for r in all_results)
        total_interesting = sum(len(r.interesting_patterns) for r in all_results)

        self.logger.info(
            "JS analysis complete: %d files, %d secrets, %d endpoints, "
            "%d interesting patterns",
            len(all_results),
            total_secrets,
            total_endpoints,
            total_interesting,
        )

        return self.make_result(all_results, start_time)
