"""
Clickjacking / Framing-Protection Detection Module for ReconX.

This module inspects HTTP responses for anti-framing controls that defend
against clickjacking (UI redress) attacks:

    1. X-Frame-Options (XFO) — legacy header; DENY / SAMEORIGIN are protective.
    2. Content-Security-Policy ``frame-ancestors`` directive — the modern
       replacement; ``'none'`` / ``'self'`` / an explicit origin allow-list is
       protective, ``*`` is not.

For each evaluated URL a :class:`ClickjackingResult` is emitted (both for
protected and unprotected pages, clearly marked).  Pages lacking any framing
protection are reported as vulnerable; sensitive paths (e.g. ``/login`` and
``/admin``) are escalated to ``high`` severity.

DISCLAIMER — ETHICAL USE ONLY
------------------------------
This tool is designed exclusively for **authorised** security assessments.
Scanning targets without explicit, written permission from the asset owner
is illegal in most jurisdictions.  The authors accept no liability for
misuse.  Always obtain proper authorisation before running any scan.
"""

from __future__ import annotations

import asyncio
import re
import time
from typing import Any
from urllib.parse import urljoin, urlparse

from reconx.core.logger import get_module_logger
from reconx.core.models import ClickjackingResult, ModuleResult
from reconx.modules.base import ReconModule
from reconx.utils.network import fetch_url

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

#: Built-in paths to always probe, in addition to the base target.
DEFAULT_PATHS: tuple[str, ...] = ("/", "/login", "/admin")

#: Path substrings that indicate a sensitive / state-changing page.  When such
#: a page is framable the finding is escalated from ``medium`` to ``high``.
SENSITIVE_PATTERNS: tuple[str, ...] = (
    "login",
    "signin",
    "sign-in",
    "admin",
    "account",
    "dashboard",
    "settings",
    "transfer",
    "payment",
    "checkout",
)

#: Protective X-Frame-Options token values (case-insensitive, normalised).
PROTECTIVE_XFO: frozenset[str] = frozenset({"deny", "sameorigin"})


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _header_lookup(headers: dict[str, str], name: str) -> str | None:
    """Case-insensitively retrieve a header value from *headers*."""
    name_lower = name.lower()
    for key, value in headers.items():
        if key.lower() == name_lower:
            return value
    return None


def _extract_frame_ancestors(csp: str | None) -> str | None:
    """Extract the ``frame-ancestors`` directive value from a CSP header.

    Returns the directive's value (e.g. ``"'self'"`` or ``"'none'"``) with
    surrounding whitespace collapsed, or ``None`` if the directive is absent.
    """
    if not csp:
        return None
    # CSP directives are ';'-separated; each directive is "name value...".
    for directive in csp.split(";"):
        directive = directive.strip()
        if not directive:
            continue
        parts = directive.split(None, 1)
        if parts and parts[0].lower() == "frame-ancestors":
            value = parts[1].strip() if len(parts) > 1 else ""
            # Collapse internal whitespace for stable comparison/reporting.
            return re.sub(r"\s+", " ", value)
    return None


def _xfo_is_protective(xfo: str | None) -> bool:
    """Return ``True`` if the X-Frame-Options value blocks framing."""
    if not xfo:
        return False
    # Some servers send "ALLOW-FROM https://x" (deprecated) or duplicate the
    # value ("SAMEORIGIN, SAMEORIGIN").  Treat as protective only if a clearly
    # protective token is present and no permissive token contradicts it.
    normalised = xfo.strip().lower()
    tokens = {t.strip() for t in re.split(r"[,\s]+", normalised) if t.strip()}
    return bool(tokens & PROTECTIVE_XFO)


def _frame_ancestors_is_protective(frame_ancestors: str | None) -> bool:
    """Return ``True`` if a CSP ``frame-ancestors`` value blocks framing.

    Protective values: ``'none'``, ``'self'``, or an explicit origin list.
    A wildcard ``*`` (alone) is NOT protective.
    """
    if frame_ancestors is None:
        return False
    value = frame_ancestors.strip().lower()
    if not value:
        # Present but empty -> equivalent to 'none' (blocks all framing).
        return True
    tokens = [t for t in value.split(" ") if t]
    if not tokens:
        return True
    # A bare wildcard permits framing from anywhere -> not protective.
    if tokens == ["*"]:
        return False
    # If any token is a bare wildcard among others, framing is still allowed
    # from any origin, so it is not protective.
    if "*" in tokens:
        return False
    # 'none', 'self', or explicit scheme/host origins are all restrictive.
    return True


def _is_sensitive_path(url: str) -> bool:
    """Return ``True`` if *url*'s path looks security-sensitive."""
    path = urlparse(url).path.lower()
    return any(pattern in path for pattern in SENSITIVE_PATTERNS)


# ---------------------------------------------------------------------------
# Module
# ---------------------------------------------------------------------------


class ClickjackingScanner(ReconModule):
    """Clickjacking / framing-protection detector.

    Fetches the target base URL plus a small set of interesting paths
    (built-in ``{/, /login, /admin}`` de-duplicated with any paths surfaced by
    the ``dirbrute`` module) and evaluates each for anti-framing controls.

    Writes its results into ``context['clickjacking']``.
    """

    name: str = "clickjacking"
    description: str = "Clickjacking / framing-protection detection"

    def __init__(self, config: Any) -> None:
        super().__init__(config)
        self.logger = get_module_logger(self.name)

    # -- public API ----------------------------------------------------------

    async def run(
        self,
        target: str,
        context: dict[str, Any] | None = None,
    ) -> ModuleResult:
        """Execute the clickjacking scan against *target*.

        Parameters
        ----------
        target:
            The base host/URL to scan (e.g. ``example.com`` or
            ``https://example.com``).
        context:
            Shared context dict.  If ``context['dirbrute']`` is present its
            entries are included in the crawl.  Results are written back to
            ``context['clickjacking']``.

        Returns
        -------
        ModuleResult
            Aggregated results of the scan.
        """
        start = self.now()
        context = context if context is not None else {}
        results: list[ClickjackingResult] = []

        try:
            opts = getattr(self.config, "module_options", {}).get(self.name, {})
            extra_paths = opts.get("paths", []) if isinstance(opts, dict) else []

            base = self._normalize_http(target)
            urls = self._collect_urls(base, context, extra_paths)
            self.logger.info(
                "Clickjacking scan starting — %d URL(s) to check", len(urls)
            )

            semaphore = asyncio.Semaphore(self.max_concurrency)
            tasks = [self._check_url(url, semaphore) for url in urls]
            raw_results = await asyncio.gather(*tasks, return_exceptions=True)

            for item in raw_results:
                if isinstance(item, BaseException):
                    self.logger.warning("Task raised an exception: %s", item)
                    continue
                if item is not None:
                    results.append(item)

            context[self.name] = results
            framable = sum(1 for r in results if not r.protected)
            self.logger.info(
                "Clickjacking scan finished — %d URL(s) evaluated, %d framable",
                len(results),
                framable,
            )
            return self.make_result(results, start)

        except Exception as exc:  # noqa: BLE001
            self.logger.error("Clickjacking scan failed: %s", exc, exc_info=True)
            return self.make_result(
                results, start, status="error", error=str(exc)
            )

    # -- helpers -------------------------------------------------------------

    @staticmethod
    def _normalize_http(target: str) -> str:
        """Normalise *target* to an ``http(s)://`` base URL."""
        target = target.strip()
        if target.startswith(("http://", "https://")):
            return target
        return "https://" + target

    def _collect_urls(
        self,
        base: str,
        context: dict[str, Any],
        extra_paths: list[str],
    ) -> list[str]:
        """Build a de-duplicated list of URLs to evaluate.

        Includes the base target, the built-in sensitive paths, any
        config-supplied paths, and any URLs surfaced by ``dirbrute``.
        """
        seen: set[str] = set()
        urls: list[str] = []

        def _add(url: str) -> None:
            if not url:
                return
            key = url.rstrip("/") or url
            if key not in seen:
                seen.add(key)
                urls.append(url)

        # Base target first.
        _add(base)

        # Built-in + configured interesting paths joined onto the base origin.
        for path in (*DEFAULT_PATHS, *[p for p in extra_paths if isinstance(p, str)]):
            _add(urljoin(base, path))

        # Paths discovered by dirbrute (dicts, strings, or objects with .url).
        for entry in context.get("dirbrute", []) or []:
            if isinstance(entry, dict):
                url = entry.get("url", "")
            elif isinstance(entry, str):
                url = entry
            else:
                url = getattr(entry, "url", "")
            _add(url)

        return urls

    async def _check_url(
        self,
        url: str,
        semaphore: asyncio.Semaphore,
    ) -> ClickjackingResult | None:
        """Fetch a single URL and evaluate its framing protection."""
        async with semaphore:
            self.logger.debug("Fetching %s", url)
            started = time.perf_counter()
            try:
                status_code, body, headers = await fetch_url(
                    url,
                    method="GET",
                    headers={},
                    timeout=int(self.timeout),
                    follow_redirects=True,
                    verify_ssl=False,
                )
            except Exception as exc:  # noqa: BLE001
                self.logger.warning("Failed to fetch %s: %s", url, exc)
                return None
            finally:
                elapsed = time.perf_counter() - started
                self.logger.debug("Fetched %s in %.3fs", url, elapsed)

            # A transport failure / unreachable page yields nothing to assess.
            if status_code == 0:
                return None

            return self._evaluate(url, status_code, headers)

    def _evaluate(
        self,
        url: str,
        status_code: int,
        headers: dict[str, str],
    ) -> ClickjackingResult:
        """Evaluate one fetched page's anti-framing controls.

        Content-validation: framing protection is delivered exclusively via
        HTTP response headers, so the verdict is derived from the actual XFO /
        CSP header values rather than from page content or a bare 200 status.
        This avoids false positives on SPA catch-all pages.
        """
        headers = headers or {}
        xfo = _header_lookup(headers, "X-Frame-Options")
        csp = _header_lookup(headers, "Content-Security-Policy")
        frame_ancestors = _extract_frame_ancestors(csp)

        xfo_ok = _xfo_is_protective(xfo)
        fa_ok = _frame_ancestors_is_protective(frame_ancestors)
        protected = xfo_ok or fa_ok

        evidence_parts: list[str] = [f"HTTP {status_code}"]
        if xfo is not None:
            evidence_parts.append(
                f"X-Frame-Options: {xfo} "
                f"({'protective' if xfo_ok else 'not protective'})"
            )
        else:
            evidence_parts.append("X-Frame-Options: <absent>")

        if frame_ancestors is not None:
            evidence_parts.append(
                f"CSP frame-ancestors: {frame_ancestors} "
                f"({'protective' if fa_ok else 'not protective'})"
            )
        elif csp is not None:
            evidence_parts.append("CSP present but no frame-ancestors directive")
        else:
            evidence_parts.append("Content-Security-Policy: <absent>")

        if protected:
            evidence_parts.append("Framing is blocked — not vulnerable.")
            severity = "info"
        else:
            sensitive = _is_sensitive_path(url)
            severity = "high" if sensitive else "medium"
            evidence_parts.append(
                "No anti-framing protection — page is framable (clickjacking)."
                + (" Sensitive path." if sensitive else "")
            )

        return ClickjackingResult(
            url=url,
            protected=protected,
            x_frame_options=xfo,
            csp_frame_ancestors=frame_ancestors,
            severity=severity,
            evidence="; ".join(evidence_parts),
        )
