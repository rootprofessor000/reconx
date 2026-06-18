"""
HTTP Cookie Security Analyzer Module for ReconX.

This module fetches the target's base URL and inspects every ``Set-Cookie``
response header for security best-practice attributes.  For each cookie it
evaluates the presence of the ``Secure``, ``HttpOnly`` and ``SameSite``
attributes and flags weaknesses such as cookies served without ``Secure`` over
HTTPS, missing ``HttpOnly`` protection, absent / ``None`` ``SameSite`` policy,
and the dangerous ``SameSite=None`` without ``Secure`` combination.  Cookies
whose names look session/auth related (``session``, ``sid``, ``jsessionid``,
``phpsessid``, ``auth``, ``token`` …) are treated as sensitive and have their
severity raised when protections are missing.

Checks performed (per cookie):
  1. Missing ``Secure`` on an HTTPS origin -> issue.
  2. Missing ``HttpOnly`` -> issue.
  3. Missing / ``None`` ``SameSite`` -> issue.
  4. ``SameSite=None`` without ``Secure`` -> issue (browser will reject it).
  5. Sensitive (session-like) cookie missing protections -> raised severity.

DISCLAIMER -- ETHICAL USE ONLY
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
from urllib.parse import urlparse

from reconx.core.logger import get_module_logger
from reconx.core.models import CookieResult, ModuleResult
from reconx.modules.base import ReconModule
from reconx.utils.network import fetch_url

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

#: Cookie name fragments that indicate a session / authentication cookie.
#: Matching these makes a cookie "sensitive" and raises its severity when
#: protections are missing.
SENSITIVE_COOKIE_PATTERN: re.Pattern[str] = re.compile(
    r"(session|sid|jsessionid|phpsessid|asp\.net_sessionid|auth|token|"
    r"sess|csrf|xsrf|jwt|access[_-]?token|refresh[_-]?token|login|remember)",
    re.IGNORECASE,
)

#: Valid SameSite policy values (lower-cased).
_VALID_SAMESITE: set[str] = {"strict", "lax", "none"}


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _parse_set_cookie_headers(headers: dict[str, str]) -> list[dict[str, Any]]:
    """Parse ``Set-Cookie`` (and ``set-cookie``) response headers.

    Mirrors the parsing approach used by the CSRF module but captures the
    full set of security attributes relevant to cookie analysis.

    Returns a list of dicts with keys:
        * ``name`` -- the cookie name.
        * ``value`` -- the cookie value (may be empty).
        * ``secure`` -- ``bool`` whether the ``Secure`` flag is present.
        * ``httponly`` -- ``bool`` whether the ``HttpOnly`` flag is present.
        * ``samesite`` -- the lower-cased SameSite policy, or ``None``.
    """
    cookies: list[dict[str, Any]] = []

    # Collect every Set-Cookie value (header keys are case-insensitive and
    # aiohttp may concatenate multiple cookies onto one logical key).
    raw_values: list[str] = []
    for key, val in headers.items():
        if key.lower() == "set-cookie":
            raw_values.append(val)

    for raw in raw_values:
        # A single Set-Cookie header carries one cookie per spec, but some
        # transports join multiples with newlines.  Split cautiously on
        # newlines only (commas legitimately appear inside Expires dates).
        for part in raw.split("\n"):
            part = part.strip()
            if not part:
                continue
            segments = [s.strip() for s in part.split(";")]
            if not segments or not segments[0]:
                continue

            # First segment is name=value.
            nv = segments[0].split("=", 1)
            name = nv[0].strip()
            if not name:
                continue

            cookie: dict[str, Any] = {
                "name": name,
                "value": nv[1].strip() if len(nv) > 1 else "",
                "secure": False,
                "httponly": False,
                "samesite": None,
            }

            for seg in segments[1:]:
                low = seg.lower()
                if low == "secure":
                    cookie["secure"] = True
                elif low == "httponly":
                    cookie["httponly"] = True
                elif low.startswith("samesite"):
                    kv = seg.split("=", 1)
                    value = kv[1].strip().lower() if len(kv) > 1 else ""
                    cookie["samesite"] = value if value in _VALID_SAMESITE else value or None

            cookies.append(cookie)

    return cookies


def _evaluate_cookie(
    cookie: dict[str, Any],
    is_https: bool,
) -> tuple[list[str], str]:
    """Evaluate a single parsed cookie and return ``(issues, severity)``.

    Args:
        cookie: Parsed cookie dict from :func:`_parse_set_cookie_headers`.
        is_https: Whether the cookie was served over an HTTPS origin.

    Returns:
        A ``(issues, severity)`` tuple where *issues* is a list of
        human-readable problem strings and *severity* is one of
        ``"low"``, ``"medium"`` or ``"high"``.
    """
    issues: list[str] = []

    secure: bool = bool(cookie.get("secure"))
    httponly: bool = bool(cookie.get("httponly"))
    samesite: str | None = cookie.get("samesite")

    # Missing Secure (only meaningful / flaggable on HTTPS origins).
    if is_https and not secure:
        issues.append("Missing Secure flag (cookie can be sent over plaintext HTTP)")

    # Missing HttpOnly.
    if not httponly:
        issues.append("Missing HttpOnly flag (cookie is accessible to JavaScript)")

    # Missing / None SameSite.
    if not samesite or samesite == "none":
        if samesite == "none":
            issues.append("SameSite=None permits cross-site sending (CSRF exposure)")
        else:
            issues.append("Missing SameSite attribute (defaults are inconsistent across browsers)")

    # SameSite=None without Secure is rejected by modern browsers and is a
    # clear misconfiguration.
    if samesite == "none" and not secure:
        issues.append("SameSite=None set without Secure (rejected by modern browsers)")

    # ----- severity classification -----
    is_sensitive: bool = bool(SENSITIVE_COOKIE_PATTERN.search(cookie["name"]))

    if not issues:
        severity = "low"
    elif is_sensitive:
        # Sensitive cookies always escalate: high when multiple protections
        # are missing, medium when only one is.
        severity = "high" if len(issues) >= 2 else "medium"
    else:
        # Non-sensitive cookies: medium when several issues, low for a single
        # minor lapse.
        severity = "medium" if len(issues) >= 2 else "low"

    return issues, severity


# ---------------------------------------------------------------------------
# Module
# ---------------------------------------------------------------------------


class CookieAnalyzer(ReconModule):
    """HTTP cookie security flag analyser.

    Fetches the target's base URL and emits one :class:`CookieResult` per
    ``Set-Cookie`` header, recording the ``Secure`` / ``HttpOnly`` /
    ``SameSite`` posture, any detected issues, and a severity rating.

    Writes its results into ``context['cookies']``.
    """

    name: str = "cookies"
    description: str = "HTTP cookie security flag analysis"

    def __init__(self, config: Any) -> None:
        super().__init__(config)
        self.logger = get_module_logger(self.name)

    # -- public API ----------------------------------------------------------

    async def run(
        self,
        target: str,
        context: dict[str, Any] | None = None,
    ) -> ModuleResult:
        """Execute cookie security analysis against *target*.

        Parameters
        ----------
        target:
            The target host or URL (e.g. ``example.com`` or
            ``https://example.com``).
        context:
            Shared context dict.  Results are written back to
            ``context['cookies']``.

        Returns
        -------
        ModuleResult
            One :class:`CookieResult` per cookie discovered (including
            cookies with no issues).
        """
        start = self.now()
        context = context if context is not None else {}
        results: list[CookieResult] = []

        try:
            opts = getattr(self.config, "module_options", {}).get(self.name, {})
            if not isinstance(opts, dict):
                opts = {}
            follow_redirects = bool(opts.get("follow_redirects", True))

            url = self._normalize_url(target)
            is_https = urlparse(url).scheme == "https"
            self.logger.info("Cookie analysis starting on %s", url)

            semaphore = asyncio.Semaphore(self.max_concurrency)
            cookies = await self._fetch_cookies(url, follow_redirects, semaphore)

            for cookie in cookies:
                try:
                    issues, severity = _evaluate_cookie(cookie, is_https)
                    results.append(
                        CookieResult(
                            url=url,
                            name=cookie["name"],
                            secure=bool(cookie.get("secure")),
                            httponly=bool(cookie.get("httponly")),
                            samesite=cookie.get("samesite"),
                            issues=issues,
                            severity=severity,
                        )
                    )
                except Exception as exc:  # noqa: BLE001
                    # Skip a single malformed cookie rather than fail the run.
                    self.logger.warning("Failed to evaluate cookie: %s", exc)
                    continue

            context[self.name] = results
            self.logger.info(
                "Cookie analysis finished -- %d cookie(s) analysed", len(results)
            )
            return self.make_result(results, start)

        except Exception as exc:  # noqa: BLE001
            self.logger.error("Cookie analysis failed: %s", exc, exc_info=True)
            return self.make_result(
                results, start, status="error", error=str(exc)
            )

    # -- private helpers -----------------------------------------------------

    def _normalize_url(self, target: str) -> str:
        """Normalise *target* into an absolute http(s) URL.

        If *target* already starts with ``http://`` or ``https://`` it is
        used as-is; otherwise it is prefixed with ``https://``.
        """
        t = (target or "").strip()
        if t.startswith("http://") or t.startswith("https://"):
            return t
        return "https://" + t

    async def _fetch_cookies(
        self,
        url: str,
        follow_redirects: bool,
        semaphore: asyncio.Semaphore,
    ) -> list[dict[str, Any]]:
        """Fetch *url* and return the parsed list of Set-Cookie entries.

        This is the single HTTP I/O seam — tests patch
        ``reconx.modules.cookies.fetch_url`` to drive it offline.
        """
        async with semaphore:
            _start = time.perf_counter()
            try:
                status_code, _body, headers = await fetch_url(
                    url,
                    method="GET",
                    headers={},
                    timeout=int(self.timeout),
                    follow_redirects=follow_redirects,
                    verify_ssl=False,
                )
            except Exception as exc:  # noqa: BLE001
                self.logger.warning("Failed to fetch %s: %s", url, exc)
                return []

            elapsed = time.perf_counter() - _start
            self.logger.debug(
                "Fetched %s -> %s in %.3fs", url, status_code, elapsed
            )

            if status_code == 0 or not headers:
                return []

            return _parse_set_cookie_headers(headers)
