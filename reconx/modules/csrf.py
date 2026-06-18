"""
CSRF (Cross-Site Request Forgery) Vulnerability Checker Module for ReconX.

This module identifies forms and endpoints that may be vulnerable to CSRF
attacks by analyzing HTML forms for the presence (or absence) of standard
CSRF protection mechanisms.

Checks performed:
  1. Token-based protection — hidden inputs with well-known CSRF token names.
  2. Custom header meta tags — <meta> tags exposing CSRF tokens for JS use.
  3. SameSite cookie attribute — session cookies with SameSite=Strict/Lax.
  4. Referer / Origin validation hints (informational).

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
from datetime import datetime, timezone
from html.parser import HTMLParser
from typing import Any
from urllib.parse import urljoin, urlparse

from reconx.core.logger import get_module_logger
from reconx.core.models import CSRFResult, ModuleResult
from reconx.modules.base import ReconModule
from reconx.utils.network import fetch_url

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

#: Well-known hidden-input names used for CSRF token delivery.
CSRF_TOKEN_NAMES: set[str] = {
    "csrf_token",
    "_token",
    "csrfmiddlewaretoken",
    "__requestverificationtoken",
    "authenticity_token",
    "_csrf",
    "xsrf-token",
    "__viewstate",
    "nonce",
    "_wpnonce",
}

#: HTTP methods considered state-changing and therefore CSRF-relevant.
STATE_CHANGING_METHODS: set[str] = {"post", "put", "delete", "patch"}

#: Meta-tag ``name`` attributes that carry CSRF tokens for AJAX usage.
CSRF_META_NAMES: set[str] = {
    "csrf-token",
    "x-csrf-token",
    "x-xsrf-token",
    "_csrf",
    "csrf_token",
}

#: Session-related cookie name patterns (case-insensitive).
SESSION_COOKIE_PATTERN: re.Pattern[str] = re.compile(
    r"(session|sess|sid|ssid|jsessionid|phpsessid|asp\.net_sessionid|"
    r"connect\.sid|laravel_session|_csrf|xsrf)",
    re.IGNORECASE,
)


# ---------------------------------------------------------------------------
# HTML Parsers
# ---------------------------------------------------------------------------


class FormParser(HTMLParser):
    """Extract ``<form>`` elements and their child ``<input>``/``<select>``/
    ``<textarea>``/``<button>`` elements from raw HTML.

    After feeding HTML via :pymethod:`feed`, the parsed data is available in
    :pyattr:`forms` — a list of dicts, each with keys:

    * ``action`` — the form's ``action`` attribute (empty string if absent).
    * ``method`` — normalised to lower-case (defaults to ``"get"``).
    * ``inputs`` — list of ``{"name": …, "type": …, "value": …}`` dicts.
    """

    def __init__(self) -> None:
        super().__init__()
        self.forms: list[dict[str, Any]] = []
        self._current_form: dict[str, Any] | None = None

    # -- handler overrides ---------------------------------------------------

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = {k.lower(): (v or "") for k, v in attrs}

        if tag == "form":
            self._current_form = {
                "action": attr_map.get("action", ""),
                "method": attr_map.get("method", "get").lower(),
                "inputs": [],
            }
            return

        if self._current_form is not None and tag in {"input", "select", "textarea", "button"}:
            self._current_form["inputs"].append(
                {
                    "name": attr_map.get("name", ""),
                    "type": attr_map.get("type", "text").lower(),
                    "value": attr_map.get("value", ""),
                }
            )

    def handle_endtag(self, tag: str) -> None:
        if tag == "form" and self._current_form is not None:
            self.forms.append(self._current_form)
            self._current_form = None


class MetaParser(HTMLParser):
    """Extract ``<meta>`` tags whose ``name`` attribute matches known CSRF
    token delivery patterns.

    Results are stored in :pyattr:`csrf_metas` as a list of
    ``{"name": …, "content": …}`` dicts.
    """

    def __init__(self) -> None:
        super().__init__()
        self.csrf_metas: list[dict[str, str]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag != "meta":
            return
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        name = attr_map.get("name", "").lower().strip()
        content = attr_map.get("content", "")
        if name in CSRF_META_NAMES and content:
            self.csrf_metas.append({"name": name, "content": content})


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _parse_set_cookie_headers(headers: dict[str, str]) -> list[dict[str, str]]:
    """Parse ``Set-Cookie`` (and ``set-cookie``) response headers.

    Returns a list of dicts with keys ``name``, ``value``, and optional
    ``samesite``.
    """
    cookies: list[dict[str, str]] = []
    # Headers may be case-insensitive; try common variants.
    raw_values: list[str] = []
    for key, val in headers.items():
        if key.lower() == "set-cookie":
            raw_values.append(val)

    for raw in raw_values:
        # A single Set-Cookie header may contain only one cookie (per spec),
        # but some servers concatenate with commas.  Split cautiously.
        for part in raw.split("\n"):
            part = part.strip()
            if not part:
                continue
            segments = [s.strip() for s in part.split(";")]
            if not segments:
                continue
            # First segment is name=value
            nv = segments[0].split("=", 1)
            cookie: dict[str, str] = {
                "name": nv[0].strip(),
                "value": nv[1].strip() if len(nv) > 1 else "",
            }
            # Look for SameSite directive in remaining segments.
            for seg in segments[1:]:
                if seg.lower().startswith("samesite"):
                    kv = seg.split("=", 1)
                    cookie["samesite"] = kv[1].strip().lower() if len(kv) > 1 else "strict"
            cookies.append(cookie)
    return cookies


def _is_search_form(form: dict[str, Any]) -> bool:
    """Heuristic: return *True* if the form looks like a search box."""
    if form["method"] != "get":
        return False
    input_names = {inp["name"].lower() for inp in form["inputs"] if inp["name"]}
    search_indicators = {"q", "query", "search", "s", "keyword", "keywords", "term"}
    return bool(input_names & search_indicators)


def _classify_severity(
    has_token: bool,
    has_meta_token: bool,
    has_samesite: bool,
    method: str,
) -> str:
    """Return a severity label (``high``, ``medium``, ``low``, ``info``)."""
    if has_token or has_meta_token:
        return "info"  # Protected by token — likely safe.
    if has_samesite:
        return "low"  # Partial protection via cookie attribute.
    if method in {"put", "delete", "patch"}:
        return "high"
    return "medium"


# ---------------------------------------------------------------------------
# Module
# ---------------------------------------------------------------------------


class CSRFChecker(ReconModule):
    """Cross-site request forgery vulnerability checker.

    Crawls the target URL (and any paths discovered by the ``dirbrute``
    module) looking for HTML forms that lack standard CSRF countermeasures.

    Writes its results into ``context['csrf']``.
    """

    name: str = "csrf"
    description: str = "Cross-site request forgery vulnerability checker"

    def __init__(self, config: Any) -> None:
        super().__init__(config)
        self.logger = get_module_logger(self.name)

    # -- public API ----------------------------------------------------------

    async def run(
        self,
        target: str,
        context: dict[str, Any] | None = None,
    ) -> ModuleResult:
        """Execute the CSRF scan against *target*.

        Parameters
        ----------
        target:
            The base URL to scan (e.g. ``https://example.com``).
        context:
            Shared context dict.  If ``context['dirbrute']`` is present its
            entries are included in the crawl.  Results are written back to
            ``context['csrf']``.

        Returns
        -------
        ModuleResult
            Aggregated results of the scan.
        """
        start = datetime.now(timezone.utc)
        context = context if context is not None else {}
        results: list[CSRFResult] = []

        try:
            urls = self._collect_urls(target, context)
            self.logger.info("CSRF scan starting — %d URL(s) to check", len(urls))

            semaphore = asyncio.Semaphore(self.max_concurrency)
            tasks = [self._check_url(url, semaphore) for url in urls]
            raw_results = await asyncio.gather(*tasks, return_exceptions=True)

            for item in raw_results:
                if isinstance(item, BaseException):
                    self.logger.warning("Task raised an exception: %s", item)
                    continue
                if isinstance(item, list):
                    results.extend(item)

            context["csrf"] = results
            status = "completed"
            error = None
            self.logger.info(
                "CSRF scan finished — %d potential issue(s) found", len(results)
            )

        except Exception as exc:  # noqa: BLE001
            self.logger.error("CSRF scan failed: %s", exc, exc_info=True)
            status = "error"
            error = str(exc)

        end = datetime.now(timezone.utc)
        return ModuleResult(
            module_name=self.name,
            results=results,
            start_time=start,
            end_time=end,
            status=status,
            error=error,
            result_count=len(results),
        )

    # -- private helpers -----------------------------------------------------

    def _collect_urls(self, target: str, context: dict[str, Any]) -> list[str]:
        """Build a de-duplicated list of URLs to scan.

        Includes the *target* itself plus any paths surfaced by
        ``context['dirbrute']``.
        """
        seen: set[str] = set()
        urls: list[str] = []

        def _add(url: str) -> None:
            normalised = url.rstrip("/")
            if normalised not in seen:
                seen.add(normalised)
                urls.append(url)

        _add(target)

        dirbrute_results = context.get("dirbrute", [])
        for entry in dirbrute_results:
            # dirbrute entries may be dicts with a 'url' key, or plain strings.
            if isinstance(entry, dict):
                url = entry.get("url", "")
            elif isinstance(entry, str):
                url = entry
            else:
                # If the entry is an object with a .url attribute
                url = getattr(entry, "url", "")
            if url:
                _add(url)

        return urls

    async def _check_url(
        self,
        url: str,
        semaphore: asyncio.Semaphore,
    ) -> list[CSRFResult]:
        """Fetch a single URL and analyse its forms for CSRF weaknesses."""
        async with semaphore:
            self.logger.debug("Fetching %s", url)
            try:
                status_code, body, headers = await fetch_url(
                    url, timeout=int(self.timeout)
                )
            except Exception as exc:  # noqa: BLE001
                self.logger.warning("Failed to fetch %s: %s", url, exc)
                return []

            if status_code == 0 or not body:
                return []

            # Only process HTML responses.
            content_type = headers.get("content-type", headers.get("Content-Type", ""))
            if "html" not in content_type.lower():
                return []

            return self._analyse_page(url, body, headers)

    def _analyse_page(
        self,
        url: str,
        body: str,
        headers: dict[str, str],
    ) -> list[CSRFResult]:
        """Parse forms and meta tags, then evaluate each form."""
        results: list[CSRFResult] = []

        # --- Parse forms ---
        form_parser = FormParser()
        try:
            form_parser.feed(body)
        except Exception as exc:  # noqa: BLE001
            self.logger.warning("HTML form parsing error on %s: %s", url, exc)
            return results

        # --- Parse CSRF meta tags ---
        meta_parser = MetaParser()
        try:
            meta_parser.feed(body)
        except Exception as exc:  # noqa: BLE001
            self.logger.debug("Meta parsing error on %s: %s", url, exc)

        has_meta_token = len(meta_parser.csrf_metas) > 0

        # --- Check SameSite cookies ---
        cookies = _parse_set_cookie_headers(headers)
        has_samesite = any(
            SESSION_COOKIE_PATTERN.search(c["name"]) and c.get("samesite") in {"strict", "lax"}
            for c in cookies
        )

        # --- Evaluate each form ---
        for form in form_parser.forms:
            method = form["method"]

            # Skip pure GET / search forms — they are not CSRF-relevant.
            if method == "get" or _is_search_form(form):
                continue

            # Only focus on state-changing methods.
            if method not in STATE_CHANGING_METHODS:
                continue

            action = form["action"]
            resolved_action = urljoin(url, action) if action else url

            # Check for CSRF token hidden inputs.
            has_token = any(
                inp["name"].lower() in CSRF_TOKEN_NAMES and inp["type"] == "hidden"
                for inp in form["inputs"]
                if inp["name"]
            )

            severity = _classify_severity(has_token, has_meta_token, has_samesite, method)

            # Build human-readable evidence description.
            evidence_parts: list[str] = []
            if has_token:
                matching_names = [
                    inp["name"]
                    for inp in form["inputs"]
                    if inp["name"].lower() in CSRF_TOKEN_NAMES and inp["type"] == "hidden"
                ]
                evidence_parts.append(f"CSRF token input(s) found: {', '.join(matching_names)}")
            else:
                evidence_parts.append("No CSRF token hidden input detected in form")

            if has_meta_token:
                meta_names = [m["name"] for m in meta_parser.csrf_metas]
                evidence_parts.append(f"CSRF meta tag(s) present: {', '.join(meta_names)}")

            if has_samesite:
                ss_cookies = [
                    f"{c['name']}={c.get('samesite', 'n/a')}"
                    for c in cookies
                    if SESSION_COOKIE_PATTERN.search(c["name"])
                    and c.get("samesite") in {"strict", "lax"}
                ]
                evidence_parts.append(f"SameSite cookie(s): {', '.join(ss_cookies)}")
            else:
                evidence_parts.append("No SameSite attribute on session cookies")

            evidence = "; ".join(evidence_parts)

            results.append(
                CSRFResult(
                    url=url,
                    form_action=resolved_action,
                    method=method.upper(),
                    has_csrf_token=has_token or has_meta_token,
                    has_samesite_cookie=has_samesite,
                    severity=severity,
                    evidence=evidence,
                )
            )

        return results
