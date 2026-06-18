"""
Open Redirect Vulnerability Detection Module for ReconX.

This module probes a target's redirect-style query parameters with a series
of crafted attacker-controlled destination payloads and inspects whether the
application is willing to redirect (or otherwise navigate) the user to an
unrelated, attacker-controlled host.

Detections performed (each only reported when it reflects a genuine issue):
  1. header     — the ``Location`` response header of a 3xx points at the
                  attacker host (the classic open redirect).
  2. meta       — a ``<meta http-equiv="refresh" content="...url=...">`` tag in
                  the response body redirects to the attacker host.
  3. javascript — a client-side ``location = ...`` / ``location.href = ...``
                  assignment in the response body points at the attacker host.

Candidate parameters are a built-in list of common redirect parameter names,
augmented with any parameters already present on the target URL and on any
URLs surfaced by the ``wayback`` module via ``context['wayback']``.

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
from typing import Any
from urllib.parse import parse_qs, urlencode, urlparse, urlunparse

from reconx.core.logger import get_module_logger
from reconx.core.models import ModuleResult, OpenRedirectResult
from reconx.modules.base import ReconModule
from reconx.utils.network import fetch_url

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

#: The attacker-controlled host the payloads attempt to redirect to.  A
#: redirect whose final host equals this is a confirmed open redirect.
EVIL_HOST: str = "evil.example.org"

#: A legitimate-looking host used only inside the ``@`` (userinfo) bypass
#: payload — the *real* host is still :data:`EVIL_HOST`.
TRUSTED_LOOKALIKE: str = "target.com"

#: Built-in redirect-style parameter names.
BUILTIN_REDIRECT_PARAMS: set[str] = {
    "next",
    "url",
    "redirect",
    "redirect_uri",
    "redirect_url",
    "return",
    "returnUrl",
    "return_to",
    "dest",
    "destination",
    "continue",
    "goto",
    "r",
    "u",
    "link",
    "target",
    "redir",
    "out",
    "view",
    "to",
    "go",
    "callback",
    "image_url",
}

#: Redirect destination payloads.  Each, if honoured, sends the victim to
#: :data:`EVIL_HOST`.
REDIRECT_PAYLOADS: list[str] = [
    f"https://{EVIL_HOST}",
    f"//{EVIL_HOST}",
    f"https:/{EVIL_HOST}",
    f"/\\{EVIL_HOST}",
    f"https://{TRUSTED_LOOKALIKE}@{EVIL_HOST}",
]

#: Hard cap on the number of base URLs probed to keep the scan bounded.
MAX_URLS: int = 25

#: Hard cap on the number of distinct parameters tested per URL.
MAX_PARAMS: int = 40

#: ``<meta http-equiv="refresh" content="...; url=...">`` extraction.
_META_REFRESH_RE: re.Pattern[str] = re.compile(
    r"<meta[^>]*http-equiv\s*=\s*[\"']?refresh[\"']?[^>]*"
    r"content\s*=\s*[\"']([^\"'>]+)[\"']",
    re.IGNORECASE | re.DOTALL,
)

#: ``url=<dest>`` inside a meta-refresh ``content`` value.
_META_URL_RE: re.Pattern[str] = re.compile(
    r"url\s*=\s*([^;]+)", re.IGNORECASE
)

#: Client-side ``location`` / ``location.href`` / ``window.location.replace``
#: assignments in the body.
_JS_LOCATION_RE: re.Pattern[str] = re.compile(
    r"(?:window\.)?location(?:\.href|\.replace|\.assign)?\s*"
    r"(?:=|\()\s*[\"']([^\"')]+)[\"']",
    re.IGNORECASE,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _host_of(candidate: str) -> str:
    """Return the lower-cased host of a (possibly malformed) redirect target.

    Handles common open-redirect representations such as ``//host``,
    ``https:/host`` and ``/\\host`` that :func:`urllib.parse.urlparse` does
    not always parse into ``netloc`` cleanly.
    """
    if not candidate:
        return ""
    value = candidate.strip().strip("\"'")
    # Normalise backslashes to forward slashes (browsers treat ``\`` as ``/``).
    value = value.replace("\\", "/")

    # Collapse a scheme with a single slash ("https:/host") into "https://host".
    value = re.sub(r"^(https?:)/(?!/)", r"\1//", value, flags=re.IGNORECASE)

    parsed = urlparse(value)
    netloc = parsed.netloc

    if not netloc:
        # Protocol-relative or path-only form like "//host/..." after stripping.
        if value.startswith("//"):
            netloc = value[2:].split("/", 1)[0]
        else:
            return ""

    # Strip any userinfo ("user@host") — the real host is what follows '@'.
    if "@" in netloc:
        netloc = netloc.rsplit("@", 1)[1]
    # Strip a port if present.
    netloc = netloc.split(":", 1)[0]
    return netloc.lower()


def _looks_like_evil(candidate: str) -> bool:
    """Return *True* if *candidate* ultimately points at :data:`EVIL_HOST`."""
    return _host_of(candidate) == EVIL_HOST


# ---------------------------------------------------------------------------
# Module
# ---------------------------------------------------------------------------


class OpenRedirectScanner(ReconModule):
    """Open redirect vulnerability scanner.

    For the normalised base URL this module injects attacker-controlled
    destination payloads into a bounded set of candidate redirect parameters
    (built-in names plus parameters already observed on the target and on any
    ``context['wayback']`` URLs).  Each request is sent with redirect-following
    disabled; findings are raised when the ``Location`` header — or a
    meta-refresh / JavaScript navigation in the body — points at the attacker
    host.

    Writes its results into ``context['openredirect']``.
    """

    name: str = "openredirect"
    description: str = "Open redirect vulnerability detection"

    def __init__(self, config: Any) -> None:
        super().__init__(config)
        self.logger = get_module_logger(self.name)

    # -- public API ----------------------------------------------------------

    async def run(
        self,
        target: str,
        context: dict[str, Any] | None = None,
    ) -> ModuleResult:
        """Execute the open redirect scan against *target*.

        Parameters
        ----------
        target:
            The target domain or base URL (e.g. ``example.com`` or
            ``https://example.com/login``).
        context:
            Shared context dict.  Parameters from ``context['wayback']`` URLs
            are added to the candidate set.  Results are written back to
            ``context['openredirect']``.

        Returns
        -------
        ModuleResult
            Aggregated results of the scan.
        """
        start = self.now()
        context = context if context is not None else {}
        results: list[OpenRedirectResult] = []

        try:
            opts = getattr(self.config, "module_options", {}).get(self.name, {})
            extra_params = {
                str(p) for p in opts.get("extra_params", []) if str(p).strip()
            }

            base_url = self._normalise_target(target)
            params = self._collect_params(base_url, context) | extra_params
            params = set(list(params)[:MAX_PARAMS])

            self.logger.info(
                "Open redirect scan starting — base=%s, %d candidate param(s)",
                base_url,
                len(params),
            )

            semaphore = asyncio.Semaphore(self.max_concurrency)
            tasks = [
                self._check_param(base_url, param, semaphore)
                for param in sorted(params)
            ]
            raw_results = await asyncio.gather(*tasks, return_exceptions=True)

            seen: set[tuple[str, str]] = set()
            for item in raw_results:
                if isinstance(item, BaseException):
                    self.logger.warning("Task raised an exception: %s", item)
                    continue
                if not isinstance(item, list):
                    continue
                for finding in item:
                    key = (finding.parameter, finding.redirect_type)
                    if key in seen:
                        continue
                    seen.add(key)
                    results.append(finding)

            context[self.name] = results
            self.logger.info(
                "Open redirect scan finished — %d finding(s)", len(results)
            )
            return self.make_result(results, start)

        except Exception as exc:  # noqa: BLE001
            self.logger.error("Open redirect scan failed: %s", exc, exc_info=True)
            return self.make_result(
                results, start, status="error", error=str(exc)
            )

    # -- private helpers -----------------------------------------------------

    def _normalise_target(self, target: str) -> str:
        """Return an ``http(s)://`` base URL for *target*."""
        target = (target or "").strip()
        if target.startswith(("http://", "https://")):
            return target
        return "https://" + target

    def _collect_params(self, base_url: str, context: dict[str, Any]) -> set[str]:
        """Build the candidate parameter set.

        Starts from the built-in redirect parameter names, then adds any
        parameters already present on the base URL and on any URLs surfaced by
        ``context['wayback']``.
        """
        params: set[str] = set(BUILTIN_REDIRECT_PARAMS)

        # Params already on the target URL.
        for name in parse_qs(urlparse(base_url).query, keep_blank_values=True):
            if name:
                params.add(name)

        # Params from wayback URLs.
        for entry in context.get("wayback", []) or []:
            url = self._extract_url(entry)
            if not url:
                continue
            for name in parse_qs(urlparse(url).query, keep_blank_values=True):
                if name:
                    params.add(name)

        return params

    @staticmethod
    def _extract_url(entry: Any) -> str:
        """Pull a URL string out of a wayback entry (object/dict/str)."""
        if isinstance(entry, str):
            return entry
        if isinstance(entry, dict):
            return str(entry.get("url", ""))
        return str(getattr(entry, "url", "") or "")

    def _inject_param(self, base_url: str, param: str, payload: str) -> str:
        """Return *base_url* with *param* set to *payload*.

        Other existing parameters retain their first observed value so that the
        request still resembles a legitimate one.
        """
        parsed = urlparse(base_url)
        existing = parse_qs(parsed.query, keep_blank_values=True)
        flat: dict[str, str] = {
            key: (vals[0] if vals else "") for key, vals in existing.items()
        }
        flat[param] = payload
        new_query = urlencode(flat)
        return urlunparse(
            (
                parsed.scheme,
                parsed.netloc,
                parsed.path or "/",
                parsed.params,
                new_query,
                parsed.fragment,
            )
        )

    async def _check_param(
        self,
        base_url: str,
        param: str,
        semaphore: asyncio.Semaphore,
    ) -> list[OpenRedirectResult]:
        """Test a single candidate parameter with every payload."""
        findings: list[OpenRedirectResult] = []
        local_seen: set[str] = set()

        for payload in REDIRECT_PAYLOADS:
            test_url = self._inject_param(base_url, param, payload)
            async with semaphore:
                try:
                    status_code, body, headers = await fetch_url(
                        test_url,
                        timeout=int(self.timeout),
                        follow_redirects=False,
                        verify_ssl=False,
                    )
                except Exception as exc:  # noqa: BLE001
                    self.logger.debug("Fetch failed for %s: %s", test_url, exc)
                    continue

            if status_code == 0:
                continue

            for finding in self._analyse_response(
                base_url, param, payload, status_code, body, headers
            ):
                if finding.redirect_type in local_seen:
                    continue
                local_seen.add(finding.redirect_type)
                findings.append(finding)

            # Once we have header/meta/javascript evidence we can stop probing
            # this parameter with further payloads.
            if len(local_seen) >= 3:
                break

        return findings

    def _analyse_response(
        self,
        base_url: str,
        param: str,
        payload: str,
        status_code: int,
        body: str,
        headers: dict[str, str],
    ) -> list[OpenRedirectResult]:
        """Inspect a single response for header / meta / JS open redirects."""
        findings: list[OpenRedirectResult] = []

        # --- 1. Location header (only meaningful on a 3xx). ---
        if 300 <= status_code < 400:
            location = ""
            for key, val in headers.items():
                if key.lower() == "location":
                    location = val
                    break
            if location and _looks_like_evil(location):
                findings.append(
                    OpenRedirectResult(
                        url=base_url,
                        parameter=param,
                        payload=payload,
                        redirect_to=location,
                        redirect_type="header",
                        severity="medium",
                        evidence=(
                            f"payload={payload} -> {status_code} "
                            f"Location: {location}"
                        ),
                    )
                )

        # --- 2/3. Body-based redirects only on a non-empty HTML-ish body. ---
        if body:
            meta_target = self._meta_refresh_target(body)
            if meta_target and _looks_like_evil(meta_target):
                findings.append(
                    OpenRedirectResult(
                        url=base_url,
                        parameter=param,
                        payload=payload,
                        redirect_to=meta_target,
                        redirect_type="meta",
                        severity="medium",
                        evidence=(
                            f"payload={payload} -> meta refresh url={meta_target}"
                        ),
                    )
                )

            js_target = self._js_location_target(body)
            if js_target and _looks_like_evil(js_target):
                findings.append(
                    OpenRedirectResult(
                        url=base_url,
                        parameter=param,
                        payload=payload,
                        redirect_to=js_target,
                        redirect_type="javascript",
                        severity="medium",
                        evidence=(
                            f"payload={payload} -> location={js_target}"
                        ),
                    )
                )

        return findings

    @staticmethod
    def _meta_refresh_target(body: str) -> str:
        """Extract the redirect destination from a meta-refresh tag, if any."""
        match = _META_REFRESH_RE.search(body)
        if not match:
            return ""
        content = match.group(1)
        url_match = _META_URL_RE.search(content)
        if not url_match:
            return ""
        return url_match.group(1).strip().strip("\"'")

    @staticmethod
    def _js_location_target(body: str) -> str:
        """Extract a client-side ``location`` navigation target, if any."""
        for match in _JS_LOCATION_RE.finditer(body):
            candidate = match.group(1).strip()
            if _looks_like_evil(candidate):
                return candidate
        return ""
