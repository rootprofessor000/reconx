"""
Host Header Injection / Poisoning Detection Module for ReconX.

This module probes a target web server with manipulated host-identifying
request headers and inspects whether an attacker-controlled marker host is
reflected back to the client in a security-relevant location.  A server that
reflects an externally-supplied host into absolute links or into the
``Location`` redirect header may be vulnerable to web cache poisoning,
password-reset-link poisoning, and routing-based authentication bypasses.

Techniques attempted (each only reported when the marker actually reflects):
  1. host-override     — override the ``Host`` header outright.
  2. x-forwarded-host  — supply ``X-Forwarded-Host``.
  3. x-host            — supply ``X-Host`` / ``X-Forwarded-Server`` /
                         ``X-HTTP-Host-Override`` style alternative host headers.

Detection:
  * The marker host reflected inside the ``Location`` response header is the
    strongest signal (severity ``high``, ``reflected=True``) — the server is
    redirecting using the attacker-controlled host.
  * The marker host reflected inside the response body as part of an absolute
    URL / link is a weaker but still meaningful signal (severity ``medium``).

To minimise false positives the marker host is *never* flagged merely because
the page returned 200; it must appear in the ``Location`` header or inside an
absolute ``http(s)://<marker>`` / ``//<marker>`` URL in the body.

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
from urllib.parse import urlparse

from reconx.core.logger import get_module_logger
from reconx.core.models import HostHeaderResult, ModuleResult
from reconx.modules.base import ReconModule
from reconx.utils.network import fetch_url

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

#: The attacker-controlled marker host injected into the request headers.  Its
#: presence in a security-relevant response location confirms poisoning.
MARKER_HOST: str = "evil.reconx.test"

#: Header-injection techniques.  Each entry maps a technique label to the
#: request headers that carry the marker host.
INJECTION_TECHNIQUES: list[tuple[str, dict[str, str]]] = [
    ("host-override", {"Host": MARKER_HOST}),
    ("x-forwarded-host", {"X-Forwarded-Host": MARKER_HOST}),
    ("x-host", {"X-Host": MARKER_HOST}),
    ("x-forwarded-server", {"X-Forwarded-Server": MARKER_HOST}),
    ("x-http-host-override", {"X-HTTP-Host-Override": MARKER_HOST}),
]


def _marker_in_location(headers: dict[str, str]) -> str:
    """Return the ``Location`` header value if it reflects the marker host.

    Case-insensitive over both the header name and the marker substring.
    Returns an empty string when there is no poisoned ``Location`` header.
    """
    for key, val in headers.items():
        if key.lower() == "location":
            if val and MARKER_HOST in val.lower():
                return val
    return ""


#: Absolute-URL forms of the marker in a response body: ``http(s)://marker``
#: or the protocol-relative ``//marker``.  Matching only inside an absolute
#: URL avoids flagging the marker if it merely appears as plain text.
_BODY_MARKER_RE: re.Pattern[str] = re.compile(
    r"(?:https?:)?//" + re.escape(MARKER_HOST),
    re.IGNORECASE,
)


def _marker_in_body(body: str) -> str:
    """Return the matched absolute-URL snippet if the body reflects the marker.

    The marker must appear as part of an absolute (or protocol-relative) URL,
    not merely as bare text, to keep false positives low.  Returns an empty
    string when there is no such reflection.
    """
    if not body:
        return ""
    match = _BODY_MARKER_RE.search(body)
    if not match:
        return ""
    # Return a short surrounding snippet for evidence.
    start = max(match.start() - 20, 0)
    end = min(match.end() + 20, len(body))
    return body[start:end].strip()


# ---------------------------------------------------------------------------
# Module
# ---------------------------------------------------------------------------


class HostHeaderScanner(ReconModule):
    """Host header injection / poisoning scanner.

    For the normalised base URL this module sends one request per technique,
    each carrying the marker host in a different host-identifying header.  A
    :class:`HostHeaderResult` is emitted only for techniques whose marker
    reflects either in the ``Location`` response header (``high``) or inside an
    absolute URL in the response body (``medium``).  Findings are de-duplicated
    per technique.

    Writes its results into ``context['hostheader']``.
    """

    name: str = "hostheader"
    description: str = "Host header injection / poisoning detection"

    def __init__(self, config: Any) -> None:
        super().__init__(config)
        self.logger = get_module_logger(self.name)

    # -- public API ----------------------------------------------------------

    async def run(
        self,
        target: str,
        context: dict[str, Any] | None = None,
    ) -> ModuleResult:
        """Execute the host-header injection scan against *target*.

        Parameters
        ----------
        target:
            The target domain or base URL (e.g. ``example.com`` or
            ``https://example.com/login``).
        context:
            Shared context dict.  Results are written back to
            ``context['hostheader']``.

        Returns
        -------
        ModuleResult
            Aggregated results of the scan.
        """
        start = self.now()
        context = context if context is not None else {}
        results: list[HostHeaderResult] = []

        try:
            opts = getattr(self.config, "module_options", {}).get(self.name, {})
            follow_redirects = bool(opts.get("follow_redirects", False))

            base_url = self._normalise_target(target)
            self.logger.info(
                "Host header scan starting — base=%s, %d technique(s)",
                base_url,
                len(INJECTION_TECHNIQUES),
            )

            semaphore = asyncio.Semaphore(self.max_concurrency)
            tasks = [
                self._check_technique(
                    base_url, technique, headers, follow_redirects, semaphore
                )
                for technique, headers in INJECTION_TECHNIQUES
            ]
            raw_results = await asyncio.gather(*tasks, return_exceptions=True)

            seen: set[str] = set()
            for item in raw_results:
                if isinstance(item, BaseException):
                    self.logger.warning("Task raised an exception: %s", item)
                    continue
                if item is None:
                    continue
                if item.technique in seen:
                    continue
                seen.add(item.technique)
                results.append(item)

            context[self.name] = results
            self.logger.info(
                "Host header scan finished — %d finding(s)", len(results)
            )
            return self.make_result(results, start)

        except Exception as exc:  # noqa: BLE001
            self.logger.error("Host header scan failed: %s", exc, exc_info=True)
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

    def _payload_str(self, headers: dict[str, str]) -> str:
        """Render the injected header(s) as a compact payload string."""
        return "; ".join(f"{k}: {v}" for k, v in headers.items())

    async def _check_technique(
        self,
        base_url: str,
        technique: str,
        inject_headers: dict[str, str],
        follow_redirects: bool,
        semaphore: asyncio.Semaphore,
    ) -> HostHeaderResult | None:
        """Send one manipulated request and analyse it for marker reflection."""
        payload = self._payload_str(inject_headers)
        async with semaphore:
            try:
                status_code, body, headers = await fetch_url(
                    base_url,
                    headers=dict(inject_headers),
                    timeout=int(self.timeout),
                    follow_redirects=follow_redirects,
                    verify_ssl=False,
                )
            except Exception as exc:  # noqa: BLE001
                self.logger.debug(
                    "Fetch failed for %s [%s]: %s", base_url, technique, exc
                )
                return None

        if status_code == 0:
            return None

        return self._analyse_response(
            base_url, technique, payload, status_code, body, headers
        )

    def _analyse_response(
        self,
        base_url: str,
        technique: str,
        payload: str,
        status_code: int,
        body: str,
        headers: dict[str, str],
    ) -> HostHeaderResult | None:
        """Inspect a single response for marker reflection.

        Prefers the stronger ``Location``-header signal (``high``) over the
        body reflection (``medium``).  Returns ``None`` when the marker does
        not reflect in a security-relevant location.
        """
        # --- 1. Location header reflection (strongest signal). ---
        location = _marker_in_location(headers)
        if location:
            return HostHeaderResult(
                url=base_url,
                payload=payload,
                technique=technique,
                reflected=True,
                severity="high",
                evidence=(
                    f"marker '{MARKER_HOST}' reflected in Location header "
                    f"(status {status_code}): {location}"
                ),
            )

        # --- 2. Body reflection inside an absolute URL (weaker signal). ---
        snippet = _marker_in_body(body)
        if snippet:
            return HostHeaderResult(
                url=base_url,
                payload=payload,
                technique=technique,
                reflected=True,
                severity="medium",
                evidence=(
                    f"marker '{MARKER_HOST}' reflected in response body "
                    f"(status {status_code}): ...{snippet}..."
                ),
            )

        return None
