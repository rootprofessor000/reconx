"""
Web Application Firewall (WAF) Detection Module for ReconX.

This module fingerprints the presence and identity of a web application
firewall in front of a target.  It works by sending two requests:

  1. A clean BASELINE ``GET`` to the normalised base URL.
  2. A noisy MALICIOUS probe — the same URL decorated with a deliberately
     suspicious query string (XSS / path-traversal / SQLi style markers)
     and an attacker-flavoured ``User-Agent`` header.

The two responses are then matched against a signature database covering
HTTP headers (case-insensitive), ``Set-Cookie`` values, the ``Server``
banner, response body text, and HTTP status codes.  Detections are
de-duplicated per distinct WAF product, and a generic fallback flags the
case where the malicious probe is blocked while the baseline is not.

DISCLAIMER — ETHICAL USE ONLY
------------------------------
This tool is designed exclusively for **authorised** security assessments.
Probing targets without explicit, written permission from the asset owner
is illegal in most jurisdictions.  The authors accept no liability for
misuse.  Always obtain proper authorisation before running any scan.
"""

from __future__ import annotations

import asyncio
import re
from datetime import datetime, timezone
from typing import Any

from reconx.core.logger import get_module_logger
from reconx.core.models import ModuleResult, WAFResult
from reconx.modules.base import ReconModule
from reconx.utils.network import fetch_url

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

#: Noisy query string carrying XSS / path-traversal / SQLi markers.
MALICIOUS_QUERY: str = (
    "?a=<script>alert(1)</script>"
    "&b=../../../../etc/passwd"
    "&c=1' OR '1'='1"
)

#: Suspicious User-Agent used to nudge a WAF into revealing itself.
MALICIOUS_USER_AGENT: str = (
    "() { :; }; /bin/bash -c 'sqlmap/1.0 (nikto;acunetix;<script>)'"
)

#: Status codes commonly returned by a WAF when it blocks a request.
BLOCKING_STATUSES: frozenset[int] = frozenset({403, 406, 429, 501, 503})

#: Regex matching F5 BIG-IP style cookies (e.g. ``TS01abcdef``).
_F5_COOKIE_RE: re.Pattern[str] = re.compile(r"\bTS[0-9a-f]{6,}", re.IGNORECASE)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _lower_headers(headers: dict[str, str]) -> dict[str, str]:
    """Return a copy of *headers* with lower-cased keys for case-insensitive
    lookups.  When duplicate keys collide their values are joined so that no
    signal is lost."""
    out: dict[str, str] = {}
    for key, val in (headers or {}).items():
        lk = key.lower()
        if lk in out:
            out[lk] = f"{out[lk]}\n{val}"
        else:
            out[lk] = val or ""
    return out


def _cookie_blob(lower_headers: dict[str, str]) -> str:
    """Return the concatenated ``Set-Cookie`` value(s) (already lower-keyed)."""
    return lower_headers.get("set-cookie", "")


class _Response:
    """Lightweight container bundling a single probe's parsed signals."""

    def __init__(
        self,
        label: str,
        status: int,
        body: str,
        headers: dict[str, str],
    ) -> None:
        self.label = label  # "baseline" | "payload"
        self.status = status
        self.body = body or ""
        self.body_lc = self.body.lower()
        self.headers = _lower_headers(headers)
        self.server = self.headers.get("server", "")
        self.server_lc = self.server.lower()
        self.cookies = _cookie_blob(self.headers)
        self.cookies_lc = self.cookies.lower()

    @property
    def ok(self) -> bool:
        """Whether the probe actually returned a usable response."""
        return self.status != 0


# ---------------------------------------------------------------------------
# Signature database
# ---------------------------------------------------------------------------
#
# Each entry maps a WAF product to its vendor and an ordered list of checks.
# A check is a tuple ``(kind, value)`` where *kind* is one of:
#   "header"  — header name must be present
#   "cookie"  — regex/substring match against Set-Cookie
#   "server"  — substring match against the Server banner
#   "body"    — substring match against the response body
# Header and cookie matches are treated as high-confidence; server/body
# matches are medium-confidence.


_SIGNATURE_DB: list[dict[str, Any]] = [
    {
        "waf_name": "Cloudflare",
        "manufacturer": "Cloudflare Inc.",
        "checks": [
            ("header", "cf-ray"),
            ("server", "cloudflare"),
            ("cookie", "__cfduid"),
            ("cookie", "cf_clearance"),
            ("body", "Attention Required! | Cloudflare"),
        ],
    },
    {
        "waf_name": "Akamai",
        "manufacturer": "Akamai",
        "checks": [
            ("server", "akamaighost"),
            ("header", "x-akamai-transformed"),
            ("cookie", "akamai"),
        ],
    },
    {
        "waf_name": "AWS WAF",
        "manufacturer": "Amazon",
        "checks": [
            ("header", "x-amzn-requestid"),
            ("header", "x-amz-cf-id"),
        ],
    },
    {
        "waf_name": "Imperva Incapsula",
        "manufacturer": "Imperva",
        "checks": [
            ("header", "x-iinfo"),
            ("cookie", "incap_ses"),
            ("cookie", "visid_incap"),
            ("body", "Incapsula incident"),
        ],
    },
    {
        "waf_name": "F5 BIG-IP ASM",
        "manufacturer": "F5",
        "checks": [
            ("cookie_re", _F5_COOKIE_RE),
            ("header", "x-wa-info"),
            ("body", "The requested URL was rejected"),
        ],
    },
    {
        "waf_name": "Sucuri CloudProxy",
        "manufacturer": "Sucuri",
        "checks": [
            ("server", "sucuri"),
            ("header", "x-sucuri-id"),
            ("header", "x-sucuri-cache"),
        ],
    },
    {
        "waf_name": "ModSecurity",
        "manufacturer": "SpiderLabs",
        "checks": [
            ("server", "mod_security"),
            ("server", "noyb"),
            ("body", "Mod_Security"),
            ("body", "This error was generated by Mod_Security"),
        ],
    },
    {
        "waf_name": "Barracuda",
        "manufacturer": "Barracuda",
        "checks": [
            ("cookie", "barra_counter_session"),
        ],
    },
    {
        "waf_name": "Wallarm",
        "manufacturer": "Wallarm",
        "checks": [
            ("server", "wallarm"),
        ],
    },
    {
        "waf_name": "DenyAll",
        "manufacturer": "DenyAll",
        "checks": [
            ("header", "denyall"),
            ("body", "denyall"),
        ],
    },
]


# ---------------------------------------------------------------------------
# Module
# ---------------------------------------------------------------------------


class WAFScanner(ReconModule):
    """Web application firewall (WAF) detection module.

    Sends a baseline request followed by a deliberately malicious probe and
    matches both responses against a signature database to fingerprint any
    WAF sitting in front of the target.  Results are written into
    ``context['waf']``.
    """

    name: str = "waf"
    description: str = "Web application firewall (WAF) detection"

    def __init__(self, config: Any) -> None:
        super().__init__(config)
        self.logger = get_module_logger(self.name)

    # -- public API ----------------------------------------------------------

    async def run(
        self,
        target: str,
        context: dict[str, Any] | None = None,
    ) -> ModuleResult:
        """Execute WAF detection against *target*.

        Parameters
        ----------
        target:
            Domain or URL to probe (e.g. ``example.com`` or
            ``https://example.com``).
        context:
            Shared pipeline context.  Results are written to
            ``context['waf']``.

        Returns
        -------
        ModuleResult
            Detected WAF findings (one per distinct product).
        """
        start_time = self.now()
        context = context if context is not None else {}
        results: list[WAFResult] = []

        try:
            base_url = self._normalise_target(target)

            # Read optional per-module config defensively.
            opts = getattr(self.config, "module_options", {}).get(self.name, {})
            malicious_query = str(opts.get("malicious_query", MALICIOUS_QUERY))
            malicious_ua = str(opts.get("malicious_user_agent", MALICIOUS_USER_AGENT))

            payload_url = base_url + malicious_query

            self.logger.info("WAF scan starting for %s", base_url)

            semaphore = asyncio.Semaphore(self.max_concurrency)
            tasks = [
                self._probe("baseline", base_url, semaphore, headers=None),
                self._probe("payload", payload_url, semaphore,
                            headers={"User-Agent": malicious_ua}),
            ]
            probes = await asyncio.gather(*tasks, return_exceptions=True)

            baseline: _Response | None = None
            payload: _Response | None = None
            for item in probes:
                if isinstance(item, BaseException):
                    self.logger.warning("WAF probe raised: %s", item)
                    continue
                if item is None:
                    continue
                if item.label == "baseline":
                    baseline = item
                elif item.label == "payload":
                    payload = item

            results = self._analyse(base_url, baseline, payload)

            context[self.name] = results
            self.logger.info(
                "WAF scan finished — %d WAF(s) detected", len(results)
            )
            return self.make_result(results, start_time)

        except Exception as exc:  # noqa: BLE001
            self.logger.error("WAF scan failed: %s", exc, exc_info=True)
            return self.make_result(
                [], start_time, status="error", error=str(exc)
            )

    # -- private helpers -----------------------------------------------------

    @staticmethod
    def _normalise_target(target: str) -> str:
        """Normalise *target* to a base URL.

        If it already carries an ``http://`` / ``https://`` scheme it is used
        as-is; otherwise ``https://`` is prepended.
        """
        t = (target or "").strip()
        if t.startswith("http://") or t.startswith("https://"):
            return t
        return "https://" + t

    async def _probe(
        self,
        label: str,
        url: str,
        semaphore: asyncio.Semaphore,
        headers: dict[str, str] | None,
    ) -> _Response | None:
        """Fetch a single probe URL and wrap it in a :class:`_Response`."""
        async with semaphore:
            self.logger.debug("WAF %s probe: %s", label, url)
            try:
                status, body, resp_headers = await fetch_url(
                    url,
                    method="GET",
                    headers=headers,
                    timeout=int(self.timeout),
                )
            except Exception as exc:  # noqa: BLE001
                self.logger.warning("WAF %s probe failed for %s: %s", label, url, exc)
                return None
            return _Response(label, status, body, resp_headers or {})

    def _analyse(
        self,
        url: str,
        baseline: _Response | None,
        payload: _Response | None,
    ) -> list[WAFResult]:
        """Run the signature DB against both responses and build results."""
        results: list[WAFResult] = []
        detected_names: set[str] = set()

        # Order matters: prefer the response that yields a higher-confidence
        # match.  We iterate over both, but only keep one result per WAF name.
        responses = [r for r in (baseline, payload) if r is not None and r.ok]

        for sig in _SIGNATURE_DB:
            name = sig["waf_name"]
            if name in detected_names:
                continue

            best: tuple[str, str, str] | None = None  # (confidence, evidence, trigger)
            for resp in responses:
                match = self._match_signature(sig, resp)
                if match is None:
                    continue
                confidence, evidence = match
                # Promote to high-confidence match if we find one.
                if best is None or (confidence == "high" and best[0] != "high"):
                    best = (confidence, evidence, resp.label)
                    if confidence == "high":
                        break

            if best is not None:
                confidence, evidence, trigger = best
                detected_names.add(name)
                results.append(
                    WAFResult(
                        url=url,
                        waf_name=name,
                        manufacturer=sig["manufacturer"],
                        detected=True,
                        confidence=confidence,
                        evidence=evidence,
                        trigger=trigger,
                    )
                )

        # Generic fallback — only when nothing named matched.
        if not results:
            generic = self._generic_fallback(url, baseline, payload)
            if generic is not None:
                results.append(generic)

        return results

    @staticmethod
    def _match_signature(
        sig: dict[str, Any], resp: _Response
    ) -> tuple[str, str] | None:
        """Match a single signature against one response.

        Returns ``(confidence, evidence)`` on a match, else ``None``.
        Header and cookie matches are high-confidence; server-banner and
        body matches are medium-confidence.
        """
        for kind, value in sig["checks"]:
            if kind == "header":
                if value.lower() in resp.headers:
                    return "high", f"header '{value}' present"
                # Some signature values are intended to also catch a banner-like
                # header value (e.g. 'denyall'); check raw header values too.
                if any(value.lower() in v.lower() for v in resp.headers.values()):
                    return "high", f"header value contains '{value}'"
            elif kind == "cookie":
                if value.lower() in resp.cookies_lc:
                    return "high", f"Set-Cookie contains '{value}'"
            elif kind == "cookie_re":
                if value.search(resp.cookies):
                    return "high", f"Set-Cookie matches {value.pattern}"
            elif kind == "server":
                if value.lower() in resp.server_lc:
                    return "medium", f"Server banner contains '{value}'"
            elif kind == "body":
                if value.lower() in resp.body_lc:
                    return "medium", f"body contains '{value}'"
        return None

    @staticmethod
    def _generic_fallback(
        url: str,
        baseline: _Response | None,
        payload: _Response | None,
    ) -> WAFResult | None:
        """Flag a generic/unknown WAF when the malicious probe is blocked but
        the baseline is not."""
        if payload is None or not payload.ok:
            return None
        if payload.status not in BLOCKING_STATUSES:
            return None

        baseline_status = baseline.status if (baseline is not None and baseline.ok) else None
        if baseline_status is not None and baseline_status in BLOCKING_STATUSES:
            # Baseline was already blocked — not a payload-triggered signal.
            return None

        baseline_repr = baseline_status if baseline_status is not None else "no response"
        evidence = (
            f"malicious probe returned blocking status {payload.status} "
            f"while baseline returned {baseline_repr}"
        )
        return WAFResult(
            url=url,
            waf_name="Generic/Unknown WAF",
            manufacturer="",
            detected=True,
            confidence="low",
            evidence=evidence,
            trigger="payload",
        )
