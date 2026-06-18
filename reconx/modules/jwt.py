"""
JWT (JSON Web Token) Discovery & Weakness Analysis Module for ReconX.

This module fetches a target's base URL, harvests anything that looks like a
JSON Web Token from the response (``Set-Cookie`` values, authentication
headers such as ``Authorization`` / ``X-Auth``, and the response body via a
regex), and then statically analyses each token for common weaknesses
**without ever verifying or forging a signature**.

Checks performed (decode-only, no signature verification):
  1. ``alg:none`` signature-bypass acceptance (header ``alg`` of
     none/None/NONE) — critical.
  2. Missing ``exp`` claim (token never expires) — informational.
  3. Expired token (``exp`` in the past) — low/medium signal.
  4. Presence of sensitive claims (email / role / admin / is_admin / user).
  5. Symmetric ``HS256`` algorithm (candidate for weak-secret brute force or
     RS256->HS256 algorithm-confusion attacks) — informational note.

The decoder is pure-Python (``base64`` from the standard library) and never
attempts to validate signatures; it only base64url-decodes the header and
payload segments to read the ``alg`` and the claims.

⚠️  ETHICAL USE DISCLAIMER:
    This tool is intended for **authorised** security testing, bug-bounty
    engagements with explicit scope, and educational purposes ONLY. You MUST
    have explicit, written permission from the owner of any system before
    scanning it. Unauthorised access to computer systems is illegal under the
    Computer Fraud and Abuse Act (CFAA) and equivalent laws worldwide. The
    authors assume no liability for misuse. Always follow responsible
    disclosure practices.
"""

from __future__ import annotations

import asyncio
import base64
import json
import re
import time
from typing import Any

from reconx.core.logger import get_module_logger
from reconx.core.models import JWTResult, ModuleResult
from reconx.modules.base import ReconModule
from reconx.utils.network import fetch_url

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

#: Matches a 3-segment (or 2-segment-plus-empty) JWT.  The signature segment
#: may legitimately be empty for ``alg:none`` tokens, hence the trailing ``*``.
JWT_REGEX: re.Pattern[str] = re.compile(
    r"eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*"
)

#: Response headers that commonly carry bearer / auth tokens.
AUTH_HEADER_NAMES: set[str] = {
    "authorization",
    "x-auth",
    "x-auth-token",
    "x-access-token",
    "x-amz-security-token",
    "x-jwt",
    "jwt",
    "x-id-token",
    "bearer",
}

#: Claim names that, if present, indicate the token carries identity /
#: privilege information worth flagging.
SENSITIVE_CLAIMS: set[str] = {
    "email",
    "role",
    "roles",
    "admin",
    "is_admin",
    "isadmin",
    "user",
    "username",
}

#: ``alg`` header values that disable signature verification entirely.
NONE_ALGS: set[str] = {"none"}

#: Severity ordering used to compute the worst (max) severity per token.
_SEVERITY_RANK: dict[str, int] = {
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}

#: Store at most this many characters of a token in the result model.
_MAX_TOKEN_STORE: int = 120


# ---------------------------------------------------------------------------
# Pure-python helpers (no I/O — directly unit-testable)
# ---------------------------------------------------------------------------


def _b64url_decode(segment: str) -> bytes:
    """Base64url-decode a JWT segment, fixing missing padding.

    Args:
        segment: A single base64url-encoded JWT segment.

    Returns:
        The decoded raw bytes.

    Raises:
        Exception: Propagated from :func:`base64.urlsafe_b64decode` if the
            segment is not valid base64url even after padding repair.
    """
    padding = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(segment + padding)


def _decode_jwt(token: str) -> tuple[str | None, dict[str, Any]]:
    """Decode a JWT's header and payload WITHOUT verifying its signature.

    Args:
        token: The raw ``header.payload.signature`` JWT string.

    Returns:
        A ``(algorithm, claims)`` tuple.  ``algorithm`` is the header ``alg``
        value (or ``None`` if absent / undecodable) and ``claims`` is the
        decoded payload dict (empty dict if it cannot be parsed).
    """
    parts = token.split(".")
    if len(parts) < 2:
        return None, {}

    algorithm: str | None = None
    claims: dict[str, Any] = {}

    # --- header ---
    try:
        header_obj = json.loads(_b64url_decode(parts[0]).decode("utf-8", "replace"))
        if isinstance(header_obj, dict):
            alg_val = header_obj.get("alg")
            if alg_val is not None:
                algorithm = str(alg_val)
    except Exception:
        algorithm = None

    # --- payload ---
    try:
        payload_obj = json.loads(_b64url_decode(parts[1]).decode("utf-8", "replace"))
        if isinstance(payload_obj, dict):
            claims = payload_obj
    except Exception:
        claims = {}

    return algorithm, claims


def _max_severity(severities: list[str]) -> str:
    """Return the highest-ranked severity from *severities* (default ``info``)."""
    best = "info"
    for sev in severities:
        if _SEVERITY_RANK.get(sev, 0) > _SEVERITY_RANK.get(best, 0):
            best = sev
    return best


def _analyse_token(token: str) -> tuple[str | None, dict[str, Any], list[str], str]:
    """Statically analyse a single JWT for weaknesses.

    Args:
        token: The raw JWT string.

    Returns:
        A ``(algorithm, claims, issues, severity)`` tuple where *issues* is a
        list of human-readable finding strings and *severity* is the worst
        severity among the issues (``info`` if none).
    """
    algorithm, claims = _decode_jwt(token)
    issues: list[str] = []
    severities: list[str] = []

    # 1. alg:none signature bypass (case-insensitive: none/None/NONE).
    if algorithm is not None and algorithm.lower() in NONE_ALGS:
        issues.append("alg:none signature bypass")
        severities.append("critical")

    # 2/3. exp handling.
    if "exp" in claims:
        exp_val = claims.get("exp")
        exp_ts: float | None = None
        try:
            exp_ts = float(exp_val)  # type: ignore[arg-type]
        except (TypeError, ValueError):
            exp_ts = None
        if exp_ts is not None and exp_ts < time.time():
            issues.append("expired token")
            severities.append("low")
    else:
        issues.append("missing exp claim (token does not expire)")
        severities.append("info")

    # 4. Sensitive claims.
    present_sensitive = sorted(
        {str(k) for k in claims.keys() if str(k).lower() in SENSITIVE_CLAIMS}
    )
    if present_sensitive:
        issues.append(
            "sensitive claims present: " + ", ".join(present_sensitive)
        )
        severities.append("info")

    # 5. HS256 symmetric-key note.
    if algorithm is not None and algorithm.upper() == "HS256":
        issues.append(
            "symmetric key — test for weak secret/alg-confusion"
        )
        severities.append("info")

    severity = _max_severity(severities)
    return algorithm, claims, issues, severity


def _parse_set_cookie_tokens(headers: dict[str, str]) -> list[str]:
    """Extract JWT-looking strings from ``Set-Cookie`` response headers.

    Args:
        headers: Response headers mapping (case-insensitive keys tolerated).

    Returns:
        A list of token strings found in cookie values.
    """
    tokens: list[str] = []
    for key, val in headers.items():
        if key.lower() != "set-cookie":
            continue
        # A header may concatenate multiple cookies; scan the whole value.
        for line in str(val).split("\n"):
            for match in JWT_REGEX.findall(line):
                tokens.append(match)
    return tokens


def _parse_header_tokens(headers: dict[str, str]) -> list[str]:
    """Extract JWT-looking strings from auth-related response headers.

    Args:
        headers: Response headers mapping (case-insensitive keys tolerated).

    Returns:
        A list of token strings found in auth headers (``Bearer`` prefix is
        tolerated by the regex search).
    """
    tokens: list[str] = []
    for key, val in headers.items():
        if key.lower() in AUTH_HEADER_NAMES:
            for match in JWT_REGEX.findall(str(val)):
                tokens.append(match)
    return tokens


# ---------------------------------------------------------------------------
# Module
# ---------------------------------------------------------------------------


class JWTAnalyzer(ReconModule):
    """JSON Web Token discovery and weakness analysis.

    Fetches the target's base URL, harvests JWT-looking strings from
    ``Set-Cookie`` values (``source="cookie"``), auth headers such as
    ``Authorization`` / ``X-Auth`` (``source="header"``), and the response
    body (``source="body"``), then statically (decode-only) analyses each
    token for weaknesses.  Results are written to ``context['jwt']``.
    """

    name: str = "jwt"
    description: str = "JSON Web Token discovery and weakness analysis"

    def __init__(self, config: Any) -> None:
        super().__init__(config)
        self.logger = get_module_logger(self.name)

    # -- public API ----------------------------------------------------------

    async def run(
        self,
        target: str,
        context: dict[str, Any] | None = None,
    ) -> ModuleResult:
        """Execute JWT discovery and analysis against *target*.

        Args:
            target: The base target (URL or bare host).  Normalised to an
                ``http(s)`` URL for fetching.
            context: Shared pipeline context.  On success the findings are
                written to ``context['jwt']``.

        Returns:
            A :class:`ModuleResult` with the collected :class:`JWTResult`
            findings, or a ``status="error"`` result on unexpected failure.
        """
        start = self.now()
        context = context if context is not None else {}
        results: list[JWTResult] = []

        try:
            url = self._normalize_url(target)

            opts = getattr(self.config, "module_options", {}).get(self.name, {})
            extra_paths = opts.get("paths", []) if isinstance(opts, dict) else []

            urls: list[str] = [url]
            for path in extra_paths:
                try:
                    if isinstance(path, str) and path:
                        urls.append(url.rstrip("/") + "/" + path.lstrip("/"))
                except Exception:  # noqa: BLE001
                    continue

            self.logger.info("JWT analysis starting — %d URL(s) to fetch", len(urls))

            semaphore = asyncio.Semaphore(self.max_concurrency)
            tasks = [self._scan_url(u, semaphore) for u in urls]
            raw_results = await asyncio.gather(*tasks, return_exceptions=True)

            seen_tokens: set[str] = set()
            for item in raw_results:
                if isinstance(item, BaseException):
                    self.logger.warning("JWT task raised: %s", item)
                    continue
                if not isinstance(item, list):
                    continue
                for finding in item:
                    # De-dup per token (full token used as key).
                    key = getattr(finding, "_full_token", finding.token)
                    if key in seen_tokens:
                        continue
                    seen_tokens.add(key)
                    results.append(finding)

            context[self.name] = results
            self.logger.info(
                "JWT analysis finished — %d token(s) analysed", len(results)
            )
            return self.make_result(results, start)

        except Exception as exc:  # noqa: BLE001
            self.logger.error("JWT analysis failed: %s", exc, exc_info=True)
            return self.make_result(
                results, start, status="error", error=str(exc)
            )

    # -- private helpers -----------------------------------------------------

    @staticmethod
    def _normalize_url(target: str) -> str:
        """Normalise *target* into an ``http(s)`` URL for fetching."""
        t = (target or "").strip()
        if t.startswith("http://") or t.startswith("https://"):
            return t
        return "https://" + t

    async def _scan_url(
        self,
        url: str,
        semaphore: asyncio.Semaphore,
    ) -> list[JWTResult]:
        """Fetch *url* and analyse any JWTs in its headers/cookies/body."""
        async with semaphore:
            try:
                status, body, headers = await fetch_url(
                    url,
                    method="GET",
                    headers={},
                    timeout=int(self.timeout),
                    follow_redirects=True,
                    verify_ssl=False,
                )
            except Exception as exc:  # noqa: BLE001
                self.logger.warning("Failed to fetch %s: %s", url, exc)
                return []

        if status == 0:
            return []

        headers = headers or {}
        body = body or ""

        # Collect (source, token) pairs.
        candidates: list[tuple[str, str]] = []
        for tok in _parse_set_cookie_tokens(headers):
            candidates.append(("cookie", tok))
        for tok in _parse_header_tokens(headers):
            candidates.append(("header", tok))
        for tok in JWT_REGEX.findall(body):
            candidates.append(("body", tok))

        findings: list[JWTResult] = []
        local_seen: set[str] = set()
        for source, token in candidates:
            if token in local_seen:
                continue
            local_seen.add(token)

            algorithm, claims, issues, severity = _analyse_token(token)

            # Content-validate: ignore strings that don't decode to a JWT-shaped
            # header+payload at all (avoids flagging random eyJ... noise).
            if algorithm is None and not claims:
                continue

            stored_token = (
                token if len(token) <= _MAX_TOKEN_STORE
                else token[:_MAX_TOKEN_STORE] + "...(truncated)"
            )

            result = JWTResult(
                url=url,
                source=source,
                token=stored_token,
                algorithm=algorithm,
                claims=claims,
                issues=issues,
                severity=severity,
            )
            # Stash the full token (extra="allow") so global de-dup keys on the
            # untruncated value rather than the truncated display string.
            result._full_token = token  # type: ignore[attr-defined]
            findings.append(result)

        return findings
