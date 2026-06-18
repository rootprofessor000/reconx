"""
CMS Fingerprinting and Version Detection Module for ReconX.

This module identifies the Content Management System (CMS) powering a target
web application and, where possible, its version.  Detection combines several
independent signal types and is corroborated by probing well-known CMS paths
to keep the false-positive rate low.

Signal types analysed:
  1. ``<meta name="generator">`` tags — the highest-weight signal, often
     carrying the exact CMS name *and* version (e.g. "WordPress 6.4.2").
  2. HTML body markers — characteristic asset paths and strings (e.g.
     "wp-content", "Joomla!", "Drupal.settings", "cdn.shopify").
  3. HTTP response headers — ``X-Powered-By``, ``X-Generator``, vendor-
     specific headers (``X-Shopify-Stage``, ``X-Wix-*``), and ``Set-Cookie``
     session-cookie naming conventions.

Once a candidate CMS is identified, a small set of known confirmation paths
is probed.  Paths returning HTTP 200 are recorded in ``detected_paths`` and
raise the confidence score.  Notable exposures (REST user enumeration, an
exposed readme, etc.) are recorded in ``interesting_findings``.

DISCLAIMER — ETHICAL USE ONLY
------------------------------
This tool is designed exclusively for **authorised** security assessments.
Scanning targets without explicit, written permission from the asset owner
is illegal in most jurisdictions.  The authors accept no liability for
misuse.  Always obtain proper authorisation before running any scan.
"""

from __future__ import annotations

import asyncio
import json
import re
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urljoin

from reconx.core.logger import get_module_logger
from reconx.core.models import CMSResult, ModuleResult
from reconx.modules.base import ReconModule
from reconx.utils.network import fetch_url

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

#: Extract the content of a ``<meta name="generator" content="...">`` tag.
_GENERATOR_META_RE: re.Pattern[str] = re.compile(
    r"""<meta[^>]*name\s*=\s*["']generator["'][^>]*content\s*=\s*["']([^"']+)["']""",
    re.IGNORECASE,
)
#: Same as above but with the attribute order reversed (content before name).
_GENERATOR_META_REV_RE: re.Pattern[str] = re.compile(
    r"""<meta[^>]*content\s*=\s*["']([^"']+)["'][^>]*name\s*=\s*["']generator["']""",
    re.IGNORECASE,
)

#: A generic "Name X.Y(.Z)" version splitter applied to generator strings.
_VERSION_RE: re.Pattern[str] = re.compile(r"(\d+\.\d+(?:\.\d+)*)")

#: readme.html style version disclosure, e.g. "Version 6.4.2".
_README_VERSION_RE: re.Pattern[str] = re.compile(
    r"Version\s+(\d+\.\d+(?:\.\d+)*)", re.IGNORECASE
)

#: Drupal SESS cookie pattern (SESS followed by a hex hash).
_DRUPAL_COOKIE_RE: re.Pattern[str] = re.compile(r"\bSESS[0-9a-f]{16,}\b", re.IGNORECASE)

#: Per-CMS body markers.  Each (substring, label) contributes one body signal.
_BODY_MARKERS: dict[str, list[str]] = {
    "WordPress": ["wp-content", "wp-includes"],
    "Joomla": ["/media/jui/", "com_content", "Joomla!"],
    "Drupal": ["Drupal.settings", "sites/all/", "/sites/default/"],
    "Magento": ["Mage.", "/skin/frontend/", "Magento"],
    "Shopify": ["cdn.shopify"],
    "Wix": ["static.parastorage"],
}

#: Confirmation paths probed per CMS (only a few; collected into detected_paths).
_CONFIRM_PATHS: dict[str, list[str]] = {
    "WordPress": ["/wp-login.php", "/wp-json/", "/readme.html", "/wp-content/"],
    "Joomla": ["/administrator/", "/language/en-GB/en-GB.xml"],
    "Drupal": ["/user/login", "/CHANGELOG.txt", "/core/CHANGELOG.txt"],
}

#: CMS names that map a generator-string prefix to the canonical CMS name.
_GENERATOR_NAME_MAP: dict[str, str] = {
    "wordpress": "WordPress",
    "joomla": "Joomla",
    "drupal": "Drupal",
    "magento": "Magento",
    "shopify": "Shopify",
    "wix": "Wix",
}


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _normalize_target(target: str) -> str:
    """Return *target* as a base URL with an explicit scheme."""
    if target.startswith(("http://", "https://")):
        return target
    return "https://" + target


def _get_header(headers: dict[str, str], name: str) -> str:
    """Case-insensitive header lookup returning ``""`` when absent."""
    name_low = name.lower()
    for key, val in headers.items():
        if key.lower() == name_low:
            return val or ""
    return ""


def _parse_generator(body: str) -> tuple[str | None, str | None]:
    """Parse the generator meta tag.

    Returns a ``(cms_name, version)`` tuple.  Either element may be ``None``
    if it could not be determined.
    """
    match = _GENERATOR_META_RE.search(body) or _GENERATOR_META_REV_RE.search(body)
    if not match:
        return None, None
    content = match.group(1).strip()
    content_low = content.lower()

    cms_name: str | None = None
    for needle, canonical in _GENERATOR_NAME_MAP.items():
        if needle in content_low:
            cms_name = canonical
            break

    version_match = _VERSION_RE.search(content)
    version = version_match.group(1) if version_match else None
    return cms_name, version


# ---------------------------------------------------------------------------
# Module
# ---------------------------------------------------------------------------


class CMSScanner(ReconModule):
    """CMS fingerprinting and version detection.

    Fetches the target base URL once, classifies the CMS from generator
    meta tags, body markers and HTTP headers, then probes a handful of
    known paths to confirm the detection and surface notable exposures.

    Writes its results into ``context['cms']``.
    """

    name: str = "cms"
    description: str = "CMS fingerprinting and version detection"

    def __init__(self, config: Any) -> None:
        super().__init__(config)
        self.logger = get_module_logger(self.name)

    # -- public API ----------------------------------------------------------

    async def run(
        self,
        target: str,
        context: dict[str, Any] | None = None,
    ) -> ModuleResult:
        """Execute CMS fingerprinting against *target*.

        Parameters
        ----------
        target:
            Target domain or URL (e.g. ``example.com`` or
            ``https://example.com``).
        context:
            Shared context dict.  Results are written back to
            ``context['cms']``.

        Returns
        -------
        ModuleResult
            Aggregated CMS fingerprint results (one entry per detected CMS,
            usually a single entry).
        """
        start_time = self.now()
        context = context if context is not None else {}
        results: list[CMSResult] = []

        # Per-module options (defensive; opts may be empty).
        opts = getattr(self.config, "module_options", {}).get(self.name, {})
        probe_paths: bool = bool(opts.get("probe_paths", True))

        base_url = _normalize_target(target)

        try:
            self.logger.info("CMS fingerprint starting for %s", base_url)

            # --- Fetch the base page once -------------------------------------
            try:
                status, body, headers = await fetch_url(
                    base_url, timeout=int(self.timeout)
                )
            except Exception as exc:  # noqa: BLE001
                self.logger.error("Failed to fetch base URL %s: %s", base_url, exc)
                return self.make_result(
                    [], start_time, status="error", error=str(exc)
                )

            if status == 0 or not body:
                self.logger.info("No usable response body from %s", base_url)
                context[self.name] = results
                return self.make_result(results, start_time)

            # --- Identify the CMS from passive signals ------------------------
            detection = self._detect(body, headers)

            if detection is None:
                self.logger.info("No CMS detected for %s", base_url)
                context[self.name] = results
                return self.make_result(results, start_time)

            cms_name = detection["cms"]
            evidence_parts: list[str] = detection["evidence"]
            version: str | None = detection["version"]
            signal_count: int = detection["signal_count"]
            generator_hit: bool = detection["generator_hit"]

            # --- Confirm via known paths --------------------------------------
            detected_paths: list[str] = []
            interesting: list[str] = []
            if probe_paths and cms_name in _CONFIRM_PATHS:
                detected_paths, extra_findings, path_version = await self._confirm_paths(
                    base_url, cms_name
                )
                interesting.extend(extra_findings)
                if not version and path_version:
                    version = path_version

            # --- Compute confidence -------------------------------------------
            confidence = self._confidence(
                generator_hit=generator_hit,
                signal_count=signal_count,
                confirmed_paths=len(detected_paths),
            )

            results.append(
                CMSResult(
                    url=base_url,
                    cms=cms_name,
                    version=version,
                    confidence=confidence,
                    evidence="; ".join(evidence_parts),
                    detected_paths=detected_paths,
                    interesting_findings=interesting,
                )
            )

            context[self.name] = results
            self.logger.info(
                "CMS fingerprint finished — detected %s%s (confidence %.2f)",
                cms_name,
                f" {version}" if version else "",
                confidence,
            )
            return self.make_result(results, start_time)

        except Exception as exc:  # noqa: BLE001
            self.logger.error("CMS fingerprint failed: %s", exc, exc_info=True)
            return self.make_result([], start_time, status="error", error=str(exc))

    # -- private helpers -----------------------------------------------------

    def _detect(
        self, body: str, headers: dict[str, str]
    ) -> dict[str, Any] | None:
        """Classify the CMS from a fetched page.

        Returns ``None`` if no CMS could be identified, otherwise a dict with
        keys: ``cms``, ``version``, ``evidence`` (list of strings),
        ``signal_count`` (int) and ``generator_hit`` (bool).
        """
        evidence: list[str] = []
        signal_count = 0
        generator_hit = False
        version: str | None = None
        cms_name: str | None = None

        # --- Highest-weight signal: generator meta tag --------------------
        gen_cms, gen_version = _parse_generator(body)
        if gen_cms:
            cms_name = gen_cms
            generator_hit = True
            signal_count += 1
            version = gen_version
            ver_str = f" {gen_version}" if gen_version else ""
            evidence.append(f"meta generator: {gen_cms}{ver_str}")

        # --- Body markers --------------------------------------------------
        body_hits: dict[str, list[str]] = {}
        for candidate, markers in _BODY_MARKERS.items():
            matched = [m for m in markers if m in body]
            if matched:
                body_hits[candidate] = matched

        # --- Header signals ------------------------------------------------
        header_hits: dict[str, list[str]] = {}

        def _add_header_hit(candidate: str, note: str) -> None:
            header_hits.setdefault(candidate, []).append(note)

        x_powered = _get_header(headers, "X-Powered-By")
        x_generator = _get_header(headers, "X-Generator")
        set_cookie = _get_header(headers, "Set-Cookie")

        powered_low = x_powered.lower()
        for needle, canonical in _GENERATOR_NAME_MAP.items():
            if needle in powered_low:
                _add_header_hit(canonical, f"X-Powered-By: {x_powered}")

        if "drupal" in x_generator.lower():
            _add_header_hit("Drupal", f"X-Generator: {x_generator}")
        else:
            gen_low = x_generator.lower()
            for needle, canonical in _GENERATOR_NAME_MAP.items():
                if needle in gen_low:
                    _add_header_hit(canonical, f"X-Generator: {x_generator}")

        if _get_header(headers, "X-Shopify-Stage"):
            _add_header_hit("Shopify", "X-Shopify-Stage header present")
        # Wix uses several X-Wix-* headers.
        for key in headers:
            if key.lower().startswith("x-wix"):
                _add_header_hit("Wix", f"{key} header present")
                break

        # Set-Cookie naming conventions.
        if set_cookie:
            sc_low = set_cookie.lower()
            if "wordpress_" in sc_low or "wp-settings" in sc_low:
                _add_header_hit("WordPress", "session cookie (wordpress_/wp-settings)")
            if _DRUPAL_COOKIE_RE.search(set_cookie):
                _add_header_hit("Drupal", "SESS<hex> session cookie")

        # --- Resolve the winning candidate --------------------------------
        # Generator wins outright; otherwise pick the candidate with the most
        # combined body + header signals.
        if cms_name is None:
            scores: dict[str, int] = {}
            for candidate, hits in body_hits.items():
                scores[candidate] = scores.get(candidate, 0) + len(hits)
            for candidate, hits in header_hits.items():
                scores[candidate] = scores.get(candidate, 0) + len(hits)
            if not scores:
                return None
            cms_name = max(scores, key=lambda k: scores[k])

        # Collect evidence + signal count for the chosen CMS.
        for marker in body_hits.get(cms_name, []):
            signal_count += 1
            evidence.append(f"body marker: {marker}")
        for note in header_hits.get(cms_name, []):
            signal_count += 1
            evidence.append(f"header: {note}")

        if signal_count == 0:
            return None

        return {
            "cms": cms_name,
            "version": version,
            "evidence": evidence,
            "signal_count": signal_count,
            "generator_hit": generator_hit,
        }

    async def _confirm_paths(
        self, base_url: str, cms_name: str
    ) -> tuple[list[str], list[str], str | None]:
        """Probe known CMS paths concurrently.

        Returns ``(detected_paths, interesting_findings, version)`` where
        *detected_paths* are paths that returned HTTP 200, *interesting_findings*
        notes notable exposures, and *version* is any version extracted from a
        confirmation response (readme/changelog).
        """
        paths = list(_CONFIRM_PATHS.get(cms_name, []))
        # WordPress: also probe the REST users endpoint for enumeration.
        extra_probe = "/wp-json/wp/v2/users" if cms_name == "WordPress" else None
        if extra_probe:
            paths.append(extra_probe)

        semaphore = asyncio.Semaphore(self.max_concurrency)

        async def _probe(path: str) -> tuple[str, int, str, dict[str, str]]:
            async with semaphore:
                url = urljoin(base_url + "/", path.lstrip("/"))
                try:
                    status, body, headers = await fetch_url(
                        url, timeout=int(self.timeout)
                    )
                except Exception as exc:  # noqa: BLE001
                    self.logger.debug("Probe failed for %s: %s", url, exc)
                    return path, 0, "", {}
                return path, status, body, headers

        raw = await asyncio.gather(
            *(_probe(p) for p in paths), return_exceptions=True
        )

        detected: list[str] = []
        interesting: list[str] = []
        version: str | None = None

        for item in raw:
            if isinstance(item, BaseException):
                self.logger.debug("Probe task raised: %s", item)
                continue
            path, status, body, _headers = item
            if status != 200:
                continue

            if path != extra_probe:
                detected.append(path)

            # --- Notable exposures / version extraction ---
            if path == "/readme.html":
                interesting.append("Readme exposed (version disclosure)")
                m = _README_VERSION_RE.search(body or "")
                if m and not version:
                    version = m.group(1)
            elif path in ("/CHANGELOG.txt", "/core/CHANGELOG.txt"):
                m = _VERSION_RE.search((body or "").splitlines()[0] if body else "")
                if not m:
                    m = _VERSION_RE.search(body or "")
                if m and not version:
                    version = m.group(1)
            elif path == extra_probe:
                # User enumeration via REST API — must be a JSON list.
                if self._is_json_user_list(body):
                    interesting.append("User enumeration via REST API")

        return detected, interesting, version

    @staticmethod
    def _is_json_user_list(body: str) -> bool:
        """Return True if *body* parses to a non-empty JSON list (user list)."""
        if not body:
            return False
        try:
            data = json.loads(body)
        except (ValueError, TypeError):
            return False
        return isinstance(data, list) and len(data) > 0

    @staticmethod
    def _confidence(
        *, generator_hit: bool, signal_count: int, confirmed_paths: int
    ) -> float:
        """Compute a 0.0-1.0 confidence score from corroborating signals.

        Heuristics (per task spec):
          * generator meta alone ~0.9
          * a single body/header marker ~0.5
          * body marker + at least one confirmed path ~0.85
        """
        score = 0.0
        if generator_hit:
            score = 0.9
        elif signal_count >= 2:
            score = 0.7
        elif signal_count == 1:
            score = 0.5

        if confirmed_paths >= 1 and not generator_hit:
            # A single marker confirmed by a known path is strong corroboration.
            score = max(score, 0.85)
            # Each additional confirmed path nudges confidence further.
            score = min(0.97, score + 0.02 * (confirmed_paths - 1))
        elif confirmed_paths >= 1 and generator_hit:
            score = min(0.99, score + 0.03 * confirmed_paths)

        return round(min(score, 1.0), 2)
