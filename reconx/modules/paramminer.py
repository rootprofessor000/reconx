"""
Hidden / Unlinked HTTP Parameter Discovery Module for ReconX (paramminer).

This module discovers server-side HTTP parameters that are *not* linked from
the page itself ("hidden" or "unlinked" parameters) by probing a built-in
wordlist of common parameter names. Each candidate is assigned a unique
"canary" value; a parameter is flagged when injecting it changes the server's
behaviour relative to a baseline request — specifically when:

  * the canary value is *reflected* in the response but did NOT appear in the
    baseline response  -> evidence="reflected", OR
  * the response body length changes beyond a configurable threshold relative
    to the baseline                                    -> evidence="length-change", OR
  * the response status code changes vs. the baseline  -> evidence="status-change".

Candidates are first triaged in small batches (several params per request) to
keep the probe count low, then every candidate hit is CONFIRMED with an
isolated single-parameter request to suppress false positives caused by
caching, rate-limiting, or noisy dynamic pages.

⚠️  ETHICAL USE DISCLAIMER:
    This tool is intended for AUTHORISED security testing and educational
    purposes ONLY. You MUST have explicit, written permission from the owner
    of any system before scanning it. Unauthorised access to or testing of
    computer systems is illegal under the Computer Fraud and Abuse Act (CFAA)
    and equivalent laws worldwide. The authors accept no liability for misuse.
    Always obtain proper authorisation and follow responsible disclosure.
"""

from __future__ import annotations

import asyncio
import random
import string
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from reconx.core.logger import get_module_logger
from reconx.core.models import ModuleResult, ParamResult
from reconx.modules.base import ReconModule
from reconx.utils.network import fetch_url

# ---------------------------------------------------------------------------
# Built-in wordlist of common / hidden HTTP parameter names (~120 entries).
# ---------------------------------------------------------------------------
DEFAULT_PARAM_WORDLIST: list[str] = [
    "id", "page", "search", "q", "query", "debug", "test", "admin", "token",
    "key", "api_key", "apikey", "callback", "jsonp", "redirect", "redirect_uri",
    "redirect_url", "url", "uri", "file", "filename", "path", "dir", "folder",
    "user", "userid", "user_id", "username", "uname", "email", "mail", "name",
    "lang", "language", "locale", "format", "output", "fmt", "sort", "order",
    "orderby", "dir_order", "limit", "offset", "count", "size", "per_page",
    "view", "action", "act", "do", "op", "cmd", "command", "func", "function",
    "method", "type", "category", "cat", "mode", "ref", "referer", "referrer",
    "source", "src", "from", "to", "next", "prev", "return", "returnurl",
    "return_url", "continue", "dest", "destination", "goto", "target",
    "utm_source", "utm_medium", "utm_campaign", "utm_term", "utm_content",
    "code", "state", "scope", "client_id", "session", "sessionid", "session_id",
    "sid", "auth", "authorization", "access_token", "refresh_token", "secret",
    "password", "passwd", "pwd", "pass", "hash", "sig", "signature", "nonce",
    "ts", "timestamp", "time", "date", "year", "month", "day", "version", "v",
    "ver", "build", "env", "environment", "stage", "preview", "draft",
    "include", "inc", "module", "plugin", "theme", "template", "tpl", "show",
    "hidden", "enable", "disable", "flag", "feature", "toggle", "filter",
    "tag", "tags", "status", "step", "tab", "section", "data", "json", "xml",
    "raw", "verbose", "trace", "log", "level",
]

# A short, well-known set used to seed batch triage when no overrides apply.
_DEFAULT_MAX_CANDIDATES: int = 120
_DEFAULT_BATCH_SIZE: int = 8
_DEFAULT_MAX_CONFIRMATIONS: int = 25
# Body-length delta (in bytes) beyond which a change is considered meaningful.
_DEFAULT_LENGTH_THRESHOLD: int = 64
# Canary token length / alphabet (alnum so it survives most encoders).
_CANARY_LEN: int = 10
_CANARY_ALPHABET: str = string.ascii_lowercase + string.digits


class _Baseline:
    """Captured baseline state for the target URL."""

    __slots__ = ("status_code", "length", "body", "ok")

    def __init__(self, status_code: int, length: int, body: str, ok: bool) -> None:
        self.status_code = status_code
        self.length = length
        self.body = body
        self.ok = ok


class ParamMiner(ReconModule):
    """Hidden / unlinked HTTP parameter discovery via reflection & diffing.

    Workflow:
        1. Establish a baseline GET of the normalised target URL (status,
           body length, and confirm a random canary is NOT already present).
        2. Triage a bounded wordlist of common params in small batches, each
           param carrying a unique canary value.
        3. For any batch whose response reflects a canary, changes length, or
           changes status, isolate and CONFIRM each suspect param individually.
        4. Emit a :class:`ParamResult` per confirmed parameter.

    Writes its results into ``context['paramminer']``.
    """

    name: str = "paramminer"
    description: str = "Hidden/unlinked HTTP parameter discovery via reflection & diffing"

    def __init__(self, config: Any) -> None:
        super().__init__(config)
        self.logger = get_module_logger(self.name)

        opts = getattr(self.config, "module_options", {}).get(self.name, {})
        if not isinstance(opts, dict):
            opts = {}

        wordlist = opts.get("wordlist")
        if isinstance(wordlist, (list, tuple)) and wordlist:
            self.wordlist: list[str] = [str(w).strip() for w in wordlist if str(w).strip()]
        else:
            self.wordlist = list(DEFAULT_PARAM_WORDLIST)

        self.max_candidates: int = int(opts.get("max_candidates", _DEFAULT_MAX_CANDIDATES))
        self.batch_size: int = max(1, int(opts.get("batch_size", _DEFAULT_BATCH_SIZE)))
        self.max_confirmations: int = int(
            opts.get("max_confirmations", _DEFAULT_MAX_CONFIRMATIONS)
        )
        self.length_threshold: int = int(
            opts.get("length_threshold", _DEFAULT_LENGTH_THRESHOLD)
        )

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _normalize_target(target: str) -> str:
        """Return an http(s) URL for *target*.

        If it already starts with ``http://`` / ``https://`` it is used as-is,
        otherwise ``https://`` is prepended.
        """
        t = (target or "").strip()
        if t.startswith(("http://", "https://")):
            return t
        return "https://" + t

    @staticmethod
    def _make_canary() -> str:
        """Return a fresh random alphanumeric canary token."""
        return "zz" + "".join(
            random.choices(_CANARY_ALPHABET, k=_CANARY_LEN)
        )

    @staticmethod
    def _build_url(base_url: str, extra_params: dict[str, str]) -> str:
        """Append *extra_params* to *base_url*, preserving existing query keys."""
        parsed = urlparse(base_url)
        existing = parse_qsl(parsed.query, keep_blank_values=True)
        merged = existing + list(extra_params.items())
        new_query = urlencode(merged)
        return urlunparse(
            (
                parsed.scheme,
                parsed.netloc,
                parsed.path,
                parsed.params,
                new_query,
                parsed.fragment,
            )
        )

    async def _fetch(self, url: str) -> tuple[int, str]:
        """Fetch *url* via :func:`fetch_url`; return ``(status_code, body)``.

        This is the single HTTP I/O seam tests patch. Any transport failure
        is normalised to ``(0, "")``.
        """
        try:
            status_code, body, _headers = await fetch_url(
                url,
                method="GET",
                headers={},
                timeout=int(self.timeout),
                follow_redirects=True,
                verify_ssl=False,
            )
        except Exception as exc:  # noqa: BLE001
            self.logger.debug("Fetch error for %s: %s", url, exc)
            return 0, ""
        return int(status_code or 0), body or ""

    # ------------------------------------------------------------------
    # Baseline
    # ------------------------------------------------------------------

    async def _capture_baseline(self, base_url: str) -> _Baseline:
        """GET the base URL once and record status, length, and body."""
        # Probe with a random canary to ensure the page does NOT already
        # echo arbitrary tokens (which would make reflection meaningless).
        probe_canary = self._make_canary()
        probe_url = self._build_url(base_url, {"reconx_probe": probe_canary})
        status_code, body = await self._fetch(probe_url)
        ok = status_code != 0
        # If the random probe canary is reflected, reflection-based detection
        # is unreliable for this target; we rely on length/status diffs only.
        if ok and probe_canary in body:
            self.logger.debug(
                "Baseline reflects arbitrary tokens on %s — reflection unreliable",
                base_url,
            )
        return _Baseline(
            status_code=status_code,
            length=len(body),
            body=body,
            ok=ok,
        )

    # ------------------------------------------------------------------
    # Triage + confirmation
    # ------------------------------------------------------------------

    def _classify(
        self,
        baseline: _Baseline,
        canary: str,
        status_code: int,
        body: str,
    ) -> str | None:
        """Decide whether a single-param response indicates a real hit.

        Returns one of ``"reflected"`` / ``"length-change"`` /
        ``"status-change"``, or ``None`` if nothing meaningful changed.
        Content-validates to avoid flagging on bare/identical responses.
        """
        if status_code == 0:
            return None

        # Reflection: canary appears now but was absent from baseline body.
        if canary and canary in body and canary not in baseline.body:
            return "reflected"

        # Status change vs. baseline (only when baseline itself succeeded).
        if baseline.ok and status_code != baseline.status_code:
            return "status-change"

        # Length change beyond threshold vs. baseline.
        if baseline.ok:
            delta = abs(len(body) - baseline.length)
            if delta >= self.length_threshold:
                return "length-change"

        return None

    async def _confirm_param(
        self,
        base_url: str,
        baseline: _Baseline,
        param: str,
        semaphore: asyncio.Semaphore,
    ) -> ParamResult | None:
        """Re-test *param* in isolation with a fresh canary to confirm a hit."""
        canary = self._make_canary()
        url = self._build_url(base_url, {param: canary})
        async with semaphore:
            status_code, body = await self._fetch(url)

        evidence = self._classify(baseline, canary, status_code, body)
        if evidence is None:
            return None

        length_delta = len(body) - baseline.length
        self.logger.info(
            "paramminer hit confirmed: %s param=%s evidence=%s",
            base_url,
            param,
            evidence,
        )
        return ParamResult(
            url=base_url,
            parameter=param,
            method="GET",
            evidence=evidence,
            status_code=status_code,
            length_delta=length_delta,
        )

    async def _triage_batch(
        self,
        base_url: str,
        baseline: _Baseline,
        batch: list[str],
        semaphore: asyncio.Semaphore,
    ) -> set[str]:
        """Test a batch of params at once; return the suspect param names.

        Each param in the batch gets a unique canary. If the batch response
        reflects any canary -> exactly those params are suspect. If instead
        the length or status changed (but no reflection), the whole batch is
        suspect and gets pushed to individual confirmation.
        """
        canaries: dict[str, str] = {p: self._make_canary() for p in batch}
        url = self._build_url(base_url, canaries)
        async with semaphore:
            status_code, body = await self._fetch(url)

        if status_code == 0:
            return set()

        suspects: set[str] = set()

        # Reflection — pinpoint which specific canaries echoed back.
        for param, canary in canaries.items():
            if canary in body and canary not in baseline.body:
                suspects.add(param)

        if suspects:
            return suspects

        # No reflection: fall back to coarse status/length diffing for the
        # batch as a whole; if it changed, every param needs confirmation.
        if baseline.ok and status_code != baseline.status_code:
            return set(batch)
        if baseline.ok and abs(len(body) - baseline.length) >= self.length_threshold:
            return set(batch)

        return set()

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    async def run(
        self,
        target: str,
        context: dict[str, Any] | None = None,
    ) -> ModuleResult:
        """Execute hidden-parameter discovery against *target*.

        Args:
            target: Base target (URL or bare host). Normalised to http(s).
            context: Shared pipeline context; results are written back to
                ``context['paramminer']``.

        Returns:
            A :class:`ModuleResult` containing :class:`ParamResult` findings.
        """
        start = self.now()
        context = context if context is not None else {}
        results: list[ParamResult] = []

        try:
            base_url = self._normalize_target(target)
            self.logger.info("paramminer starting on %s", base_url)

            baseline = await self._capture_baseline(base_url)
            if not baseline.ok:
                self.logger.warning(
                    "Baseline request failed for %s — no parameters to mine",
                    base_url,
                )
                context[self.name] = results
                return self.make_result(results, start)

            # Bound and de-duplicate the candidate wordlist.
            seen: set[str] = set()
            candidates: list[str] = []
            for word in self.wordlist:
                w = word.strip()
                if w and w not in seen:
                    seen.add(w)
                    candidates.append(w)
                if len(candidates) >= self.max_candidates:
                    break

            semaphore = asyncio.Semaphore(self.max_concurrency)

            # --- Triage phase: batched probes -----------------------------
            batches = [
                candidates[i : i + self.batch_size]
                for i in range(0, len(candidates), self.batch_size)
            ]
            triage_tasks = [
                self._triage_batch(base_url, baseline, batch, semaphore)
                for batch in batches
            ]
            triage_raw = await asyncio.gather(*triage_tasks, return_exceptions=True)

            suspects: list[str] = []
            suspect_seen: set[str] = set()
            for item in triage_raw:
                if isinstance(item, BaseException):
                    self.logger.debug("Triage batch raised: %s", item)
                    continue
                for param in item:
                    if param not in suspect_seen:
                        suspect_seen.add(param)
                        suspects.append(param)

            # Bound confirmations for speed.
            if len(suspects) > self.max_confirmations:
                self.logger.debug(
                    "Capping confirmations from %d to %d",
                    len(suspects),
                    self.max_confirmations,
                )
                suspects = suspects[: self.max_confirmations]

            self.logger.info(
                "paramminer triaged %d suspect param(s) on %s",
                len(suspects),
                base_url,
            )

            # --- Confirmation phase: isolated single-param probes ---------
            confirm_tasks = [
                self._confirm_param(base_url, baseline, param, semaphore)
                for param in suspects
            ]
            confirm_raw = await asyncio.gather(*confirm_tasks, return_exceptions=True)

            for item in confirm_raw:
                if isinstance(item, BaseException):
                    self.logger.debug("Confirmation raised: %s", item)
                    continue
                if isinstance(item, ParamResult):
                    results.append(item)

            context[self.name] = results
            self.logger.info(
                "paramminer finished — %d parameter(s) discovered on %s",
                len(results),
                base_url,
            )
            return self.make_result(results, start)

        except Exception as exc:  # noqa: BLE001
            self.logger.error("paramminer failed: %s", exc, exc_info=True)
            return self.make_result(results, start, status="error", error=str(exc))
