"""
OS Command Injection Scanner Module for ReconX.

This module detects operating-system command-injection vulnerabilities in web
application URL parameters using two complementary techniques:

    1. Output-based: a unique, randomly-generated token is echoed back via
       shell command substitution / chaining payloads (``;echo RX<token>RX``,
       ``$(echo RX<token>RX)`` etc.).  If the literal ``RX<token>RX`` marker is
       reflected in the response body it proves the injected shell command
       executed on the server.  Because the token is unique and unguessable
       this technique is extremely low in false positives.

    2. Time-based (blind): shell delay payloads (``;sleep 5``, ``$(sleep 5)``,
       ``& ping -c 5 127.0.0.1`` etc.) are injected and the request is timed
       with :func:`time.perf_counter`.  A finding is only raised when a
       fast no-payload BASELINE confirms the endpoint is normally quick AND
       the delay reproduces across a SECOND confirmation request, guarding
       against transient latency / network jitter.

⚠️  ETHICAL USE DISCLAIMER:
    This tool is intended for AUTHORIZED security testing and educational
    purposes ONLY.  You MUST have explicit, written permission from the owner
    of any system before scanning it.  Command injection actively executes code
    on the target host — running it without authorization is illegal under the
    Computer Fraud and Abuse Act (CFAA) and equivalent laws worldwide.  The
    authors assume no liability for misuse.  Always follow responsible
    disclosure practices.
"""

from __future__ import annotations

import asyncio
import secrets
import time
from datetime import datetime
from typing import Any
from urllib.parse import parse_qs, urlencode, urlparse, urlunparse

from reconx.core.logger import get_module_logger
from reconx.core.models import CmdInjectionResult, ModuleResult
from reconx.modules.base import ReconModule
from reconx.utils.network import fetch_url

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

#: Built-in parameter names that frequently feed shell commands.
BUILTIN_PARAMS: list[str] = [
    "cmd",
    "exec",
    "command",
    "query",
    "run",
    "ping",
    "host",
    "ip",
    "addr",
    "daddr",
    "system",
    "do",
    "func",
    "code",
    "arg",
]

#: Output-based payload templates.  ``{m}`` is substituted with the unique
#: ``RX<token>RX`` marker so a reflected marker proves command execution.
OUTPUT_PAYLOAD_TEMPLATES: list[str] = [
    ";echo {m}",
    "|echo {m}",
    "$(echo {m})",
    "`echo {m}`",
    "& echo {m}",
]

#: Time-based payload templates.  ``{d}`` is substituted with the delay
#: (seconds).  The ``ping`` variant uses the count as a cross-platform delay.
TIME_PAYLOAD_TEMPLATES: list[str] = [
    ";sleep {d}",
    "|sleep {d}",
    "$(sleep {d})",
    "& ping -c {d} 127.0.0.1",
]


class CmdInjectionScanner(ReconModule):
    """OS command-injection scanner (output- and time-based).

    Injects shell metacharacter payloads into candidate query parameters of
    the target URL (and any URLs surfaced by upstream modules such as
    ``dirbrute``), then verifies execution either by reflecting a unique echo
    marker (output-based) or by reproducing a server-side delay (time-based
    blind).  Findings are written to ``context['cmdinjection']``.

    Attributes:
        name: Module identifier (``cmdinjection``).
        description: Human-readable module description.
    """

    name: str = "cmdinjection"
    description: str = "OS command injection detection (output- & time-based)"

    def __init__(self, config: Any) -> None:
        super().__init__(config)
        self.logger = get_module_logger(self.name)

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    async def run(
        self,
        target: str,
        context: dict[str, Any] | None = None,
    ) -> ModuleResult:
        """Execute the command-injection scan against *target*.

        Args:
            target: The base target URL or hostname.
            context: Shared pipeline context.  May contain ``dirbrute``
                results (URLs/paths) which are tested alongside the target.
                Findings are written back to ``context['cmdinjection']``.

        Returns:
            A :class:`ModuleResult` containing any
            :class:`CmdInjectionResult` findings.
        """
        start: datetime = self.now()
        context = context if context is not None else {}
        results: list[CmdInjectionResult] = []

        try:
            opts: dict[str, Any] = getattr(self.config, "module_options", {}).get(
                self.name, {}
            )
            delay: int = int(opts.get("delay", 5))
            if delay < 1:
                delay = 5
            # Time-based confirmation threshold: a touch below the requested
            # delay to tolerate measurement noise while rejecting fast pages.
            threshold: float = max(delay - 0.5, delay * 0.9)

            target = self._normalise_target(target)
            candidates: list[tuple[str, str]] = self._collect_targets(target, context)
            self.logger.info(
                "[cmdinjection] Testing %d (url, param) candidate(s)",
                len(candidates),
            )

            if not candidates:
                self.logger.warning(
                    "[cmdinjection] No injectable parameters identified"
                )
                context[self.name] = results
                return self.make_result(results, start)

            semaphore = asyncio.Semaphore(self.max_concurrency)
            tasks = [
                self._test_parameter(url, param, delay, threshold, semaphore)
                for (url, param) in candidates
            ]
            task_results = await asyncio.gather(*tasks, return_exceptions=True)

            # De-dup per (parameter, technique).
            seen: set[tuple[str, str]] = set()
            for outcome in task_results:
                if isinstance(outcome, BaseException):
                    self.logger.warning("[cmdinjection] Task error: %s", outcome)
                    continue
                for finding in outcome:
                    key = (finding.parameter, finding.technique)
                    if key in seen:
                        continue
                    seen.add(key)
                    results.append(finding)

            self.logger.info(
                "[cmdinjection] Detected %d command-injection issue(s)",
                len(results),
            )
            context[self.name] = results
            return self.make_result(results, start)

        except Exception as exc:  # noqa: BLE001
            self.logger.error(
                "[cmdinjection] Module failed: %s", exc, exc_info=True
            )
            return self.make_result(
                results, start, status="error", error=str(exc)
            )

    # ------------------------------------------------------------------
    # Target / candidate collection
    # ------------------------------------------------------------------

    @staticmethod
    def _normalise_target(target: str) -> str:
        """Ensure the target carries an http(s) scheme for ``urlparse``."""
        if target.startswith(("http://", "https://")):
            return target
        return f"https://{target}"

    def _collect_targets(
        self, target: str, context: dict[str, Any]
    ) -> list[tuple[str, str]]:
        """Build a de-duplicated list of ``(url, parameter)`` pairs to test.

        Candidate parameters are the union of any query parameters already
        present on a URL and the built-in shell-prone parameter names.  When a
        URL has no query string, synthetic candidates are crafted by appending
        each built-in parameter so that fresh endpoints can still be probed.
        """
        urls: list[str] = self._collect_urls(target, context)
        seen: set[tuple[str, str]] = set()
        pairs: list[tuple[str, str]] = []

        context_params: set[str] = self._context_params(context)
        builtin_lower: set[str] = {p.lower() for p in BUILTIN_PARAMS}

        for url in urls:
            parsed = urlparse(url)
            existing = parse_qs(parsed.query, keep_blank_values=True)

            # Parameters already on the URL (test all of them; an unusual name
            # may still be a command sink).
            for name in existing:
                self._add_pair(pairs, seen, url, name)

            # Built-in + context parameter names not already present: synthesise.
            synth_names = builtin_lower | context_params
            base = urlunparse(
                (parsed.scheme, parsed.netloc, parsed.path or "/", "", "", "")
            )
            for name in sorted(synth_names):
                if name in existing:
                    continue
                synthetic = f"{base}?{name}=1"
                self._add_pair(pairs, seen, synthetic, name)

        return pairs

    @staticmethod
    def _add_pair(
        pairs: list[tuple[str, str]],
        seen: set[tuple[str, str]],
        url: str,
        param: str,
    ) -> None:
        key = (url, param)
        if key not in seen:
            seen.add(key)
            pairs.append(key)

    def _collect_urls(self, target: str, context: dict[str, Any]) -> list[str]:
        """Aggregate the target with any URLs from upstream modules."""
        seen: set[str] = set()
        urls: list[str] = []

        def _add(raw: str) -> None:
            if not raw:
                return
            url = raw if raw.startswith(("http://", "https://")) else None
            if url is None:
                # Treat as a path relative to the target host.
                parsed = urlparse(target)
                path = raw if raw.startswith("/") else f"/{raw}"
                url = urlunparse(
                    (parsed.scheme, parsed.netloc, path, "", "", "")
                )
            norm = url.rstrip("/") or url
            if norm not in seen:
                seen.add(norm)
                urls.append(url)

        _add(target)
        for entry in context.get("dirbrute", []) or []:
            if isinstance(entry, str):
                _add(entry)
            elif isinstance(entry, dict):
                _add(entry.get("url") or entry.get("path", ""))
            else:
                _add(getattr(entry, "url", "") or getattr(entry, "path", ""))

        return urls

    @staticmethod
    def _context_params(context: dict[str, Any]) -> set[str]:
        """Extract additional candidate parameter names from the context.

        Looks at hidden-parameter discovery (``paramminer``) results and any
        explicit ``params`` list left in the context by upstream modules.
        """
        names: set[str] = set()
        for entry in context.get("paramminer", []) or []:
            param = None
            if isinstance(entry, dict):
                param = entry.get("parameter")
            else:
                param = getattr(entry, "parameter", None)
            if param:
                names.add(str(param).lower())
        for entry in context.get("params", []) or []:
            if entry:
                names.add(str(entry).lower())
        return names

    # ------------------------------------------------------------------
    # Per-parameter testing
    # ------------------------------------------------------------------

    async def _test_parameter(
        self,
        url: str,
        param: str,
        delay: int,
        threshold: float,
        semaphore: asyncio.Semaphore,
    ) -> list[CmdInjectionResult]:
        """Test a single ``(url, parameter)`` for command injection."""
        findings: list[CmdInjectionResult] = []
        parsed = urlparse(url)
        params = parse_qs(parsed.query, keep_blank_values=True)

        async with semaphore:
            # --- Output-based ---------------------------------------------
            output_finding = await self._test_output_based(
                url, parsed, params, param
            )
            if output_finding is not None:
                findings.append(output_finding)

            # --- Time-based (blind) ---------------------------------------
            time_finding = await self._test_time_based(
                url, parsed, params, param, delay, threshold
            )
            if time_finding is not None:
                findings.append(time_finding)

        return findings

    async def _test_output_based(
        self,
        url: str,
        parsed: Any,
        params: dict[str, list[str]],
        param: str,
    ) -> CmdInjectionResult | None:
        """Inject echo-marker payloads and look for the reflected marker."""
        for template in OUTPUT_PAYLOAD_TEMPLATES:
            token = secrets.token_hex(6)
            marker = f"RX{token}RX"
            payload = template.format(m=marker)
            test_url = self._inject(parsed, params, param, payload)

            status, body, _ = await self._fetch(test_url)
            if status == 0 or not body:
                continue

            # CONTENT VALIDATION: the unique marker must appear verbatim.  A
            # bare 200 / SPA catch-all cannot contain our random token, so a
            # match is strong proof of command execution.
            if marker in body:
                idx = body.find(marker)
                snippet = body[max(0, idx - 20): idx + len(marker) + 20]
                evidence = (
                    f"Echo marker '{marker}' reflected in response body via "
                    f"payload '{payload}' (context: ...{snippet.strip()}...)"
                )
                self.logger.warning(
                    "[cmdinjection] output-based hit: param=%s payload=%s",
                    param,
                    payload,
                )
                return CmdInjectionResult(
                    url=url,
                    parameter=param,
                    payload=payload,
                    technique="output-based",
                    evidence=evidence,
                    severity="critical",
                )
        return None

    async def _test_time_based(
        self,
        url: str,
        parsed: Any,
        params: dict[str, list[str]],
        param: str,
        delay: int,
        threshold: float,
    ) -> CmdInjectionResult | None:
        """Inject sleep payloads and confirm a reproducible server-side delay.

        A finding requires THREE conditions to minimise false positives:
            1. A no-payload baseline request returns quickly (< threshold).
            2. The injected sleep payload's first request is delayed
               (>= threshold).
            3. A SECOND request with the same payload reproduces the delay.
        """
        # 1. Fast baseline (no payload) — establishes the endpoint is normally
        #    quick, so an observed delay is attributable to our payload.
        baseline_url = self._inject(parsed, params, param, "")
        baseline_status, _, baseline_elapsed = await self._timed_fetch(baseline_url)
        if baseline_status == 0:
            return None
        if baseline_elapsed >= threshold:
            # Endpoint is already slow; time-based signal would be unreliable.
            return None

        for template in TIME_PAYLOAD_TEMPLATES:
            payload = template.format(d=delay)
            test_url = self._inject(parsed, params, param, payload)

            status1, _, elapsed1 = await self._timed_fetch(test_url)
            if status1 == 0 or elapsed1 < threshold:
                continue

            # 3. Confirmation request — guards against one-off latency spikes.
            status2, _, elapsed2 = await self._timed_fetch(test_url)
            if status2 == 0 or elapsed2 < threshold:
                continue

            evidence = (
                f"Server-side delay reproduced via payload '{payload}': "
                f"baseline={baseline_elapsed:.2f}s, "
                f"req1={elapsed1:.2f}s, req2={elapsed2:.2f}s "
                f"(threshold {threshold:.2f}s, requested delay {delay}s)"
            )
            self.logger.warning(
                "[cmdinjection] time-based hit: param=%s payload=%s "
                "(%.2fs/%.2fs)",
                param,
                payload,
                elapsed1,
                elapsed2,
            )
            return CmdInjectionResult(
                url=url,
                parameter=param,
                payload=payload,
                technique="time-based",
                evidence=evidence,
                severity="critical",
            )
        return None

    # ------------------------------------------------------------------
    # I/O seams (patched by tests)
    # ------------------------------------------------------------------

    async def _fetch(self, url: str) -> tuple[int, str, dict[str, str]]:
        """Fetch *url* via the shared network utility.

        Returns ``(status_code, body, headers)`` — ``(0, '', {})`` on failure.
        """
        try:
            status, body, headers = await fetch_url(
                url,
                method="GET",
                headers={},
                timeout=int(self.timeout),
                follow_redirects=True,
                verify_ssl=False,
            )
            return status, body, headers
        except Exception as exc:  # noqa: BLE001
            self.logger.debug("[cmdinjection] fetch error for %s: %s", url, exc)
            return 0, "", {}

    async def _timed_fetch(self, url: str) -> tuple[int, str, float]:
        """Fetch *url* and measure elapsed wall-clock time.

        Timing uses :func:`time.perf_counter` (never ``datetime``) per the
        framework's timing rules.  Isolated as a seam so tests can patch
        ``fetch_url`` with an ``AsyncMock`` whose ``side_effect`` awaits
        ``asyncio.sleep`` to simulate latency.

        Returns ``(status_code, body, elapsed_seconds)``.
        """
        start = time.perf_counter()
        status, body, _ = await self._fetch(url)
        elapsed = time.perf_counter() - start
        return status, body, elapsed

    # ------------------------------------------------------------------
    # Payload injection
    # ------------------------------------------------------------------

    @staticmethod
    def _inject(
        parsed: Any,
        params: dict[str, list[str]],
        param: str,
        payload: str,
    ) -> str:
        """Build a URL with *payload* appended to *param*'s value.

        All other parameters retain their original values so the request stays
        valid from the application's perspective.  If *param* is not already in
        the query string it is added.
        """
        modified: dict[str, str] = {
            key: (values[0] if values else "") for key, values in params.items()
        }
        original = modified.get(param, "")
        modified[param] = f"{original}{payload}"

        new_query = urlencode(modified)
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
