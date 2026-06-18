"""
Exposed VCS Directory & Sensitive File Detection Module for ReconX.

This module probes a target for publicly accessible version-control
metadata directories (``.git``, ``.svn``, ``.hg``) and other sensitive
files (``.env``, ``.git-credentials``, ``.htpasswd``, ``.DS_Store``) that
are commonly left behind on misconfigured web servers.  Such exposures can
leak source code, credentials, and internal configuration.

To keep false positives low, every candidate path has a dedicated
*content validator*: a bare ``200`` status is never sufficient on its own.
HTML error / SPA catch-all pages are explicitly rejected for the
text-based checks, and binary checks match the appropriate file magic.

Checks performed (path -> validation -> classification):
  * ``/.git/HEAD``        — body contains ``ref:``           -> git  (high)
  * ``/.git/config``      — body contains ``[core]``         -> git  (high)
  * ``/.git/index``       — body starts with ``DIRC`` magic  -> git  (high)
  * ``/.git/logs/HEAD``   — 40-hex commit hash present       -> git  (high)
  * ``/.svn/entries``     — numeric / svn:// / dir marker    -> svn  (high)
  * ``/.svn/wc.db``       — ``SQLite format 3`` magic        -> svn  (high)
  * ``/.hg/requires``     — revlog/dotencode/store keyword   -> hg   (high)
  * ``/.env``             — ``KEY=VALUE`` line present        -> env  (critical)
  * ``/.DS_Store``        — ``Bud1`` magic                   -> ds_store (low)
  * ``/.git-credentials`` — credential URL (``://`` + ``@``) -> config (critical)
  * ``/.htpasswd``        — ``user:hash`` line, not HTML      -> config (high)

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
from typing import Any, Callable
from urllib.parse import urljoin

from reconx.core.logger import get_module_logger
from reconx.core.models import GitExposureResult, ModuleResult
from reconx.modules.base import ReconModule
from reconx.utils.network import fetch_url

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

#: Maximum length of an evidence snippet appended to a finding.
_SNIPPET_LEN: int = 120

#: Markers that indicate the response is an HTML error / SPA catch-all page
#: rather than the raw sensitive file we are looking for.
_HTML_MARKERS: tuple[str, ...] = ("<html", "<!doctype html")

#: A 40-character lowercase/uppercase hex string — a git commit object id.
_HEX40_RE: re.Pattern[str] = re.compile(r"\b[0-9a-fA-F]{40}\b")

#: A typical ``KEY=VALUE`` environment-file assignment line.
_ENV_LINE_RE: re.Pattern[str] = re.compile(r"^[A-Z0-9_]+=.+", re.MULTILINE)


def _looks_like_html(body: str) -> bool:
    """Return ``True`` if *body* appears to be an HTML error/SPA page."""
    lowered = body.lower()
    return any(marker in lowered for marker in _HTML_MARKERS)


def _snippet(body: str) -> str:
    """Return a single-line, truncated snippet (<= ``_SNIPPET_LEN`` chars)."""
    flat = " ".join(body.split())
    if len(flat) > _SNIPPET_LEN:
        return flat[:_SNIPPET_LEN]
    return flat


# ---------------------------------------------------------------------------
# Per-path content validators
# ---------------------------------------------------------------------------
#
# Each validator receives the raw response *body* (str) and returns either a
# short human-readable reason string (the path is exposed) or ``None`` (not a
# finding).  Validators must reject HTML error/SPA pages for text-based files.


def _v_git_head(body: str) -> str | None:
    if _looks_like_html(body):
        return None
    if "ref:" in body:
        return "git HEAD reference present (ref:)"
    return None


def _v_git_config(body: str) -> str | None:
    if _looks_like_html(body):
        return None
    if "[core]" in body:
        return "git config [core] section present"
    return None


def _v_git_index(body: str) -> str | None:
    # Binary file — validated by its 'DIRC' magic header; HTML check unneeded.
    if body[:4] == "DIRC":
        return "git index binary magic 'DIRC'"
    return None


def _v_git_logs_head(body: str) -> str | None:
    if _looks_like_html(body):
        return None
    if _HEX40_RE.search(body):
        return "git reflog with 40-hex commit hash"
    return None


def _v_svn_entries(body: str) -> str | None:
    if _looks_like_html(body):
        return None
    stripped = body.strip()
    lines = stripped.splitlines()
    # Classic .svn/entries: a small format-version integer on line 1, followed
    # by structured entries that include a standalone "dir"/"file" node kind.
    first_is_version = bool(lines) and lines[0].strip().isdigit() and int(lines[0].strip()) <= 50
    has_node_kind = any(ln.strip() in {"dir", "file"} for ln in lines)
    if first_is_version and (has_node_kind or "svn://" in body):
        return "svn entries (versioned working-copy metadata)"
    if "svn://" in body and ("dir" in lines or "file" in lines):
        return "svn entries with repository URL"
    return None


def _v_svn_wcdb(body: str) -> str | None:
    if "SQLite format 3" in body:
        return "svn working-copy SQLite database magic"
    return None


#: Known tokens that appear in a Mercurial ``.hg/requires`` file.
_HG_TOKENS: frozenset[str] = frozenset({
    "revlogv1", "revlogv2", "dotencode", "fncache", "store", "generaldelta",
    "treemanifest", "sparserevlog", "persistent-nodemap", "share-safe",
    "exp-dirstate-v2", "exp-revlogv2.2",
})


def _v_hg_requires(body: str) -> str | None:
    if _looks_like_html(body):
        return None
    lines = [ln.strip() for ln in body.strip().splitlines() if ln.strip()]
    if not lines:
        return None
    # Genuine requires file: every line is a short lowercase requirement token
    # and at least one is a well-known Mercurial requirement.
    token_like = all(re.fullmatch(r"[a-z0-9][a-z0-9.\-]{1,40}", ln) for ln in lines)
    matched = [ln for ln in lines if ln in _HG_TOKENS]
    if token_like and matched:
        return f"mercurial requires file ({', '.join(matched[:3])})"
    return None


def _v_env(body: str) -> str | None:
    if _looks_like_html(body):
        return None
    if _ENV_LINE_RE.search(body):
        return "environment KEY=VALUE assignment present"
    return None


def _v_ds_store(body: str) -> str | None:
    # Binary file — validated by 'Bud1' magic in the first 8 bytes.
    if "Bud1" in body[:8]:
        return ".DS_Store 'Bud1' magic header"
    return None


def _v_git_credentials(body: str) -> str | None:
    if _looks_like_html(body):
        return None
    if "://" in body and "@" in body:
        return "git-credentials store with embedded URL credentials"
    return None


#: ``user:hash`` line where the hash is a recognised crypt/htpasswd scheme.
_HTPASSWD_RE: re.Pattern[str] = re.compile(
    r"^[^\s:]{1,64}:(\$(?:apr1|2[aby]|1|5|6)\$|\{SHA\}|\{SSHA\}|[A-Za-z0-9./]{13})",
    re.MULTILINE,
)


def _v_htpasswd(body: str) -> str | None:
    if _looks_like_html(body):
        return None
    if _HTPASSWD_RE.search(body):
        return "htpasswd user:hash entry present"
    return None


#: Curated probe table: (path, validator, exposure_type, severity).
_PROBES: tuple[tuple[str, Callable[[str], "str | None"], str, str], ...] = (
    ("/.git/HEAD", _v_git_head, "git", "high"),
    ("/.git/config", _v_git_config, "git", "high"),
    ("/.git/index", _v_git_index, "git", "high"),
    ("/.git/logs/HEAD", _v_git_logs_head, "git", "high"),
    ("/.svn/entries", _v_svn_entries, "svn", "high"),
    ("/.svn/wc.db", _v_svn_wcdb, "svn", "high"),
    ("/.hg/requires", _v_hg_requires, "hg", "high"),
    ("/.env", _v_env, "env", "critical"),
    ("/.DS_Store", _v_ds_store, "ds_store", "low"),
    ("/.git-credentials", _v_git_credentials, "config", "critical"),
    ("/.htpasswd", _v_htpasswd, "config", "high"),
)


# ---------------------------------------------------------------------------
# Module
# ---------------------------------------------------------------------------


class GitScanner(ReconModule):
    """Exposed VCS directory & sensitive file detection.

    Probes the target base URL (and, optionally, a bounded number of alive
    subdomains discovered by the ``subdomain`` module) for a curated set of
    sensitive paths, reporting only those that are content-validated as
    genuinely exposed.

    Writes its results into ``context['git']``.
    """

    name: str = "git"
    description: str = "Exposed VCS directories & sensitive file detection"

    def __init__(self, config: Any) -> None:
        super().__init__(config)
        self.logger = get_module_logger(self.name)

    # -- public API ----------------------------------------------------------

    async def run(
        self,
        target: str,
        context: dict[str, Any] | None = None,
    ) -> ModuleResult:
        """Execute the exposed-VCS scan against *target*.

        Parameters
        ----------
        target:
            The target domain or base URL (e.g. ``example.com`` or
            ``https://example.com``).
        context:
            Shared context dict.  Alive subdomains from ``context['subdomain']``
            are scanned too (bounded).  Results are written to
            ``context['git']``.

        Returns
        -------
        ModuleResult
            Aggregated findings of the scan.
        """
        start = self.now()
        context = context if context is not None else {}
        results: list[GitExposureResult] = []

        try:
            opts = getattr(self.config, "module_options", {}).get(self.name, {})
            max_subdomains = int(opts.get("max_subdomains", 5))
            include_subdomains = bool(opts.get("scan_subdomains", True))

            base_urls = self._collect_base_urls(
                target, context, include_subdomains, max_subdomains
            )
            self.logger.info(
                "git scan starting — %d base URL(s), %d probe path(s)",
                len(base_urls),
                len(_PROBES),
            )

            semaphore = asyncio.Semaphore(self.max_concurrency)
            tasks = [
                self._probe(base, path, validator, etype, severity, semaphore)
                for base in base_urls
                for path, validator, etype, severity in _PROBES
            ]
            raw_results = await asyncio.gather(*tasks, return_exceptions=True)

            for item in raw_results:
                if isinstance(item, BaseException):
                    self.logger.debug("Probe task raised: %s", item)
                    continue
                if item is not None:
                    results.append(item)

            context[self.name] = results
            self.logger.info("git scan finished — %d exposure(s) found", len(results))
            return self.make_result(results, start)

        except Exception as exc:  # noqa: BLE001
            self.logger.error("git scan failed: %s", exc, exc_info=True)
            return self.make_result(
                [], start, status="error", error=str(exc)
            )

    # -- private helpers -----------------------------------------------------

    @staticmethod
    def _normalize(target: str) -> str:
        """Normalise *target* to a scheme-qualified base URL (no trailing /)."""
        target = target.strip()
        if target.startswith("http://") or target.startswith("https://"):
            base = target
        else:
            base = "https://" + target
        return base.rstrip("/")

    def _collect_base_urls(
        self,
        target: str,
        context: dict[str, Any],
        include_subdomains: bool,
        max_subdomains: int,
    ) -> list[str]:
        """Build a de-duplicated list of base URLs to probe."""
        seen: set[str] = set()
        bases: list[str] = []

        def _add(raw: str) -> None:
            if not raw:
                return
            base = self._normalize(raw)
            if base not in seen:
                seen.add(base)
                bases.append(base)

        _add(target)

        if include_subdomains and max_subdomains > 0:
            added = 0
            for entry in self.get_from_context(context, "subdomain"):
                if added >= max_subdomains:
                    break
                # Only consider alive subdomains to keep the scan bounded.
                is_alive = getattr(entry, "is_alive", None)
                host = getattr(entry, "subdomain", None)
                if isinstance(entry, dict):
                    is_alive = entry.get("is_alive", is_alive)
                    host = entry.get("subdomain", host)
                if host and is_alive:
                    before = len(bases)
                    _add(host)
                    if len(bases) > before:
                        added += 1

        return bases

    async def _probe(
        self,
        base_url: str,
        path: str,
        validator: Callable[[str], "str | None"],
        exposure_type: str,
        severity: str,
        semaphore: asyncio.Semaphore,
    ) -> GitExposureResult | None:
        """Fetch one candidate path and validate its content.

        Returns a :class:`GitExposureResult` if the path is genuinely
        exposed, otherwise ``None``.
        """
        url = urljoin(base_url + "/", path.lstrip("/"))
        async with semaphore:
            try:
                status, body, _headers = await fetch_url(
                    url, timeout=int(self.timeout)
                )
            except Exception as exc:  # noqa: BLE001
                self.logger.debug("Failed to fetch %s: %s", url, exc)
                return None

            if status != 200 or not body:
                return None

            reason = validator(body)
            if not reason:
                return None

            evidence = f"{reason}; snippet: {_snippet(body)}"
            self.logger.info(
                "Exposed %s file detected: %s [%s]", exposure_type, url, severity
            )
            return GitExposureResult(
                url=url,
                path=path,
                exposure_type=exposure_type,
                status_code=status,
                content_length=len(body),
                evidence=evidence,
                severity=severity,
            )
