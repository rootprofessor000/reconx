"""
reconx.modules.dirbrute
~~~~~~~~~~~~~~~~~~~~~~~

Directory and file brute forcing module.

Probes a target web server for common directories and files using a
configurable wordlist.  Supports file-extension appending, concurrent
requests with rate limiting, and automatic handling of redirects.
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

import aiohttp

from reconx.modules.base import ReconModule
from reconx.core.models import DirBruteResult, ModuleResult
from reconx.core.logger import get_module_logger
from reconx.utils.network import fetch_url


DEFAULT_EXTENSIONS: List[str] = [
    "", ".php", ".html", ".js", ".txt", ".bak", ".old",
    ".asp", ".aspx", ".jsp", ".json", ".xml", ".yml",
    ".yaml", ".conf", ".cfg", ".ini", ".log", ".sql",
    ".zip", ".tar.gz",
]

INTERESTING_STATUS_CODES: Set[int] = {
    200, 201, 204, 301, 302, 307, 308, 401, 403, 405, 500,
}


class DirBruteForcer(ReconModule):
    """Brute-force directories and files on a web server."""

    name: str = "dirbrute"
    description: str = "Directory and file brute forcing"

    def __init__(self, config: Any) -> None:
        super().__init__(config)
        self.request_delay: float = 0.0  # seconds between requests (per worker)

    # ─── Wordlist loader ─────────────────────────────────────────

    async def load_wordlist(self, wordlist_path: str) -> List[str]:
        """Read and parse a wordlist file.

        Parameters
        ----------
        wordlist_path:
            Absolute path to a newline-delimited wordlist.

        Returns
        -------
        list[str]
            Cleaned list of path entries.
        """
        try:
            path = Path(wordlist_path)
            if not path.is_file():
                self.logger.warning("Wordlist not found: %s", wordlist_path)
                return []
            lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
            entries: List[str] = []
            for line in lines:
                line = line.strip()
                if line and not line.startswith("#"):
                    entries.append(line)
            return entries
        except OSError as exc:
            self.logger.error("Failed to read wordlist %s: %s", wordlist_path, exc)
            return []

    # ─── Single path probe ───────────────────────────────────────

    async def probe_path(
        self,
        base_url: str,
        path: str,
        session: aiohttp.ClientSession,
    ) -> Optional[DirBruteResult]:
        """Send an HTTP request for *path* on *base_url*.

        First sends a HEAD request.  If the status code is interesting,
        a follow-up GET request retrieves content length and type.

        Parameters
        ----------
        base_url:
            The scheme + host (e.g. ``https://example.com``).
        path:
            Relative path to probe (e.g. ``admin``).
        session:
            Shared aiohttp session.

        Returns
        -------
        DirBruteResult | None
            A result object for interesting status codes, ``None`` otherwise.
        """
        url = f"{base_url.rstrip('/')}/{path.lstrip('/')}"
        try:
            async with session.head(
                url,
                allow_redirects=False,
                timeout=aiohttp.ClientTimeout(total=self.timeout),
                ssl=False,
            ) as resp:
                status = resp.status

            if status not in INTERESTING_STATUS_CODES:
                return None

            # Follow up with GET for extra metadata
            content_length = 0
            content_type: Optional[str] = None
            redirect_url: Optional[str] = None

            async with session.get(
                url,
                allow_redirects=False,
                timeout=aiohttp.ClientTimeout(total=self.timeout),
                ssl=False,
            ) as resp:
                status = resp.status
                content_length = int(resp.headers.get("Content-Length", 0))
                content_type = resp.headers.get("Content-Type")
                if status in (301, 302, 307, 308):
                    redirect_url = resp.headers.get("Location")

            return DirBruteResult(
                url=url,
                path=path,
                status_code=status,
                content_length=content_length,
                redirect_url=redirect_url,
                content_type=content_type,
            )

        except asyncio.TimeoutError:
            return None
        except aiohttp.ClientError:
            return None
        except Exception:  # noqa: BLE001
            return None

    # ─── Brute force a single base URL ───────────────────────────

    async def brute_force_url(
        self,
        base_url: str,
        wordlist_path: str,
        extensions: Optional[List[str]] = None,
    ) -> List[DirBruteResult]:
        """Brute-force directories on *base_url* using a wordlist.

        Parameters
        ----------
        base_url:
            Target URL (scheme + host).
        wordlist_path:
            Path to the wordlist file.
        extensions:
            File extensions to append.  Defaults to :data:`DEFAULT_EXTENSIONS`.

        Returns
        -------
        list[DirBruteResult]
            Discovered paths with metadata.
        """
        if extensions is None:
            extensions = DEFAULT_EXTENSIONS

        words = await self.load_wordlist(wordlist_path)
        if not words:
            return []

        # Build full candidate list
        candidates: List[str] = []
        for word in words:
            for ext in extensions:
                candidate = f"{word}{ext}"
                candidates.append(candidate)

        self.logger.info(
            "Brute-forcing %s with %d candidates (%d words × %d extensions)",
            base_url,
            len(candidates),
            len(words),
            len(extensions),
        )

        semaphore = asyncio.Semaphore(self.max_concurrency)
        results: List[DirBruteResult] = []
        seen_urls: Set[str] = set()

        connector = aiohttp.TCPConnector(ssl=False, limit=self.max_concurrency)
        headers = {
            "User-Agent": (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                "AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36"
            ),
        }

        async with aiohttp.ClientSession(
            connector=connector, headers=headers
        ) as session:

            async def _probe(path: str) -> None:
                async with semaphore:
                    if self.request_delay > 0:
                        await asyncio.sleep(self.request_delay)
                    result = await self.probe_path(base_url, path, session)
                    if result and result.url not in seen_urls:
                        seen_urls.add(result.url)
                        results.append(result)
                        self.logger.info(
                            "  [%d] %s (%s)",
                            result.status_code,
                            result.path,
                            result.content_type or "unknown",
                        )

            tasks = [asyncio.create_task(_probe(c)) for c in candidates]
            await asyncio.gather(*tasks, return_exceptions=True)

        return results

    # ─── Module entry point ──────────────────────────────────────

    async def run(self, target: str, context: Dict[str, Any]) -> ModuleResult:
        """Brute-force the target and optionally a few subdomains.

        Parameters
        ----------
        target:
            Primary target (domain or URL).
        context:
            Pipeline context.  Reads ``context['subdomains']``.
            Sets ``context['directories']``.

        Returns
        -------
        ModuleResult
        """
        start_time = self.now()
        self.logger.info("Starting directory brute force for %s", target)

        # Build base URL
        if target.startswith(("http://", "https://")):
            base_url = target
        else:
            base_url = f"https://{target}"

        # Locate bundled wordlist
        from reconx.wordlists import DIRECTORIES_COMMON

        wordlist_path = str(DIRECTORIES_COMMON.resolve())

        all_results: List[DirBruteResult] = []

        # Brute-force primary target
        primary = await self.brute_force_url(base_url, wordlist_path)
        all_results.extend(primary)

        # Optionally process first 5 subdomains
        subdomains: List[str] = context.get("subdomains", [])
        for sub in subdomains[:5]:
            if sub == target:
                continue
            sub_url = f"https://{sub}"
            try:
                sub_results = await self.brute_force_url(sub_url, wordlist_path)
                all_results.extend(sub_results)
            except Exception as exc:  # noqa: BLE001
                self.logger.warning("Error brute-forcing %s: %s", sub, exc)

        context["directories"] = all_results

        self.logger.info(
            "Directory brute force complete: %d paths discovered",
            len(all_results),
        )

        return self.make_result(all_results, start_time)
