"""
reconx.modules.screenshot
~~~~~~~~~~~~~~~~~~~~~~~~~

Web page screenshot capture module.

Uses Playwright (Chromium) to render pages and save full-page PNG
screenshots.  If Playwright is not installed the module gracefully
degrades and returns an empty result set with ``status='skipped'``.
"""

from __future__ import annotations

import asyncio
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from reconx.modules.base import ReconModule
from reconx.core.models import ScreenshotResult, ModuleResult
from reconx.core.logger import get_module_logger

# Optional dependency — graceful degradation
try:
    from playwright.async_api import (
        async_playwright,
        TimeoutError as PlaywrightTimeout,
    )

    PLAYWRIGHT_AVAILABLE = True
except ImportError:
    PLAYWRIGHT_AVAILABLE = False


class ScreenshotCapture(ReconModule):
    """Capture full-page PNG screenshots using headless Chromium."""

    name: str = "screenshot"
    description: str = "Web page screenshot capture"

    # ─── Helpers ─────────────────────────────────────────────────

    @staticmethod
    def sanitize_filename(url: str) -> str:
        """Produce a filesystem-safe filename from *url*.

        Non-alphanumeric characters are replaced with underscores and
        the result is trimmed to 100 characters.
        """
        sanitized = re.sub(r"[^a-zA-Z0-9]", "_", url)
        return sanitized[:100]

    # ─── Single capture ──────────────────────────────────────────

    async def capture(
        self,
        url: str,
        output_path: Path,
        browser: Any,
        viewport: tuple = (1920, 1080),
        timeout: int = 30000,
    ) -> ScreenshotResult:
        """Navigate to *url* and save a screenshot to *output_path*.

        Parameters
        ----------
        url:
            Target URL.
        output_path:
            File path for the output PNG.
        browser:
            A Playwright Browser instance (reused across captures).
        viewport:
            ``(width, height)`` tuple for the browser viewport.
        timeout:
            Navigation timeout in **milliseconds**.

        Returns
        -------
        ScreenshotResult
        """
        context = None
        page = None
        try:
            context = await browser.new_context(
                viewport={"width": viewport[0], "height": viewport[1]},
                ignore_https_errors=True,
                user_agent=(
                    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                    "AppleWebKit/537.36 (KHTML, like Gecko) "
                    "Chrome/120.0.0.0 Safari/537.36"
                ),
            )
            page = await context.new_page()

            response = await page.goto(
                url,
                wait_until="networkidle",
                timeout=timeout,
            )

            status_code = response.status if response else None
            title = await page.title()

            await page.screenshot(path=str(output_path), full_page=True)

            self.logger.info("Captured: %s → %s", url, output_path.name)

            return ScreenshotResult(
                url=url,
                file_path=str(output_path),
                status_code=status_code,
                title=title,
                viewport=f"{viewport[0]}x{viewport[1]}",
                error=None,
            )

        except PlaywrightTimeout:
            self.logger.warning("Timeout capturing %s", url)
            return ScreenshotResult(
                url=url,
                file_path="",
                status_code=None,
                title=None,
                viewport=f"{viewport[0]}x{viewport[1]}",
                error=f"Timeout after {timeout}ms",
            )
        except Exception as exc:  # noqa: BLE001
            self.logger.warning("Error capturing %s: %s", url, exc)
            return ScreenshotResult(
                url=url,
                file_path="",
                status_code=None,
                title=None,
                viewport=f"{viewport[0]}x{viewport[1]}",
                error=str(exc),
            )
        finally:
            if page:
                try:
                    await page.close()
                except Exception:  # noqa: BLE001
                    pass
            if context:
                try:
                    await context.close()
                except Exception:  # noqa: BLE001
                    pass

    # ─── Module entry point ──────────────────────────────────────

    async def run(self, target: str, context: Dict[str, Any]) -> ModuleResult:
        """Capture screenshots for the target and live subdomains.

        Parameters
        ----------
        target:
            Primary target (domain or URL).
        context:
            Pipeline context.  Reads ``context['subdomains']``.
            Sets ``context['screenshots']``.

        Returns
        -------
        ModuleResult
        """
        start_time = self.now()

        if not PLAYWRIGHT_AVAILABLE:
            self.logger.warning(
                "Playwright is not installed — skipping screenshots.  "
                "Install with:  pip install reconx[screenshots]"
            )
            context["screenshots"] = []
            return self.make_result([], start_time, status="skipped",
                                     error="playwright not installed")

        self.logger.info("Starting screenshot capture for %s", target)
        output_dir = self.ensure_output_dir()

        # Build URL list
        urls: List[str] = []
        if target.startswith(("http://", "https://")):
            urls.append(target)
        else:
            urls.append(f"https://{target}")
            urls.append(f"http://{target}")

        subdomains: List[str] = context.get("subdomains", [])
        for sub in subdomains:
            if sub != target:
                urls.append(f"https://{sub}")
                urls.append(f"http://{sub}")

        # Deduplicate while preserving order
        seen: set = set()
        unique_urls: List[str] = []
        for u in urls:
            if u not in seen:
                seen.add(u)
                unique_urls.append(u)
        urls = unique_urls

        all_results: List[ScreenshotResult] = []
        semaphore = asyncio.Semaphore(3)  # limit concurrent browser tabs

        async with async_playwright() as pw:
            browser = await pw.chromium.launch(headless=True)
            try:
                async def _capture(url: str) -> ScreenshotResult:
                    async with semaphore:
                        filename = self.sanitize_filename(url) + ".png"
                        path = output_dir / filename
                        return await self.capture(url, path, browser)

                tasks = [asyncio.create_task(_capture(u)) for u in urls]
                for coro in asyncio.as_completed(tasks):
                    try:
                        result = await coro
                        all_results.append(result)
                    except Exception as exc:  # noqa: BLE001
                        self.logger.debug("Capture task error: %s", exc)
            finally:
                await browser.close()

        context["screenshots"] = all_results

        successful = sum(1 for r in all_results if not r.error)
        self.logger.info(
            "Screenshot capture complete: %d/%d successful",
            successful,
            len(all_results),
        )

        return self.make_result(all_results, start_time)
