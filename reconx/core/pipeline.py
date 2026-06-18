"""Pipeline orchestrator for ReconX module execution.

Chains registered modules in a deterministic order, passing results
through a shared context dictionary.  Displays live progress via Rich
and persists results to the database when one is attached.
"""

from __future__ import annotations

import asyncio
from datetime import datetime
from typing import Any, Optional

from rich.console import Console
from rich.progress import (
    BarColumn,
    Progress,
    SpinnerColumn,
    TaskProgressColumn,
    TextColumn,
    TimeElapsedColumn,
    TimeRemainingColumn,
)

from reconx.core.config import ScanConfig
from reconx.core.database import ReconDB
from reconx.core.logger import get_module_logger
from reconx.core.models import ModuleResult, ScanReport, Target
from reconx.core.scope import ScopeManager
from reconx.modules.base import ReconModule

# Canonical execution order — modules run in this sequence so that
# each module can consume upstream results (e.g., port-scan uses
# subdomains discovered earlier).
DEFAULT_MODULE_ORDER: list[str] = [
    # ── Passive recon / discovery ──────────────────────────────────────
    "subdomain",
    "dnsenum",
    "whois",
    "wayback",
    "portscan",
    "ssltls",
    # ── Fingerprinting ─────────────────────────────────────────────────
    "techfp",
    "favicon",
    "waf",
    "cms",
    # ── HTTP posture analysis ──────────────────────────────────────────
    "headers",
    "cookies",
    "clickjacking",
    "cors",
    "jwt",
    # ── Content & asset discovery ──────────────────────────────────────
    "dirbrute",
    "git",
    "bucket",
    "jsanalyzer",
    "apidiscover",
    "paramminer",
    "subtakeover",
    # ── Active vulnerability scanning ──────────────────────────────────
    "openredirect",
    "lfi",
    "cmdinjection",
    "crlf",
    "hostheader",
    "sqli",
    "xss",
    "ssrf",
    "csrf",
    "nuclei",
    # ── Visual capture (last) ──────────────────────────────────────────
    "screenshot",
]


class ReconPipeline:
    """Orchestrates module execution across the reconnaissance pipeline.

    Modules are executed sequentially in the order defined by
    :data:`DEFAULT_MODULE_ORDER`.  Each module receives a shared
    *context* dictionary that holds results from earlier modules,
    enabling data flow without tight coupling.

    Usage::

        from reconx.core.pipeline import ReconPipeline
        from reconx.core.config import get_default_config

        config = get_default_config()
        pipeline = ReconPipeline(config)
        pipeline.register_module(SubdomainScanner(config))
        pipeline.register_module(PortScanner(config))

        report = asyncio.run(pipeline.run("example.com"))
        print(report.summary())
    """

    def __init__(
        self,
        config: ScanConfig,
        db: Optional[ReconDB] = None,
    ) -> None:
        """Initialise the pipeline.

        Args:
            config: Scan configuration controlling module selection,
                    threading, timeouts, and output paths.
            db: Optional :class:`ReconDB` instance.  When provided, scan
                results are automatically persisted after execution.
        """
        self.config = config
        self.db = db
        self.modules: dict[str, ReconModule] = {}
        self.scope = ScopeManager()
        self.logger = get_module_logger("pipeline")
        self.console = Console()

        # Load scope rules from config if present
        if config.scope_rules:
            self.scope.load_scope(config.scope_rules)

    # ------------------------------------------------------------------
    # Module registration
    # ------------------------------------------------------------------

    def register_module(self, module: ReconModule) -> None:
        """Register a module for pipeline execution.

        Args:
            module: An instance of a :class:`ReconModule` subclass.
        """
        self.modules[module.name] = module
        self.logger.debug("Registered module: %s", module.name)

    # ------------------------------------------------------------------
    # Execution order
    # ------------------------------------------------------------------

    def _get_execution_order(self) -> list[str]:
        """Determine which modules to run and in what order.

        Respects ``config.modules`` to selectively enable modules, and
        maintains the canonical order from :data:`DEFAULT_MODULE_ORDER`.
        Modules registered but not listed in ``DEFAULT_MODULE_ORDER``
        are appended at the end.

        Returns:
            Ordered list of module name strings.
        """
        desired = set(self.config.modules) if self.config.modules else set(self.modules.keys())
        registered = set(self.modules.keys())

        # Start with modules in the canonical order
        ordered: list[str] = [
            name
            for name in DEFAULT_MODULE_ORDER
            if name in desired and name in registered
        ]

        # Append any registered modules not in the canonical order
        for name in sorted(registered):
            if name in desired and name not in ordered:
                ordered.append(name)

        return ordered

    # ------------------------------------------------------------------
    # Pipeline execution
    # ------------------------------------------------------------------

    async def run(self, target: str) -> ScanReport:
        """Execute the full reconnaissance pipeline against a target.

        Each module is run sequentially.  Results are accumulated in a
        shared ``context`` dictionary keyed by module name.  Module
        failures are logged but do **not** halt the pipeline.

        Args:
            target: The target domain or IP to scan.

        Returns:
            A :class:`ScanReport` aggregating all module results.
        """
        self.logger.info("Starting pipeline for target: %s", target)

        target_obj = Target(domain=target)
        context: dict[str, Any] = {
            "target": target,
            "config": self.config,
            "scope": self.scope,
        }

        scan_start = datetime.utcnow()
        execution_order = self._get_execution_order()
        module_results: list[ModuleResult] = []

        if not execution_order:
            self.logger.warning("No modules to execute — check registration and config.modules.")

        self.logger.info(
            "Execution order: %s", " → ".join(execution_order) or "(none)"
        )

        # --- Rich progress display ---
        progress_columns = [
            SpinnerColumn(spinner_name="dots"),
            TextColumn("[bold blue]{task.description}"),
            BarColumn(bar_width=30),
            TaskProgressColumn(),
            TimeElapsedColumn(),
        ]

        with Progress(*progress_columns, console=self.console) as progress:
            overall_task = progress.add_task(
                "ReconX Pipeline",
                total=len(execution_order),
            )

            for idx, module_name in enumerate(execution_order):
                module = self.modules[module_name]

                progress.update(
                    overall_task,
                    description=f"[bold blue]Running {module_name}",
                )

                # --- Validation ---
                if not module.validate():
                    self.logger.warning(
                        "Module '%s' failed validation — skipping.", module_name
                    )
                    skip_time = datetime.utcnow()
                    module_results.append(
                        ModuleResult(
                            module_name=module_name,
                            results=[],
                            start_time=skip_time,
                            end_time=skip_time,
                            status="skipped",
                            error="Module validation failed",
                            result_count=0,
                        )
                    )
                    progress.advance(overall_task)
                    continue

                # --- Execution ---
                mod_start = datetime.utcnow()
                try:
                    result = await module.run(target, context)

                    # Store in context for downstream modules
                    context[module_name] = result

                    self.logger.info(
                        "[%s] Completed — %d findings in %.1fs.",
                        module_name,
                        result.result_count,
                        (result.end_time - result.start_time).total_seconds(),
                    )

                except Exception as exc:
                    mod_end = datetime.utcnow()
                    self.logger.error(
                        "[%s] Failed with error: %s", module_name, exc, exc_info=True
                    )
                    result = ModuleResult(
                        module_name=module_name,
                        results=[],
                        start_time=mod_start,
                        end_time=mod_end,
                        status="error",
                        error=str(exc),
                        result_count=0,
                    )
                    context[module_name] = result

                module_results.append(result)
                progress.advance(overall_task)

        # --- Assemble report ---
        scan_end = datetime.utcnow()
        total_findings = sum(r.result_count for r in module_results)

        report = ScanReport(
            target=target_obj,
            module_results=module_results,
            start_time=scan_start,
            end_time=scan_end,
            total_findings=total_findings,
            config=self.config.to_dict(),
        )

        # --- Persist to database ---
        if self.db is not None:
            try:
                scan_id = self.db.save_scan(report)
                self.logger.info("Scan saved to database with ID: %s", scan_id)
            except Exception as exc:
                self.logger.error("Failed to save scan to database: %s", exc)

        self.logger.info(
            "Pipeline complete for '%s' — %d total findings in %.1fs.",
            target,
            total_findings,
            report.duration_seconds,
        )

        return report
