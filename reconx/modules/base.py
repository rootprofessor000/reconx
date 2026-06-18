"""Base module interface for ReconX reconnaissance modules.

All scanner modules must subclass :class:`ReconModule` and implement the
async :meth:`run` method.  The base class provides configuration access,
a module-scoped logger, context helpers, and a validation hook.
"""

from __future__ import annotations

import logging
from abc import ABC, abstractmethod
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from reconx.core.config import ScanConfig
from reconx.core.logger import get_module_logger
from reconx.core.models import ModuleResult


class ReconModule(ABC):
    """Abstract base class for all ReconX reconnaissance modules.

    Every concrete module must define:
        - :attr:`name` — unique identifier string (e.g., ``"subdomain"``).
        - :attr:`description` — human-readable summary.
        - :meth:`run` — async method that performs the actual reconnaissance.

    Attributes:
        name: Unique module identifier.
        description: What this module does.
        author: Module author attribution.
        config: The active scan configuration.
        logger: Module-specific :class:`logging.Logger` instance.
    """

    name: str = "base"
    description: str = "Base reconnaissance module"
    author: str = "ReconX"

    def __init__(self, config: ScanConfig) -> None:
        """Initialise the module with scan configuration.

        Args:
            config: The active :class:`ScanConfig` for this run.
        """
        self.config = config
        self.logger: logging.Logger = get_module_logger(self.name)
        self.timeout: float = float(getattr(config, "timeout", 10))
        self.max_concurrency: int = int(getattr(config, "threads", 50))
        self.rate_limit: float = float(getattr(config, "rate_limit", 0.0))
        self.user_agent: str = str(getattr(config, "user_agent", "ReconX"))

    @abstractmethod
    async def run(self, target: str, context: dict[str, Any]) -> ModuleResult:
        """Execute the module's reconnaissance logic.

        This is the main entry point called by :class:`ReconPipeline`.
        Implementations should:
            1. Read any upstream data they need from *context*.
            2. Perform their scanning / analysis work.
            3. Return a :class:`ModuleResult` with collected findings.

        Args:
            target: The target domain or IP to scan.
            context: Shared context dictionary containing results from
                     previously executed modules.  Keys are module names,
                     values are their :class:`ModuleResult` objects.

        Returns:
            A :class:`ModuleResult` containing the module's findings.

        Raises:
            NotImplementedError: If the subclass hasn't implemented this.
        """
        raise NotImplementedError(f"Module '{self.name}' must implement run()")

    def validate(self) -> bool:
        """Validate that the module is properly configured and ready to run.

        Override in subclasses to check for required external tools,
        wordlists, API keys, or other prerequisites.

        Returns:
            ``True`` if the module is ready to execute, ``False`` otherwise.
        """
        return True

    def now(self) -> datetime:
        """Return a timezone-aware UTC timestamp."""
        return datetime.now(timezone.utc)

    def make_result(
        self,
        results: list[Any],
        start_time: datetime,
        *,
        status: str = "completed",
        error: str | None = None,
    ) -> ModuleResult:
        """Create a standard ModuleResult for this module."""
        return ModuleResult(
            module_name=self.name,
            results=results,
            start_time=start_time,
            end_time=self.now(),
            status=status,
            error=error,
            result_count=len(results),
        )

    def ensure_output_dir(self, *parts: str) -> Path:
        """Create and return this run's output directory."""
        base = Path(getattr(self.config, "output_dir", "./results"))
        path = base.joinpath(*parts) if parts else base
        path.mkdir(parents=True, exist_ok=True)
        return path

    def get_from_context(
        self, context: dict[str, Any], module_name: str
    ) -> list[Any]:
        """Safely retrieve results from a previous module's output.

        Args:
            context: The shared pipeline context dictionary.
            module_name: Name of the upstream module to pull results from.

        Returns:
            List of result objects from the specified module, or an empty
            list if the module hasn't run or produced no results.
        """
        result = context.get(module_name)
        if result is not None and isinstance(result, ModuleResult):
            return result.results
        return []

    def __repr__(self) -> str:
        return f"<{self.__class__.__name__}(name='{self.name}')>"

    def __str__(self) -> str:
        return f"{self.name}: {self.description}"
