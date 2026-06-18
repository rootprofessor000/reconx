"""Rich-powered logging and banner display for ReconX.

Provides coloured console logging via Rich, optional file logging,
module-specific loggers, and an impressive ASCII-art startup banner.
"""

from __future__ import annotations

import logging
import sys
from pathlib import Path
from typing import Optional

from rich.align import Align
from rich.console import Console
from rich.logging import RichHandler
from rich.panel import Panel
from rich.text import Text

# Module-level Rich console (writes to stderr so stdout stays clean for piping)
console = Console(stderr=True)

# Track whether the root reconx logger has been initialised
_logger_initialised: bool = False


def setup_logger(
    name: str = "reconx",
    level: str = "INFO",
    log_file: Optional[str] = None,
) -> logging.Logger:
    """Configure and return a Rich-powered logger.

    On first call the root ``reconx`` logger is created with a
    ``RichHandler`` for coloured console output.  Subsequent calls
    return the existing logger (or a child logger when *name* differs).

    Args:
        name: Logger name.  Use ``"reconx"`` for the root logger or
              ``"reconx.<module>"`` for module-specific loggers.
        level: Logging level string — ``DEBUG``, ``INFO``, ``WARNING``,
               ``ERROR``, or ``CRITICAL``.
        log_file: Optional path to a log file.  When provided a
                  ``FileHandler`` with detailed formatting is attached.

    Returns:
        Configured :class:`logging.Logger` instance.
    """
    global _logger_initialised

    logger = logging.getLogger(name)
    numeric_level = getattr(logging, level.upper(), logging.INFO)
    logger.setLevel(numeric_level)

    # Avoid duplicate handlers on repeated calls
    if not _logger_initialised or name == "reconx":
        # Remove any pre-existing handlers
        logger.handlers.clear()

        # --- Rich console handler ---
        rich_handler = RichHandler(
            console=console,
            show_path=False,
            show_time=True,
            rich_tracebacks=True,
            tracebacks_show_locals=False,
            markup=True,
            log_time_format="[%X]",
        )
        rich_handler.setLevel(numeric_level)
        logger.addHandler(rich_handler)

        if name == "reconx":
            _logger_initialised = True

    # --- Optional file handler ---
    if log_file:
        log_path = Path(log_file)
        log_path.parent.mkdir(parents=True, exist_ok=True)

        file_handler = logging.FileHandler(str(log_path), encoding="utf-8")
        file_handler.setLevel(numeric_level)
        file_fmt = logging.Formatter(
            "%(asctime)s | %(name)-20s | %(levelname)-8s | %(message)s",
            datefmt="%Y-%m-%d %H:%M:%S",
        )
        file_handler.setFormatter(file_fmt)
        logger.addHandler(file_handler)

    # Don't propagate to the root Python logger to prevent double output
    logger.propagate = False

    return logger


def get_module_logger(module_name: str) -> logging.Logger:
    """Return a child logger namespaced under ``reconx.<module_name>``.

    Ensures the parent ``reconx`` logger exists before creating the child.

    Args:
        module_name: Short module identifier (e.g., ``"subdomain"``).

    Returns:
        A :class:`logging.Logger` scoped to ``reconx.<module_name>``.
    """
    # Ensure the root reconx logger is initialised
    global _logger_initialised
    if not _logger_initialised:
        setup_logger("reconx")

    child_name = f"reconx.{module_name}"
    child_logger = logging.getLogger(child_name)

    # Inherit level from parent if not explicitly set
    if not child_logger.handlers:
        child_logger.setLevel(logging.getLogger("reconx").level)

    return child_logger


# ---------------------------------------------------------------------------
# ASCII-art banner
# ---------------------------------------------------------------------------

_RECONX_ASCII = r"""
 ██████╗ ███████╗ ██████╗ ██████╗ ███╗   ██╗██╗  ██╗
 ██╔══██╗██╔════╝██╔════╝██╔═══██╗████╗  ██║╚██╗██╔╝
 ██████╔╝█████╗  ██║     ██║   ██║██╔██╗ ██║ ╚███╔╝
 ██╔══██╗██╔══╝  ██║     ██║   ██║██║╚██╗██║ ██╔██╗
 ██║  ██║███████╗╚██████╗╚██████╔╝██║ ╚████║██╔╝ ██╗
 ╚═╝  ╚═╝╚══════╝ ╚═════╝ ╚═════╝ ╚═╝  ╚═══╝╚═╝  ╚═╝
""".strip("\n")


def print_banner() -> None:
    """Print the ReconX startup banner with Rich styling.

    Displays a gradient-coloured ASCII-art logo inside a Rich ``Panel``
    with the framework tagline and version information.
    """
    # Build gradient-coloured ASCII art (cyan → magenta across lines)
    lines = _RECONX_ASCII.split("\n")
    gradient_colours = [
        "bright_cyan",
        "cyan",
        "blue",
        "medium_purple3",
        "magenta",
        "bright_magenta",
    ]

    styled_art = Text()
    for idx, line in enumerate(lines):
        colour = gradient_colours[idx % len(gradient_colours)]
        styled_art.append(line + "\n", style=colour)

    # Tagline and version
    styled_art.append("\n")
    tagline = Text("  ⚡ Modular Recon Automation Framework ⚡", style="bold white")
    styled_art.append_text(tagline)
    styled_art.append("\n")

    version_line = Text(
        "  v1.0.0  •  github.com/reconx  •  MIT License",
        style="dim white",
    )
    styled_art.append_text(version_line)

    # Wrap in a panel
    panel = Panel(
        Align.center(styled_art),
        border_style="bright_cyan",
        title="[bold bright_cyan]⚡ ReconX ⚡[/bold bright_cyan]",
        subtitle="[dim]Hack the planet responsibly[/dim]",
        padding=(1, 4),
    )

    console.print()
    console.print(panel)
    console.print()
