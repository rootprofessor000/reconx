"""Scan configuration management for ReconX.

Provides ``ScanConfig`` (a Pydantic model), YAML config loading via
``load_config()``, and a convenience ``get_default_config()`` factory.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any, Optional

import yaml
from pydantic import BaseModel, ConfigDict, Field

logger = logging.getLogger("reconx.config")

# ---------------------------------------------------------------------------
# Default constants
# ---------------------------------------------------------------------------

DEFAULT_PORTS: list[int] = [
    21, 22, 23, 25, 53, 80, 81, 110, 111, 113, 119, 135, 139, 143, 179,
    199, 389, 443, 445, 465, 514, 515, 548, 554, 587, 636, 646, 993, 995,
    1025, 1026, 1027, 1080, 1099, 1433, 1434, 1521, 1720, 1723, 2000,
    2001, 2049, 2121, 2717, 3000, 3128, 3306, 3389, 3986, 4899, 5000,
    5001, 5003, 5009, 5050, 5051, 5060, 5101, 5190, 5222, 5353, 5432,
    5631, 5666, 5800, 5900, 5901, 6000, 6001, 6379, 6646, 7000, 7001,
    7070, 7100, 8000, 8008, 8009, 8080, 8081, 8443, 8888, 9000, 9001,
    9090, 9100, 9200, 9443, 9999, 10000, 10443, 11211, 27017, 27018,
    32768, 49152, 49153, 49154, 49155, 49156,
]
"""Top-100 most commonly targeted ports for reconnaissance scans."""

DEFAULT_USER_AGENT: str = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/120.0.0.0 Safari/537.36"
)
"""Realistic browser User-Agent to avoid trivial bot-detection."""

DEFAULT_MODULES: list[str] = [
    "subdomain",
    "portscan",
    "techfp",
    "headers",
    "screenshot",
]
"""Modules enabled by default when no explicit list is provided."""


# ---------------------------------------------------------------------------
# ScanConfig model
# ---------------------------------------------------------------------------

class ScanConfig(BaseModel):
    """Central configuration for a ReconX scan run.

    Attributes:
        modules: List of module names to execute (in order).
        threads: Maximum number of concurrent workers per module.
        timeout: Default network timeout in seconds.
        output_dir: Directory for scan output files.
        output_format: Report format — ``json``, ``html``, or ``csv``.
        wordlist_paths: Mapping of wordlist purpose to file path
                        (e.g., ``{"dirs": "/path/to/dirlist.txt"}``).
        rate_limit: Minimum delay in seconds between requests (0 = unlimited).
        user_agent: HTTP User-Agent string.
        scope_rules: Optional scope configuration dict with ``in_scope``
                     and ``out_of_scope`` pattern lists.
        ports: List of ports to scan.
        verbose: Enable verbose / debug logging.
        follow_redirects: Follow HTTP 3xx redirects.
        max_retries: Max retry attempts for failed network requests.
    """

    model_config = ConfigDict(from_attributes=True)

    modules: list[str] = Field(default_factory=lambda: DEFAULT_MODULES.copy())
    threads: int = 50
    timeout: int = 10
    output_dir: str = "./reconx_output"
    output_format: str = "json"
    wordlist_paths: dict[str, str] = Field(default_factory=dict)
    rate_limit: float = 0.0
    user_agent: str = DEFAULT_USER_AGENT
    scope_rules: dict[str, Any] = Field(default_factory=dict)
    ports: list[int] = Field(default_factory=lambda: DEFAULT_PORTS.copy())
    verbose: bool = False
    follow_redirects: bool = True
    max_retries: int = 3
    module_options: dict[str, dict[str, Any]] = Field(default_factory=dict)
    database_enabled: bool = True
    notifications: dict[str, Any] = Field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Serialize the configuration to a plain dictionary."""
        return self.model_dump(mode="json")


# ---------------------------------------------------------------------------
# Config loading
# ---------------------------------------------------------------------------

def load_config(path: str | Path) -> ScanConfig:
    """Load scan configuration from a YAML file.

    The YAML file should contain top-level keys matching ``ScanConfig``
    field names. Unknown keys are silently ignored.

    Args:
        path: Filesystem path to the YAML configuration file.

    Returns:
        A populated ``ScanConfig`` instance.

    Raises:
        FileNotFoundError: If the config file does not exist.
        ValueError: If the YAML is malformed or cannot be parsed.

    Example YAML::

        modules:
          - subdomain
          - portscan
          - headers
        threads: 100
        timeout: 15
        output_dir: ./output
        ports:
          - 80
          - 443
          - 8080
        scope_rules:
          in_scope:
            - "*.example.com"
          out_of_scope:
            - "internal.example.com"
    """
    config_path = Path(path)

    if not config_path.exists():
        raise FileNotFoundError(f"Configuration file not found: {config_path}")

    try:
        with open(config_path, "r", encoding="utf-8") as fh:
            raw = yaml.safe_load(fh)
    except yaml.YAMLError as exc:
        raise ValueError(f"Failed to parse YAML configuration: {exc}") from exc

    if raw is None:
        logger.warning("Config file '%s' is empty — using defaults.", config_path)
        return ScanConfig()

    if not isinstance(raw, dict):
        raise ValueError(
            f"Expected a YAML mapping at top level, got {type(raw).__name__}"
        )

    raw = _normalise_config(raw)

    # Filter to only known fields to avoid Pydantic validation errors
    known_fields = set(ScanConfig.model_fields.keys())
    filtered = {k: v for k, v in raw.items() if k in known_fields}

    logger.info("Loaded configuration from '%s'.", config_path)
    return ScanConfig(**filtered)


def _normalise_config(raw: dict[str, Any]) -> dict[str, Any]:
    """Accept both flat ScanConfig YAML and the documented nested format."""
    if any(key in raw for key in ("general", "modules", "reporting", "database")):
        normalised: dict[str, Any] = {}

        general = raw.get("general") or {}
        if isinstance(general, dict):
            for key in ("threads", "timeout", "rate_limit", "user_agent", "output_dir"):
                if key in general:
                    normalised[key] = general[key]

        modules = raw.get("modules") or {}
        if isinstance(modules, dict):
            enabled_modules: list[str] = []
            module_options: dict[str, dict[str, Any]] = {}
            for name, options in modules.items():
                if isinstance(options, dict):
                    module_options[name] = options
                    if options.get("enabled", True):
                        enabled_modules.append(name)
                elif options:
                    enabled_modules.append(name)
            if enabled_modules:
                normalised["modules"] = enabled_modules
            if module_options:
                normalised["module_options"] = module_options

            portscan = module_options.get("portscan", {})
            if "ports" in portscan:
                normalised["ports"] = _expand_ports(portscan["ports"])

        reporting = raw.get("reporting") or {}
        if isinstance(reporting, dict):
            if "output_dir" in reporting:
                normalised["output_dir"] = reporting["output_dir"]
            formats = reporting.get("formats")
            if isinstance(formats, list) and formats:
                normalised["output_format"] = "all" if len(formats) > 1 else str(formats[0])

        database = raw.get("database") or {}
        if isinstance(database, dict) and "enabled" in database:
            normalised["database_enabled"] = bool(database["enabled"])

        for key, value in raw.items():
            if key not in {"general", "modules", "reporting", "database"}:
                normalised[key] = value

        return normalised

    normalised = dict(raw)
    if "ports" in normalised:
        normalised["ports"] = _expand_ports(normalised["ports"])
    return normalised


def _expand_ports(raw_ports: Any) -> list[int]:
    """Expand integer and range-style port declarations into a sorted list."""
    ports: set[int] = set()
    if raw_ports is None:
        return []
    values = raw_ports if isinstance(raw_ports, list) else [raw_ports]
    for value in values:
        if isinstance(value, int):
            ports.add(value)
            continue
        text = str(value).strip()
        if not text:
            continue
        if "-" in text:
            start, end = text.split("-", 1)
            ports.update(range(int(start), int(end) + 1))
        else:
            ports.add(int(text))
    return sorted(p for p in ports if 1 <= p <= 65535)


def get_default_config() -> ScanConfig:
    """Return a ``ScanConfig`` populated with sensible defaults.

    Returns:
        A new ``ScanConfig`` instance with all default values.
    """
    return ScanConfig()
