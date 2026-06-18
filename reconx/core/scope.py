"""Scope management for ReconX target filtering.

Supports wildcard domain patterns (``*.example.com``), CIDR network
ranges (``192.168.1.0/24``), and exact matches.  Out-of-scope rules
always take priority over in-scope rules.
"""

from __future__ import annotations

import fnmatch
import ipaddress
import logging
from typing import Any

logger = logging.getLogger("reconx.scope")


class ScopeManager:
    """Manages in-scope and out-of-scope target rules.

    Targets are matched against ordered pattern lists.  If no in-scope
    patterns are defined, all targets are considered in-scope (unless
    explicitly excluded).

    Supported pattern formats:
        - ``example.com`` — exact domain match
        - ``*.example.com`` — wildcard subdomain match
        - ``192.168.1.0/24`` — CIDR network range
        - ``10.0.0.1`` — exact IP match
        - ``*.cdn.example.*`` — glob-style pattern

    Usage::

        scope = ScopeManager()
        scope.add_in_scope("*.example.com")
        scope.add_out_of_scope("internal.example.com")

        assert scope.is_in_scope("api.example.com")      # True
        assert not scope.is_in_scope("internal.example.com")  # False
        assert not scope.is_in_scope("other.com")         # False
    """

    def __init__(self) -> None:
        """Initialise with empty scope rules."""
        self.in_scope_patterns: list[str] = []
        self.out_of_scope_patterns: list[str] = []
        self.logger = logger

    # ------------------------------------------------------------------
    # Pattern management
    # ------------------------------------------------------------------

    def add_in_scope(self, pattern: str) -> None:
        """Add a pattern to the in-scope allow-list.

        Args:
            pattern: Domain glob, CIDR range, or exact match string.
        """
        pattern = pattern.strip()
        if pattern and pattern not in self.in_scope_patterns:
            self.in_scope_patterns.append(pattern)
            self.logger.debug("Added in-scope pattern: %s", pattern)

    def add_out_of_scope(self, pattern: str) -> None:
        """Add a pattern to the out-of-scope deny-list.

        Out-of-scope rules always take priority over in-scope rules.

        Args:
            pattern: Domain glob, CIDR range, or exact match string.
        """
        pattern = pattern.strip()
        if pattern and pattern not in self.out_of_scope_patterns:
            self.out_of_scope_patterns.append(pattern)
            self.logger.debug("Added out-of-scope pattern: %s", pattern)

    # ------------------------------------------------------------------
    # Scope checking
    # ------------------------------------------------------------------

    def is_in_scope(self, target: str) -> bool:
        """Check whether a target is within the defined scope.

        Logic:
            1. If the target matches any out-of-scope pattern → **False**.
            2. If no in-scope patterns are defined → **True** (open scope).
            3. If the target matches any in-scope pattern → **True**.
            4. Otherwise → **False**.

        Args:
            target: Domain name or IP address to check.

        Returns:
            ``True`` if the target is in scope, ``False`` otherwise.
        """
        target = target.strip().lower()

        # Exclusions always win
        for pattern in self.out_of_scope_patterns:
            if self._matches_pattern(target, pattern):
                self.logger.debug("Target '%s' excluded by out-of-scope rule '%s'.", target, pattern)
                return False

        # Open scope when no in-scope rules are defined
        if not self.in_scope_patterns:
            return True

        # Must match at least one in-scope pattern
        for pattern in self.in_scope_patterns:
            if self._matches_pattern(target, pattern):
                return True

        self.logger.debug("Target '%s' not matched by any in-scope rule.", target)
        return False

    # ------------------------------------------------------------------
    # Pattern matching engine
    # ------------------------------------------------------------------

    def _matches_pattern(self, target: str, pattern: str) -> bool:
        """Test whether *target* matches *pattern*.

        Handles three cases:
            - **CIDR**: pattern contains ``/`` → IP network membership test.
            - **Wildcard subdomain**: pattern starts with ``*.`` →
              matches the base domain itself and any subdomain of it.
            - **Exact / glob**: literal match or :func:`fnmatch.fnmatch`.

        Args:
            target: The target string to test (domain or IP).
            pattern: The pattern to match against.

        Returns:
            ``True`` if *target* matches *pattern*.
        """
        target = target.lower()
        pattern = pattern.lower()

        # --- CIDR network range ---
        if "/" in pattern:
            try:
                network = ipaddress.ip_network(pattern, strict=False)
                target_ip = ipaddress.ip_address(target)
                return target_ip in network
            except (ValueError, TypeError):
                # Target is not a valid IP, or pattern isn't a valid CIDR
                return False

        # --- Wildcard subdomain (*.example.com) ---
        if pattern.startswith("*."):
            base_domain = pattern[2:]  # strip leading '*.'
            return target == base_domain or target.endswith("." + base_domain)

        # --- Exact match ---
        if target == pattern:
            return True

        # --- Glob/fnmatch fallback ---
        return fnmatch.fnmatch(target, pattern)

    # ------------------------------------------------------------------
    # Bulk operations
    # ------------------------------------------------------------------

    def load_scope(self, scope_config: dict[str, Any]) -> None:
        """Load scope rules from a configuration dictionary.

        Expected format::

            {
                "in_scope": ["*.example.com", "10.0.0.0/8"],
                "out_of_scope": ["internal.example.com"]
            }

        Args:
            scope_config: Dictionary with optional ``"in_scope"`` and
                          ``"out_of_scope"`` keys, each mapping to a
                          list of pattern strings.
        """
        in_scope = scope_config.get("in_scope", [])
        out_of_scope = scope_config.get("out_of_scope", [])

        if not isinstance(in_scope, list):
            self.logger.warning("'in_scope' should be a list; got %s", type(in_scope).__name__)
            in_scope = []

        if not isinstance(out_of_scope, list):
            self.logger.warning("'out_of_scope' should be a list; got %s", type(out_of_scope).__name__)
            out_of_scope = []

        for pattern in in_scope:
            self.add_in_scope(str(pattern))

        for pattern in out_of_scope:
            self.add_out_of_scope(str(pattern))

        self.logger.info(
            "Loaded scope: %d in-scope rules, %d out-of-scope rules.",
            len(self.in_scope_patterns),
            len(self.out_of_scope_patterns),
        )

    def filter_targets(self, targets: list[str]) -> list[str]:
        """Filter a list of targets, keeping only those in scope.

        Args:
            targets: List of domain names or IP addresses to filter.

        Returns:
            New list containing only targets that pass :meth:`is_in_scope`.
        """
        filtered = [t for t in targets if self.is_in_scope(t)]
        excluded = len(targets) - len(filtered)
        if excluded:
            self.logger.info(
                "Scope filter: %d/%d targets excluded.", excluded, len(targets)
            )
        return filtered

    def __repr__(self) -> str:
        return (
            f"<ScopeManager "
            f"in_scope={len(self.in_scope_patterns)} "
            f"out_of_scope={len(self.out_of_scope_patterns)}>"
        )
