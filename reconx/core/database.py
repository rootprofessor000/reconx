"""SQLite-backed result storage for ReconX.

Provides ``ReconDB`` — a lightweight database layer that persists scan
reports and module results, supports querying by domain, and can compare
two scans to surface new and removed findings.
"""

from __future__ import annotations

import json
import sqlite3
import uuid
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from typing import Any, Generator, Optional

from reconx.core.models import ModuleResult, ScanReport, Target

import logging

logger = logging.getLogger("reconx.database")


class ReconDB:
    """SQLite database for storing and retrieving ReconX scan results.

    Usage::

        db = ReconDB("reconx_results.db")
        scan_id = db.save_scan(report)
        scans = db.get_scans(domain="example.com")
        diff = db.compare_scans(scan_id_1, scan_id_2)
    """

    def __init__(self, db_path: str | Path = "reconx_results.db") -> None:
        """Initialise the database, creating tables if they don't exist.

        Args:
            db_path: Path to the SQLite database file.  The file and any
                     parent directories are created automatically.
        """
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.init_db()

    # ------------------------------------------------------------------
    # Connection management
    # ------------------------------------------------------------------

    @contextmanager
    def _get_connection(self) -> Generator[sqlite3.Connection, None, None]:
        """Context manager yielding a database connection.

        Commits on success, rolls back on exception, and always closes.

        Yields:
            An open :class:`sqlite3.Connection` with ``row_factory``
            set to :class:`sqlite3.Row`.
        """
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    # ------------------------------------------------------------------
    # Schema initialisation
    # ------------------------------------------------------------------

    def init_db(self) -> None:
        """Create database tables and indexes if they don't already exist."""
        with self._get_connection() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS scans (
                    id          TEXT PRIMARY KEY,
                    domain      TEXT NOT NULL,
                    start_time  TEXT NOT NULL,
                    end_time    TEXT NOT NULL,
                    config_json TEXT,
                    status      TEXT DEFAULT 'completed',
                    created_at  TEXT DEFAULT CURRENT_TIMESTAMP
                );

                CREATE TABLE IF NOT EXISTS results (
                    id           TEXT PRIMARY KEY,
                    scan_id      TEXT NOT NULL
                                     REFERENCES scans(id) ON DELETE CASCADE,
                    module_name  TEXT NOT NULL,
                    results_json TEXT NOT NULL,
                    start_time   TEXT NOT NULL,
                    end_time     TEXT NOT NULL,
                    result_count INTEGER DEFAULT 0
                );

                CREATE INDEX IF NOT EXISTS idx_scans_domain
                    ON scans(domain);

                CREATE INDEX IF NOT EXISTS idx_results_scan_id
                    ON results(scan_id);
                """
            )
        logger.debug("Database initialised at '%s'.", self.db_path)

    # ------------------------------------------------------------------
    # CRUD operations
    # ------------------------------------------------------------------

    def save_scan(self, report: ScanReport) -> str:
        """Persist a complete scan report to the database.

        Creates a row in ``scans`` and one row per module in ``results``.

        Args:
            report: The :class:`ScanReport` to save.

        Returns:
            The generated UUID scan identifier.
        """
        scan_id = str(uuid.uuid4())

        with self._get_connection() as conn:
            conn.execute(
                """
                INSERT INTO scans (id, domain, start_time, end_time, config_json, status)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    scan_id,
                    report.target.domain,
                    report.start_time.isoformat(),
                    report.end_time.isoformat(),
                    json.dumps(report.config, default=str),
                    "completed",
                ),
            )

            for module_result in report.module_results:
                result_id = str(uuid.uuid4())

                # Serialise individual results — handle Pydantic models
                serialised_results: list[Any] = []
                for item in module_result.results:
                    if hasattr(item, "model_dump"):
                        serialised_results.append(item.model_dump(mode="json"))
                    elif hasattr(item, "to_dict"):
                        serialised_results.append(item.to_dict())
                    elif isinstance(item, dict):
                        serialised_results.append(item)
                    else:
                        serialised_results.append(str(item))

                conn.execute(
                    """
                    INSERT INTO results
                        (id, scan_id, module_name, results_json,
                         start_time, end_time, result_count)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        result_id,
                        scan_id,
                        module_result.module_name,
                        json.dumps(serialised_results, default=str),
                        module_result.start_time.isoformat(),
                        module_result.end_time.isoformat(),
                        module_result.result_count,
                    ),
                )

        logger.info(
            "Saved scan '%s' for domain '%s' (%d module results).",
            scan_id,
            report.target.domain,
            len(report.module_results),
        )
        return scan_id

    def get_scans(self, domain: Optional[str] = None) -> list[dict[str, Any]]:
        """Retrieve scan summaries, optionally filtered by domain.

        Args:
            domain: If provided, only return scans targeting this domain.

        Returns:
            List of scan dictionaries with keys matching the ``scans``
            table columns.
        """
        with self._get_connection() as conn:
            if domain:
                cursor = conn.execute(
                    "SELECT * FROM scans WHERE domain = ? ORDER BY created_at DESC",
                    (domain,),
                )
            else:
                cursor = conn.execute(
                    "SELECT * FROM scans ORDER BY created_at DESC"
                )
            return [dict(row) for row in cursor.fetchall()]

    def get_scan(self, scan_id: str) -> Optional[dict[str, Any]]:
        """Retrieve a single scan with all its module results.

        Args:
            scan_id: UUID of the scan to retrieve.

        Returns:
            A dictionary with scan metadata and a ``"results"`` key
            containing per-module results, or ``None`` if not found.
        """
        with self._get_connection() as conn:
            scan_row = conn.execute(
                "SELECT * FROM scans WHERE id = ?", (scan_id,)
            ).fetchone()

            if scan_row is None:
                return None

            scan_data = dict(scan_row)

            result_rows = conn.execute(
                "SELECT * FROM results WHERE scan_id = ? ORDER BY start_time",
                (scan_id,),
            ).fetchall()

            scan_data["results"] = []
            for row in result_rows:
                result_dict = dict(row)
                # Deserialise JSON results
                result_dict["results_json"] = json.loads(
                    result_dict.get("results_json", "[]")
                )
                scan_data["results"].append(result_dict)

            return scan_data

    def compare_scans(
        self, scan_id_1: str, scan_id_2: str
    ) -> dict[str, Any]:
        """Compare two scans and identify new, removed, and unchanged findings.

        Results are compared per-module. A finding is considered "new" if it
        appears in scan 2 but not scan 1, and "removed" if vice-versa.

        Args:
            scan_id_1: UUID of the baseline (older) scan.
            scan_id_2: UUID of the comparison (newer) scan.

        Returns:
            Dictionary with keys ``"new"``, ``"removed"``, and
            ``"unchanged_count"``.

        Raises:
            ValueError: If either scan ID is not found.
        """
        scan_1 = self.get_scan(scan_id_1)
        scan_2 = self.get_scan(scan_id_2)

        if scan_1 is None:
            raise ValueError(f"Scan not found: {scan_id_1}")
        if scan_2 is None:
            raise ValueError(f"Scan not found: {scan_id_2}")

        def _extract_findings(scan_data: dict) -> set[str]:
            """Extract a set of serialised finding strings for comparison."""
            findings: set[str] = set()
            for result in scan_data.get("results", []):
                module = result.get("module_name", "unknown")
                items = result.get("results_json", [])
                if isinstance(items, str):
                    items = json.loads(items)
                for item in items:
                    # Create a deterministic string key for each finding
                    key = f"{module}::{json.dumps(item, sort_keys=True, default=str)}"
                    findings.add(key)
            return findings

        findings_1 = _extract_findings(scan_1)
        findings_2 = _extract_findings(scan_2)

        new_findings = findings_2 - findings_1
        removed_findings = findings_1 - findings_2
        unchanged_count = len(findings_1 & findings_2)

        def _parse_finding(key: str) -> dict[str, Any]:
            module, _, data_str = key.partition("::")
            try:
                data = json.loads(data_str)
            except json.JSONDecodeError:
                data = data_str
            return {"module": module, "data": data}

        return {
            "new": [_parse_finding(f) for f in sorted(new_findings)],
            "removed": [_parse_finding(f) for f in sorted(removed_findings)],
            "unchanged_count": unchanged_count,
            "scan_1_id": scan_id_1,
            "scan_2_id": scan_id_2,
            "scan_1_domain": scan_1.get("domain", ""),
            "scan_2_domain": scan_2.get("domain", ""),
        }

    def delete_scan(self, scan_id: str) -> bool:
        """Delete a scan and its cascading results.

        Args:
            scan_id: UUID of the scan to delete.

        Returns:
            ``True`` if a scan was deleted, ``False`` if the ID wasn't found.
        """
        with self._get_connection() as conn:
            cursor = conn.execute(
                "DELETE FROM scans WHERE id = ?", (scan_id,)
            )
            deleted = cursor.rowcount > 0

        if deleted:
            logger.info("Deleted scan '%s'.", scan_id)
        else:
            logger.warning("Scan '%s' not found for deletion.", scan_id)

        return deleted
