"""
JSON Reporter — Generates pretty-printed JSON reports from scan results.
"""

import json
import os
from datetime import datetime
from pathlib import Path
from typing import Any

from reconx.core.models import ScanReport


class _DateTimeEncoder(json.JSONEncoder):
    """Custom JSON encoder that handles datetime objects."""

    def default(self, obj: Any) -> Any:
        if isinstance(obj, datetime):
            return obj.isoformat()
        return super().default(obj)


class JSONReporter:
    """Generate a JSON report from a ScanReport."""

    def generate(self, report: ScanReport, output_dir: str) -> str:
        """Serialize the scan report to a pretty-printed JSON file.

        Args:
            report: The completed ScanReport instance.
            output_dir: Directory to write the JSON file into.

        Returns:
            Absolute path to the generated JSON file.
        """
        os.makedirs(output_dir, exist_ok=True)

        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"reconx_{report.target.domain}_{timestamp}.json"
        filepath = os.path.join(output_dir, filename)

        data = report.model_dump()

        # Add convenience metadata
        data["_meta"] = {
            "generator": "ReconX",
            "version": "1.0.0",
            "generated_at": datetime.now().isoformat(),
            "report_format": "json",
        }

        with open(filepath, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, cls=_DateTimeEncoder, ensure_ascii=False)

        return str(Path(filepath).resolve())
