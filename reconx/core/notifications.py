"""Notification hooks for ReconX.

Sends scan-completion summaries to Slack, Discord, or a generic webhook so
that findings surface in chat/automation without polling reports.

DISCLAIMER — ETHICAL USE ONLY
------------------------------
ReconX is for **authorized** security testing only.  Ensure any channel you
forward findings to is permitted to receive them under your engagement rules.
"""

from __future__ import annotations

import json
import logging
import urllib.error
import urllib.request
from typing import Any, Optional

logger = logging.getLogger("reconx.notifications")

#: Ordered severities from most to least critical.
_SEVERITY_ORDER: list[str] = ["critical", "high", "medium", "low", "info"]
_SEVERITY_RANK: dict[str, int] = {s: i for i, s in enumerate(_SEVERITY_ORDER)}
_SEVERITY_EMOJI: dict[str, str] = {
    "critical": "🟥",
    "high": "🟧",
    "medium": "🟨",
    "low": "🟦",
    "info": "⬜",
}


def _field(obj: Any, name: str, default: Any = None) -> Any:
    """Read *name* from a model object or a plain dict."""
    if isinstance(obj, dict):
        return obj.get(name, default)
    return getattr(obj, name, default)


class Notifier:
    """Dispatch scan summaries to one or more chat/webhook destinations.

    Args:
        slack_webhook: Slack incoming-webhook URL.
        discord_webhook: Discord webhook URL.
        webhook: Generic webhook URL (receives the full JSON summary).
        min_severity: Only notify when at least one finding meets this
            severity threshold (one of critical/high/medium/low/info).
        timeout: HTTP timeout for each POST, in seconds.
    """

    def __init__(
        self,
        slack_webhook: Optional[str] = None,
        discord_webhook: Optional[str] = None,
        webhook: Optional[str] = None,
        min_severity: str = "info",
        timeout: int = 10,
    ) -> None:
        self.slack_webhook = slack_webhook or None
        self.discord_webhook = discord_webhook or None
        self.webhook = webhook or None
        self.min_severity = (min_severity or "info").lower()
        self.timeout = timeout

    # -- public API ----------------------------------------------------------

    @property
    def enabled(self) -> bool:
        """Whether any destination is configured."""
        return bool(self.slack_webhook or self.discord_webhook or self.webhook)

    def severity_counts(self, report: Any) -> dict[str, int]:
        """Tally findings by severity across every module result."""
        counts: dict[str, int] = {s: 0 for s in _SEVERITY_ORDER}
        for module in getattr(report, "module_results", []) or []:
            for finding in getattr(module, "results", []) or []:
                sev = str(_field(finding, "severity", "") or "").lower()
                if sev in counts:
                    counts[sev] += 1
        return counts

    def notify_scan_complete(self, report: Any, report_paths: Optional[list[str]] = None) -> list[str]:
        """Send a scan-completion summary to all configured destinations.

        Args:
            report: The completed :class:`ScanReport`.
            report_paths: Optional list of generated report file paths.

        Returns:
            List of destination names that were notified successfully.
        """
        if not self.enabled:
            return []

        counts = self.severity_counts(report)
        total_findings = getattr(report, "total_findings", 0) or sum(counts.values())

        # Respect the severity threshold (but always allow info-level sends).
        if not self._should_send(counts, total_findings):
            logger.info("Notifier: no findings meet min_severity=%s — skipping.", self.min_severity)
            return []

        sent: list[str] = []
        text = self._build_text(report, counts, total_findings, report_paths)

        if self.slack_webhook and self._post_json(self.slack_webhook, {"text": text}):
            sent.append("slack")
        if self.discord_webhook and self._post_json(self.discord_webhook, {"content": text[:1900]}):
            sent.append("discord")
        if self.webhook and self._post_json(
            self.webhook, self._build_payload(report, counts, total_findings, report_paths)
        ):
            sent.append("webhook")
        return sent

    # -- internals -----------------------------------------------------------

    def _should_send(self, counts: dict[str, int], total_findings: int) -> bool:
        threshold = _SEVERITY_RANK.get(self.min_severity, len(_SEVERITY_ORDER))
        if any(count and _SEVERITY_RANK[sev] <= threshold for sev, count in counts.items()):
            return True
        # No explicit-severity findings matched; allow info-threshold sends
        # whenever the scan produced any findings at all.
        return self.min_severity == "info" and total_findings > 0

    def _build_text(
        self,
        report: Any,
        counts: dict[str, int],
        total_findings: int,
        report_paths: Optional[list[str]],
    ) -> str:
        domain = _field(getattr(report, "target", None), "domain", "unknown")
        duration = getattr(report, "duration_seconds", 0.0)
        sev_line = "  ".join(
            f"{_SEVERITY_EMOJI[s]} {s}: {counts[s]}" for s in _SEVERITY_ORDER if counts[s]
        ) or "no severity-rated findings"

        lines = [
            f"🔍 *ReconX scan complete* — `{domain}`",
            f"Findings: *{total_findings}*  |  Duration: {duration:.1f}s",
            sev_line,
        ]

        # Highlight up to 5 of the most severe findings.
        top = self._top_findings(report, limit=5)
        if top:
            lines.append("Top findings:")
            lines.extend(f"  • {t}" for t in top)

        if report_paths:
            lines.append("Reports: " + ", ".join(p.split("/")[-1] for p in report_paths))
        return "\n".join(lines)

    def _top_findings(self, report: Any, limit: int = 5) -> list[str]:
        scored: list[tuple[int, str]] = []
        for module in getattr(report, "module_results", []) or []:
            mname = getattr(module, "module_name", "?")
            for finding in getattr(module, "results", []) or []:
                sev = str(_field(finding, "severity", "") or "").lower()
                rank = _SEVERITY_RANK.get(sev, len(_SEVERITY_ORDER))
                label = (
                    _field(finding, "url")
                    or _field(finding, "subdomain")
                    or _field(finding, "name")
                    or _field(finding, "path")
                    or _field(finding, "value")
                    or ""
                )
                sev_tag = f"[{sev}] " if sev else ""
                scored.append((rank, f"{sev_tag}{mname}: {str(label)[:80]}"))
        scored.sort(key=lambda x: x[0])
        return [s for _, s in scored[:limit]]

    def _build_payload(
        self,
        report: Any,
        counts: dict[str, int],
        total_findings: int,
        report_paths: Optional[list[str]],
    ) -> dict[str, Any]:
        domain = _field(getattr(report, "target", None), "domain", "unknown")
        return {
            "event": "scan_complete",
            "tool": "ReconX",
            "target": domain,
            "scan_id": getattr(report, "scan_id", ""),
            "total_findings": total_findings,
            "severity_counts": counts,
            "duration_seconds": round(getattr(report, "duration_seconds", 0.0), 2),
            "modules_run": len(getattr(report, "module_results", []) or []),
            "report_paths": report_paths or [],
            "top_findings": self._top_findings(report, limit=10),
        }

    def _post_json(self, url: str, payload: dict[str, Any]) -> bool:
        """POST *payload* as JSON to *url*. Returns success."""
        try:
            data = json.dumps(payload).encode("utf-8")
            req = urllib.request.Request(
                url,
                data=data,
                headers={"Content-Type": "application/json", "User-Agent": "ReconX"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:  # noqa: S310
                ok = 200 <= resp.status < 300
                if not ok:
                    logger.warning("Notifier POST to %s returned HTTP %s", url, resp.status)
                return ok
        except urllib.error.URLError as exc:
            logger.warning("Notifier POST to %s failed: %s", url, exc)
        except Exception as exc:  # noqa: BLE001
            logger.warning("Notifier POST to %s errored: %s", url, exc)
        return False

    @classmethod
    def from_config(cls, notifications: dict[str, Any]) -> "Notifier":
        """Build a Notifier from a ``notifications`` config mapping."""
        notifications = notifications or {}
        return cls(
            slack_webhook=notifications.get("slack_webhook"),
            discord_webhook=notifications.get("discord_webhook"),
            webhook=notifications.get("webhook"),
            min_severity=str(notifications.get("min_severity", "info")),
            timeout=int(notifications.get("timeout", 10)),
        )
