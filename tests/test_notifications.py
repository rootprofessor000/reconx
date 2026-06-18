"""Tests for the ReconX notification hooks (Slack / Discord / webhook).

All HTTP POSTs are mocked so these run fully offline.
"""

from datetime import datetime, timezone
from unittest.mock import patch

import pytest

from reconx.core.models import (
    CmdInjectionResult,
    HeadersResult,
    ModuleResult,
    ScanReport,
    Target,
    WAFResult,
)
from reconx.core.notifications import Notifier


def _report(findings_by_module):
    now = datetime.now(timezone.utc)
    mods = [
        ModuleResult(
            module_name=name,
            results=results,
            start_time=now,
            end_time=now,
            result_count=len(results),
        )
        for name, results in findings_by_module.items()
    ]
    total = sum(m.result_count for m in mods)
    return ScanReport(
        target=Target(domain="example.com"),
        module_results=mods,
        start_time=now,
        end_time=now,
        total_findings=total,
        scan_id="testscan01",
    )


def test_disabled_when_no_destinations():
    n = Notifier()
    assert n.enabled is False
    assert n.notify_scan_complete(_report({})) == []


def test_severity_counts():
    report = _report({
        "cmdinjection": [
            CmdInjectionResult(url="https://x", parameter="cmd", payload=";id", evidence="root", severity="critical"),
        ],
        "waf": [WAFResult(url="https://x", waf_name="Cloudflare", confidence="high")],
        "headers": [HeadersResult(url="https://x", grade="F", score=10)],
    })
    n = Notifier(slack_webhook="https://hooks.slack.com/services/x")
    counts = n.severity_counts(report)
    assert counts["critical"] == 1
    # WAFResult/HeadersResult have no `severity` field -> not counted by severity
    assert sum(counts.values()) == 1


def test_slack_post_invoked():
    report = _report({
        "cmdinjection": [
            CmdInjectionResult(url="https://x", parameter="cmd", payload=";id", evidence="root", severity="critical"),
        ],
    })
    n = Notifier(slack_webhook="https://hooks.slack.com/services/x")
    with patch.object(Notifier, "_post_json", return_value=True) as mock_post:
        sent = n.notify_scan_complete(report, ["/tmp/r.json"])
    assert sent == ["slack"]
    assert mock_post.call_count == 1
    url, payload = mock_post.call_args[0]
    assert "slack" in url
    assert "text" in payload
    assert "example.com" in payload["text"]


def test_all_channels_posted():
    report = _report({
        "cmdinjection": [
            CmdInjectionResult(url="https://x", parameter="cmd", payload=";id", evidence="x", severity="high"),
        ],
    })
    n = Notifier(
        slack_webhook="https://hooks.slack.com/x",
        discord_webhook="https://discord.com/api/webhooks/x",
        webhook="https://example.org/hook",
    )
    with patch.object(Notifier, "_post_json", return_value=True):
        sent = n.notify_scan_complete(report)
    assert set(sent) == {"slack", "discord", "webhook"}


def test_min_severity_threshold_blocks_low():
    # Only an info/low finding present, but threshold is "high" -> no send.
    report = _report({
        "waf": [WAFResult(url="https://x", waf_name="Cloudflare", confidence="low")],
    })
    n = Notifier(slack_webhook="https://hooks.slack.com/x", min_severity="high")
    with patch.object(Notifier, "_post_json", return_value=True) as mock_post:
        sent = n.notify_scan_complete(report)
    assert sent == []
    mock_post.assert_not_called()


def test_min_severity_threshold_allows_critical():
    report = _report({
        "cmdinjection": [
            CmdInjectionResult(url="https://x", parameter="cmd", payload=";id", evidence="x", severity="critical"),
        ],
    })
    n = Notifier(webhook="https://example.org/hook", min_severity="high")
    with patch.object(Notifier, "_post_json", return_value=True) as mock_post:
        sent = n.notify_scan_complete(report)
    assert sent == ["webhook"]
    # generic webhook gets the structured payload
    _, payload = mock_post.call_args[0]
    assert payload["event"] == "scan_complete"
    assert payload["severity_counts"]["critical"] == 1
    assert payload["target"] == "example.com"


def test_from_config():
    n = Notifier.from_config({
        "slack_webhook": "https://hooks.slack.com/x",
        "min_severity": "medium",
        "timeout": 5,
    })
    assert n.slack_webhook == "https://hooks.slack.com/x"
    assert n.min_severity == "medium"
    assert n.timeout == 5
    assert n.enabled is True


def test_post_failure_excluded_from_sent():
    report = _report({
        "cmdinjection": [
            CmdInjectionResult(url="https://x", parameter="cmd", payload=";id", evidence="x", severity="critical"),
        ],
    })
    n = Notifier(slack_webhook="https://hooks.slack.com/x", discord_webhook="https://discord.com/api/webhooks/x")
    # Slack succeeds, Discord fails.
    with patch.object(Notifier, "_post_json", side_effect=[True, False]):
        sent = n.notify_scan_complete(report)
    assert sent == ["slack"]
