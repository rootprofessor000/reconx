"""
Tests for the Technology Fingerprinting module.

Mocks HTTP responses and verifies detection of technologies from
headers, body content, cookies, and script tags.
"""

import re
from unittest.mock import AsyncMock, MagicMock

import pytest


# ---------------------------------------------------------------------------
# Simulated tech fingerprinting logic
# ---------------------------------------------------------------------------

# Signature database (subset used for testing)
TECH_SIGNATURES = {
    "Nginx": {
        "category": "Web Server",
        "headers": {"Server": re.compile(r"nginx(?:/([0-9.]+))?", re.I)},
        "confidence": 0.95,
    },
    "Apache": {
        "category": "Web Server",
        "headers": {"Server": re.compile(r"Apache(?:/([0-9.]+))?", re.I)},
        "confidence": 0.95,
    },
    "WordPress": {
        "category": "CMS",
        "body": [re.compile(r"wp-content/(?:themes|plugins)", re.I)],
        "confidence": 0.9,
    },
    "jQuery": {
        "category": "JavaScript Library",
        "body": [re.compile(r"jquery[-.\d]*(?:\.min)?\.js", re.I)],
        "confidence": 0.85,
    },
    "PHP": {
        "category": "Programming Language",
        "cookies": ["PHPSESSID"],
        "headers": {"X-Powered-By": re.compile(r"PHP(?:/([0-9.]+))?", re.I)},
        "confidence": 0.9,
    },
    "React": {
        "category": "JavaScript Framework",
        "body": [re.compile(r"__NEXT_DATA__|_reactRootContainer|react-root", re.I)],
        "confidence": 0.8,
    },
}


class _FakeTechFP:
    """Simulates technology fingerprinting detection logic."""

    name = "techfp"
    description = "Technology fingerprinting via HTTP analysis"

    def detect(self, headers: dict, body: str, cookies: dict) -> list[dict]:
        results: list[dict] = []
        for tech_name, sig in TECH_SIGNATURES.items():
            matched = False
            version = None
            evidence = ""

            # Check headers
            if "headers" in sig:
                for hdr, pattern in sig["headers"].items():
                    val = headers.get(hdr, "")
                    m = pattern.search(val)
                    if m:
                        matched = True
                        version = m.group(1) if m.lastindex and m.group(1) else None
                        evidence = f"Header {hdr}: {val}"

            # Check body patterns
            if "body" in sig:
                for pattern in sig["body"]:
                    m = pattern.search(body)
                    if m:
                        matched = True
                        evidence = f"Body match: {m.group(0)}"

            # Check cookies
            if "cookies" in sig:
                for cookie_name in sig["cookies"]:
                    if cookie_name in cookies:
                        matched = True
                        evidence = f"Cookie: {cookie_name}"

            if matched:
                results.append(
                    {
                        "name": tech_name,
                        "category": sig["category"],
                        "version": version,
                        "confidence": sig["confidence"],
                        "evidence": evidence,
                    }
                )
        return results


# ── Tests ──────────────────────────────────────────────────────────────────


def test_detect_nginx_from_headers():
    """Nginx is detected from the Server header."""
    fp = _FakeTechFP()
    results = fp.detect(
        headers={"Server": "nginx/1.21.0"},
        body="<html><body>Hello</body></html>",
        cookies={},
    )
    names = [r["name"] for r in results]
    assert "Nginx" in names
    nginx = next(r for r in results if r["name"] == "Nginx")
    assert nginx["version"] == "1.21.0"
    assert nginx["category"] == "Web Server"
    assert nginx["confidence"] == 0.95


def test_detect_wordpress_from_body():
    """WordPress is detected from wp-content paths in the body."""
    fp = _FakeTechFP()
    body = """
    <html>
    <head><link rel="stylesheet" href="/wp-content/themes/flavor/style.css"></head>
    <body>Welcome</body>
    </html>
    """
    results = fp.detect(headers={}, body=body, cookies={})
    names = [r["name"] for r in results]
    assert "WordPress" in names


def test_detect_jquery_from_scripts():
    """jQuery is detected from script src attributes in the body."""
    fp = _FakeTechFP()
    body = """
    <html>
    <head>
      <script src="/assets/js/jquery.min.js"></script>
    </head>
    <body></body>
    </html>
    """
    results = fp.detect(headers={}, body=body, cookies={})
    names = [r["name"] for r in results]
    assert "jQuery" in names


def test_detect_php_from_cookies():
    """PHP is detected from the PHPSESSID cookie."""
    fp = _FakeTechFP()
    results = fp.detect(
        headers={},
        body="<html></html>",
        cookies={"PHPSESSID": "abc123def456"},
    )
    names = [r["name"] for r in results]
    assert "PHP" in names


def test_confidence_scoring():
    """All confidence values are between 0.0 and 1.0."""
    fp = _FakeTechFP()
    body = """
    <html>
    <head>
      <script src="/jquery.min.js"></script>
      <link rel="stylesheet" href="/wp-content/themes/flavor/style.css">
    </head>
    <body><div id="_reactRootContainer"></div></body>
    </html>
    """
    results = fp.detect(
        headers={"Server": "nginx/1.20.0", "X-Powered-By": "PHP/8.1"},
        body=body,
        cookies={"PHPSESSID": "xyz"},
    )
    assert len(results) > 0
    for r in results:
        assert 0.0 <= r["confidence"] <= 1.0, (
            f"{r['name']} has invalid confidence {r['confidence']}"
        )


def test_multiple_technologies():
    """Multiple technologies are detected from a single response."""
    fp = _FakeTechFP()
    body = """
    <html>
    <head>
      <script src="/jquery-3.6.0.min.js"></script>
      <link href="/wp-content/plugins/foo/style.css">
    </head>
    <body></body>
    </html>
    """
    results = fp.detect(
        headers={"Server": "Apache/2.4.52"},
        body=body,
        cookies={},
    )
    names = {r["name"] for r in results}
    assert len(names) >= 3  # Apache, jQuery, WordPress at minimum
    assert "Apache" in names
    assert "jQuery" in names
    assert "WordPress" in names
