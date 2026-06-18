"""
ReconX — Nuclei-Style Template Scanner Module
==============================================

A template-based vulnerability scanner that checks for common CVEs,
misconfigurations, exposed admin panels, and information-disclosure
endpoints.  Inspired by ProjectDiscovery's Nuclei but implemented as a
lightweight, self-contained ReconX module with 30 built-in detection
templates.

⚠️  ETHICAL DISCLAIMER
─────────────────────
This module is provided **strictly for authorised security assessments**.
You MUST obtain explicit, written permission from the asset owner before
running any scan.  Unauthorised scanning may violate local, national, or
international law (e.g. CFAA, CMA, EU Directive 2013/40).  The authors
accept **no liability** for misuse.

Copyright © 2024-2026 ReconX Contributors — MIT License
"""

from __future__ import annotations

import asyncio
import re
from datetime import datetime, timezone
from typing import Any, Optional

from reconx.core.logger import get_module_logger
from reconx.core.models import ModuleResult, NucleiResult
from reconx.modules.base import ReconModule
from reconx.utils.network import fetch_url

# ──────────────────────────────────────────────────────────────────────
# Type aliases for readability
# ──────────────────────────────────────────────────────────────────────
Matcher = dict[str, Any]
TemplateRequest = dict[str, Any]
Template = dict[str, Any]

logger = get_module_logger(__name__)

# ======================================================================
#  BUILT-IN TEMPLATES  (30 total, across 3 categories)
# ======================================================================

# ── Category 1: Exposed Panels & Admin Interfaces (10) ───────────────

_PANELS_TEMPLATES: list[Template] = [
    # 1 — WordPress Login
    {
        "id": "wordpress-login",
        "name": "WordPress Login Panel",
        "severity": "info",
        "cve": None,
        "cwe": None,
        "reference": "https://wordpress.org/",
        "requests": [
            {
                "method": "GET",
                "path": "/wp-login.php",
                "headers": {},
                "matchers": [
                    {"type": "status", "value": 200},
                    {"type": "body", "pattern": r"<form[^>]*wp-login"},
                ],
                "matcher_condition": "and",
            }
        ],
    },
    # 2 — phpMyAdmin
    {
        "id": "phpmyadmin-panel",
        "name": "phpMyAdmin Panel",
        "severity": "medium",
        "cve": None,
        "cwe": "CWE-200",
        "reference": "https://www.phpmyadmin.net/",
        "requests": [
            {
                "method": "GET",
                "path": "/phpmyadmin/",
                "headers": {},
                "matchers": [
                    {"type": "status", "value": 200},
                    {"type": "body", "pattern": r"phpMyAdmin"},
                ],
                "matcher_condition": "and",
            }
        ],
    },
    # 3 — Adminer
    {
        "id": "adminer-panel",
        "name": "Adminer Database Manager",
        "severity": "medium",
        "cve": None,
        "cwe": "CWE-200",
        "reference": "https://www.adminer.org/",
        "requests": [
            {
                "method": "GET",
                "path": "/adminer.php",
                "headers": {},
                "matchers": [
                    {"type": "status", "value": 200},
                    {"type": "body", "pattern": r"Adminer"},
                ],
                "matcher_condition": "and",
            }
        ],
    },
    # 4 — Grafana
    {
        "id": "grafana-panel",
        "name": "Grafana Dashboard",
        "severity": "low",
        "cve": None,
        "cwe": None,
        "reference": "https://grafana.com/",
        "requests": [
            {
                "method": "GET",
                "path": "/login",
                "headers": {},
                "matchers": [
                    {"type": "status", "value": 200},
                    {"type": "body", "pattern": r"Grafana"},
                ],
                "matcher_condition": "and",
            }
        ],
    },
    # 5 — Kibana
    {
        "id": "kibana-panel",
        "name": "Kibana Dashboard",
        "severity": "low",
        "cve": None,
        "cwe": None,
        "reference": "https://www.elastic.co/kibana",
        "requests": [
            {
                "method": "GET",
                "path": "/app/kibana",
                "headers": {},
                "matchers": [
                    {"type": "status", "value": 200},
                    {"type": "body", "pattern": r"kibana"},
                ],
                "matcher_condition": "and",
            }
        ],
    },
    # 6 — Jenkins
    {
        "id": "jenkins-panel",
        "name": "Jenkins CI Panel",
        "severity": "medium",
        "cve": None,
        "cwe": "CWE-200",
        "reference": "https://www.jenkins.io/",
        "requests": [
            {
                "method": "GET",
                "path": "/login",
                "headers": {},
                "matchers": [
                    {"type": "status", "value": 200},
                    {"type": "body", "pattern": r"Jenkins"},
                    {"type": "header", "name": "X-Jenkins", "pattern": r".+"},
                ],
                "matcher_condition": "and",
            }
        ],
    },
    # 7 — Prometheus Metrics
    {
        "id": "prometheus-metrics",
        "name": "Prometheus Metrics Endpoint",
        "severity": "medium",
        "cve": None,
        "cwe": "CWE-200",
        "reference": "https://prometheus.io/",
        "requests": [
            {
                "method": "GET",
                "path": "/metrics",
                "headers": {},
                "matchers": [
                    {"type": "status", "value": 200},
                    {"type": "body", "pattern": r"(?:process_cpu_seconds_total|go_goroutines|promhttp_)"},
                ],
                "matcher_condition": "and",
            }
        ],
    },
    # 8 — Spring Boot Actuator /actuator/env
    {
        "id": "spring-actuator-env",
        "name": "Spring Boot Actuator Environment",
        "severity": "high",
        "cve": None,
        "cwe": "CWE-200",
        "reference": "https://docs.spring.io/spring-boot/docs/current/reference/html/actuator.html",
        "requests": [
            {
                "method": "GET",
                "path": "/actuator/env",
                "headers": {},
                "matchers": [
                    {"type": "status", "value": 200},
                    {"type": "body", "pattern": r'"propertySources"'},
                ],
                "matcher_condition": "and",
            }
        ],
    },
    # 9 — Laravel .env
    {
        "id": "laravel-env",
        "name": "Laravel Environment File Exposure",
        "severity": "critical",
        "cve": None,
        "cwe": "CWE-538",
        "reference": "https://laravel.com/docs/configuration",
        "requests": [
            {
                "method": "GET",
                "path": "/.env",
                "headers": {},
                "matchers": [
                    {"type": "status", "value": 200},
                    {"type": "body", "pattern": r"APP_KEY\s*="},
                ],
                "matcher_condition": "and",
            }
        ],
    },
    # 10 — Django Debug Page
    {
        "id": "django-debug",
        "name": "Django Debug Page Enabled",
        "severity": "high",
        "cve": None,
        "cwe": "CWE-215",
        "reference": "https://docs.djangoproject.com/en/stable/ref/settings/#debug",
        "requests": [
            {
                "method": "GET",
                "path": "/nonexistent-path-that-triggers-debug-404",
                "headers": {},
                "matchers": [
                    {"type": "body", "pattern": r"(?:You're seeing this error because you have|Django tried these URL patterns)"},
                ],
                "matcher_condition": "and",
            }
        ],
    },
]

# ── Category 2: Information Disclosure (10) ──────────────────────────

_DISCLOSURE_TEMPLATES: list[Template] = [
    # 11 — .git/config
    {
        "id": "git-config-exposure",
        "name": "Git Configuration Exposure",
        "severity": "high",
        "cve": None,
        "cwe": "CWE-538",
        "reference": "https://git-scm.com/docs/git-config",
        "requests": [
            {
                "method": "GET",
                "path": "/.git/config",
                "headers": {},
                "matchers": [
                    {"type": "status", "value": 200},
                    {"type": "body", "pattern": r"\[(?:core|remote|branch)[\s\]]"},
                ],
                "matcher_condition": "and",
            }
        ],
    },
    # 12 — .env File
    {
        "id": "dotenv-file",
        "name": "Dotenv File Exposure",
        "severity": "high",
        "cve": None,
        "cwe": "CWE-538",
        "reference": "https://owasp.org/www-project-web-security-testing-guide/",
        "requests": [
            {
                "method": "GET",
                "path": "/.env",
                "headers": {},
                "matchers": [
                    {"type": "status", "value": 200},
                    {"type": "body", "pattern": r"(?:DB_PASSWORD|SECRET_KEY|API_KEY|DATABASE_URL)\s*="},
                ],
                "matcher_condition": "and",
            }
        ],
    },
    # 13 — .DS_Store
    {
        "id": "ds-store-exposure",
        "name": "macOS .DS_Store File Exposure",
        "severity": "low",
        "cve": None,
        "cwe": "CWE-538",
        "reference": "https://en.wikipedia.org/wiki/.DS_Store",
        "requests": [
            {
                "method": "GET",
                "path": "/.DS_Store",
                "headers": {},
                "matchers": [
                    {"type": "status", "value": 200},
                    {"type": "body", "pattern": r"\x00\x00\x00\x01Bud1"},
                ],
                "matcher_condition": "and",
            }
        ],
    },
    # 14 — phpinfo()
    {
        "id": "phpinfo-exposure",
        "name": "PHP Info Page Exposure",
        "severity": "medium",
        "cve": None,
        "cwe": "CWE-200",
        "reference": "https://www.php.net/manual/en/function.phpinfo.php",
        "requests": [
            {
                "method": "GET",
                "path": "/phpinfo.php",
                "headers": {},
                "matchers": [
                    {"type": "status", "value": 200},
                    {"type": "body", "pattern": r"PHP Version"},
                    {"type": "body", "pattern": r"phpinfo\(\)"},
                ],
                "matcher_condition": "and",
            }
        ],
    },
    # 15 — Apache server-status
    {
        "id": "apache-server-status",
        "name": "Apache Server-Status Exposed",
        "severity": "medium",
        "cve": None,
        "cwe": "CWE-200",
        "reference": "https://httpd.apache.org/docs/2.4/mod/mod_status.html",
        "requests": [
            {
                "method": "GET",
                "path": "/server-status",
                "headers": {},
                "matchers": [
                    {"type": "status", "value": 200},
                    {"type": "body", "pattern": r"Apache Server Status"},
                ],
                "matcher_condition": "and",
            }
        ],
    },
    # 16 — .htpasswd
    {
        "id": "htpasswd-exposure",
        "name": "htpasswd File Exposure",
        "severity": "critical",
        "cve": None,
        "cwe": "CWE-538",
        "reference": "https://httpd.apache.org/docs/2.4/programs/htpasswd.html",
        "requests": [
            {
                "method": "GET",
                "path": "/.htpasswd",
                "headers": {},
                "matchers": [
                    {"type": "status", "value": 200},
                    {"type": "body", "pattern": r"[a-zA-Z0-9_-]+:\$(?:apr1|2[aby])\$"},
                ],
                "matcher_condition": "and",
            }
        ],
    },
    # 17 — crossdomain.xml (Permissive)
    {
        "id": "crossdomain-xml-permissive",
        "name": "Permissive crossdomain.xml Policy",
        "severity": "medium",
        "cve": None,
        "cwe": "CWE-942",
        "reference": "https://owasp.org/www-project-web-security-testing-guide/",
        "requests": [
            {
                "method": "GET",
                "path": "/crossdomain.xml",
                "headers": {},
                "matchers": [
                    {"type": "status", "value": 200},
                    {"type": "body", "pattern": r'domain="\*"'},
                ],
                "matcher_condition": "and",
            }
        ],
    },
    # 18 — Swagger / OpenAPI
    {
        "id": "swagger-openapi",
        "name": "Swagger / OpenAPI Specification Exposed",
        "severity": "info",
        "cve": None,
        "cwe": None,
        "reference": "https://swagger.io/",
        "requests": [
            {
                "method": "GET",
                "path": "/swagger/v1/swagger.json",
                "headers": {},
                "matchers": [
                    {"type": "status", "value": 200},
                    {"type": "body", "pattern": r'"(?:openapi|swagger)"'},
                ],
                "matcher_condition": "and",
            }
        ],
    },
    # 19 — GraphQL Introspection
    {
        "id": "graphql-introspection",
        "name": "GraphQL Introspection Enabled",
        "severity": "medium",
        "cve": None,
        "cwe": "CWE-200",
        "reference": "https://graphql.org/learn/introspection/",
        "requests": [
            {
                "method": "GET",
                "path": "/graphql?query=%7B__schema%7BqueryType%7Bname%7D%7D%7D",
                "headers": {"Content-Type": "application/json"},
                "matchers": [
                    {"type": "status", "value": 200},
                    {"type": "body", "pattern": r'"__schema"'},
                ],
                "matcher_condition": "and",
            }
        ],
    },
    # 20 — HTTP TRACE Method
    {
        "id": "http-trace-method",
        "name": "HTTP TRACE Method Enabled",
        "severity": "low",
        "cve": None,
        "cwe": "CWE-693",
        "reference": "https://owasp.org/www-community/attacks/Cross_Site_Tracing",
        "requests": [
            {
                "method": "TRACE",
                "path": "/",
                "headers": {},
                "matchers": [
                    {"type": "status", "value": 200},
                    {"type": "body", "pattern": r"TRACE / HTTP"},
                ],
                "matcher_condition": "and",
            }
        ],
    },
]

# ── Category 3: Known Vulnerabilities & Misconfigurations (10) ───────

_VULNS_TEMPLATES: list[Template] = [
    # 21 — Spring Boot Actuator Health
    {
        "id": "spring-actuator-health",
        "name": "Spring Boot Actuator Health Endpoint",
        "severity": "info",
        "cve": None,
        "cwe": None,
        "reference": "https://docs.spring.io/spring-boot/docs/current/reference/html/actuator.html",
        "requests": [
            {
                "method": "GET",
                "path": "/actuator/health",
                "headers": {},
                "matchers": [
                    {"type": "status", "value": 200},
                    {"type": "body", "pattern": r'"status"\s*:\s*"UP"'},
                ],
                "matcher_condition": "and",
            }
        ],
    },
    # 22 — Log4Shell Indicator (CVE-2021-44228)
    {
        "id": "log4shell-indicator",
        "name": "Log4Shell (CVE-2021-44228) Indicator",
        "severity": "critical",
        "cve": "CVE-2021-44228",
        "cwe": "CWE-917",
        "reference": "https://nvd.nist.gov/vuln/detail/CVE-2021-44228",
        "requests": [
            {
                "method": "GET",
                "path": "/",
                "headers": {
                    "X-Api-Version": "${jndi:ldap://127.0.0.1/a}",
                    "User-Agent": "${jndi:ldap://127.0.0.1/a}",
                },
                "matchers": [
                    {"type": "status", "value": 200},
                    {"type": "header", "name": "X-Served-By", "pattern": r".+"},
                    {
                        "type": "negative_body",
                        "pattern": r"\$\{jndi:",
                    },
                ],
                "matcher_condition": "or",
            }
        ],
    },
    # 23 — Nginx Off-By-Slash
    {
        "id": "nginx-off-by-slash",
        "name": "Nginx Off-By-Slash Path Traversal",
        "severity": "high",
        "cve": None,
        "cwe": "CWE-22",
        "reference": "https://blog.detectify.com/2020/11/10/common-nginx-misconfigurations/",
        "requests": [
            {
                "method": "GET",
                "path": "/static../etc/passwd",
                "headers": {},
                "matchers": [
                    {"type": "status", "value": 200},
                    {"type": "body", "pattern": r"root:.*:0:0:"},
                ],
                "matcher_condition": "and",
            }
        ],
    },
    # 24 — Open Redirect
    {
        "id": "open-redirect",
        "name": "Open Redirect Detection",
        "severity": "medium",
        "cve": None,
        "cwe": "CWE-601",
        "reference": "https://owasp.org/www-project-web-security-testing-guide/",
        "requests": [
            {
                "method": "GET",
                "path": "/redirect?url=https://evil.com",
                "headers": {},
                "matchers": [
                    {"type": "status", "value": 302},
                    {"type": "header", "name": "Location", "pattern": r"https://evil\.com"},
                ],
                "matcher_condition": "and",
            }
        ],
    },
    # 25 — Host Header Injection
    {
        "id": "host-header-injection",
        "name": "Host Header Injection",
        "severity": "medium",
        "cve": None,
        "cwe": "CWE-644",
        "reference": "https://owasp.org/www-project-web-security-testing-guide/",
        "requests": [
            {
                "method": "GET",
                "path": "/",
                "headers": {"Host": "evil.com"},
                "matchers": [
                    {"type": "body", "pattern": r"evil\.com"},
                ],
                "matcher_condition": "and",
            }
        ],
    },
    # 26 — CORS Wildcard with Credentials
    {
        "id": "cors-wildcard-credentials",
        "name": "CORS Wildcard with Credentials Allowed",
        "severity": "high",
        "cve": None,
        "cwe": "CWE-942",
        "reference": "https://portswigger.net/web-security/cors",
        "requests": [
            {
                "method": "GET",
                "path": "/",
                "headers": {"Origin": "https://evil.com"},
                "matchers": [
                    {
                        "type": "header",
                        "name": "Access-Control-Allow-Origin",
                        "pattern": r"(?:\*|https://evil\.com)",
                    },
                    {
                        "type": "header",
                        "name": "Access-Control-Allow-Credentials",
                        "pattern": r"true",
                    },
                ],
                "matcher_condition": "and",
            }
        ],
    },
    # 27 — Cookie Without HttpOnly Flag
    {
        "id": "cookie-no-httponly",
        "name": "Cookie Without HttpOnly Flag",
        "severity": "low",
        "cve": None,
        "cwe": "CWE-1004",
        "reference": "https://owasp.org/www-community/HttpOnly",
        "requests": [
            {
                "method": "GET",
                "path": "/",
                "headers": {},
                "matchers": [
                    {
                        "type": "header",
                        "name": "Set-Cookie",
                        "pattern": r"^(?!.*[Hh]ttp[Oo]nly).*$",
                    },
                ],
                "matcher_condition": "and",
            }
        ],
    },
    # 28 — Cookie Without Secure Flag
    {
        "id": "cookie-no-secure",
        "name": "Cookie Without Secure Flag",
        "severity": "low",
        "cve": None,
        "cwe": "CWE-614",
        "reference": "https://owasp.org/www-community/controls/SecureCookieAttribute",
        "requests": [
            {
                "method": "GET",
                "path": "/",
                "headers": {},
                "matchers": [
                    {
                        "type": "header",
                        "name": "Set-Cookie",
                        "pattern": r"^(?!.*[Ss]ecure).*$",
                    },
                ],
                "matcher_condition": "and",
            }
        ],
    },
    # 29 — Spring Boot Actuator Info
    {
        "id": "spring-actuator-info",
        "name": "Spring Boot Actuator Info Endpoint",
        "severity": "low",
        "cve": None,
        "cwe": "CWE-200",
        "reference": "https://docs.spring.io/spring-boot/docs/current/reference/html/actuator.html",
        "requests": [
            {
                "method": "GET",
                "path": "/actuator/info",
                "headers": {},
                "matchers": [
                    {"type": "status", "value": 200},
                    {"type": "body", "pattern": r"^\{.*\}$"},
                ],
                "matcher_condition": "and",
            }
        ],
    },
    # 30 — Missing HSTS Header
    {
        "id": "missing-hsts",
        "name": "Missing HTTP Strict Transport Security Header",
        "severity": "low",
        "cve": None,
        "cwe": "CWE-523",
        "reference": "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security",
        "requests": [
            {
                "method": "GET",
                "path": "/",
                "headers": {},
                "matchers": [
                    {"type": "status", "value": 200},
                    {
                        "type": "negative_header",
                        "name": "Strict-Transport-Security",
                        "pattern": r"max-age=",
                    },
                ],
                "matcher_condition": "and",
            }
        ],
    },
]

# ── Merged master template list ──────────────────────────────────────

BUILT_IN_TEMPLATES: list[Template] = (
    _PANELS_TEMPLATES + _DISCLOSURE_TEMPLATES + _VULNS_TEMPLATES
)

assert len(BUILT_IN_TEMPLATES) == 30, (  # noqa: S101
    f"Expected 30 templates, got {len(BUILT_IN_TEMPLATES)}"
)


# ======================================================================
#  Template Matching Engine
# ======================================================================


def _match_status(matcher: Matcher, status_code: int) -> bool:
    """Return *True* when the HTTP status code equals the expected value."""
    return status_code == matcher["value"]


def _match_body(matcher: Matcher, body: str) -> bool:
    """Return *True* when the response body matches a regex pattern."""
    try:
        return bool(re.search(matcher["pattern"], body, re.DOTALL | re.IGNORECASE))
    except re.error:
        logger.warning("Invalid regex in body matcher: %s", matcher["pattern"])
        return False


def _match_negative_body(matcher: Matcher, body: str) -> bool:
    """Return *True* when the response body does **not** match a regex."""
    try:
        return not re.search(matcher["pattern"], body, re.DOTALL | re.IGNORECASE)
    except re.error:
        logger.warning("Invalid regex in negative_body matcher: %s", matcher["pattern"])
        return False


def _match_header(matcher: Matcher, headers: dict[str, str]) -> bool:
    """Return *True* when a specific response header matches a regex."""
    header_name: str = matcher["name"]
    # Case-insensitive header lookup
    header_value: Optional[str] = None
    for key, val in headers.items():
        if key.lower() == header_name.lower():
            header_value = val
            break

    if header_value is None:
        return False
    try:
        return bool(re.search(matcher["pattern"], header_value, re.IGNORECASE))
    except re.error:
        logger.warning("Invalid regex in header matcher: %s", matcher["pattern"])
        return False


def _match_negative_header(matcher: Matcher, headers: dict[str, str]) -> bool:
    """Return *True* when a header is absent **or** does not match a regex.

    Useful for detecting *missing* security headers (e.g. HSTS).
    """
    header_name: str = matcher["name"]
    header_value: Optional[str] = None
    for key, val in headers.items():
        if key.lower() == header_name.lower():
            header_value = val
            break

    if header_value is None:
        return True  # Header absent → condition satisfied
    try:
        return not re.search(matcher["pattern"], header_value, re.IGNORECASE)
    except re.error:
        logger.warning("Invalid regex in negative_header matcher: %s", matcher["pattern"])
        return False


def _match_body_length_gt(matcher: Matcher, body: str) -> bool:
    """Return *True* when the body length exceeds a minimum threshold."""
    return len(body) > int(matcher["value"])


# Dispatcher mapping matcher type → evaluation function
_MATCHER_DISPATCH: dict[str, Any] = {
    "status": lambda m, sc, body, hdrs: _match_status(m, sc),
    "body": lambda m, sc, body, hdrs: _match_body(m, body),
    "negative_body": lambda m, sc, body, hdrs: _match_negative_body(m, body),
    "header": lambda m, sc, body, hdrs: _match_header(m, hdrs),
    "negative_header": lambda m, sc, body, hdrs: _match_negative_header(m, hdrs),
    "body_length_gt": lambda m, sc, body, hdrs: _match_body_length_gt(m, body),
}


def evaluate_matchers(
    matchers: list[Matcher],
    condition: str,
    status_code: int,
    body: str,
    headers: dict[str, str],
) -> tuple[bool, list[str]]:
    """Evaluate a list of matchers against an HTTP response.

    Args:
        matchers: Ordered list of matcher dicts from the template.
        condition: ``'and'`` (all must pass) or ``'or'`` (any suffices).
        status_code: HTTP response status code.
        body: HTTP response body as a string.
        headers: HTTP response headers as a ``{name: value}`` mapping.

    Returns:
        A tuple of ``(matched: bool, evidence: list[str])`` where *evidence*
        collects human-readable descriptions of each satisfied matcher.
    """
    evidence: list[str] = []
    results: list[bool] = []

    for matcher in matchers:
        mtype: str = matcher.get("type", "")
        handler = _MATCHER_DISPATCH.get(mtype)
        if handler is None:
            logger.warning("Unknown matcher type '%s', skipping.", mtype)
            results.append(False)
            continue

        passed: bool = handler(matcher, status_code, body, headers)
        results.append(passed)
        if passed:
            evidence.append(_describe_evidence(matcher, status_code, headers))

    if condition == "or":
        return (any(results), evidence)
    # Default: AND
    return (all(results), evidence)


def _describe_evidence(
    matcher: Matcher,
    status_code: int,
    headers: dict[str, str],
) -> str:
    """Build a short human-readable evidence string for a matched condition."""
    mtype = matcher.get("type", "unknown")
    if mtype == "status":
        return f"Status code {status_code} matched expected {matcher['value']}"
    if mtype == "body":
        return f"Body matched pattern: {matcher['pattern']}"
    if mtype == "negative_body":
        return f"Body did NOT contain pattern: {matcher['pattern']}"
    if mtype == "header":
        return f"Header '{matcher['name']}' matched pattern: {matcher['pattern']}"
    if mtype == "negative_header":
        return f"Header '{matcher['name']}' absent or did not match: {matcher['pattern']}"
    if mtype == "body_length_gt":
        return f"Body length exceeded {matcher['value']} bytes"
    return f"Matcher '{mtype}' satisfied"


# ======================================================================
#  NucleiScanner Module
# ======================================================================


class NucleiScanner(ReconModule):
    """Template-based vulnerability scanner (CVE & misconfiguration checks).

    Scans target URLs against 30 built-in detection templates covering
    exposed admin panels, information-disclosure files, and known
    vulnerabilities / security misconfigurations.

    The scanner respects the concurrency limit defined by
    ``self.config.threads`` and the HTTP timeout from
    ``self.config.timeout``.

    Attributes:
        name: Module identifier used in result output (``'nuclei'``).
        description: Brief human-readable module description.
    """

    name: str = "nuclei"
    description: str = (
        "Template-based vulnerability scanner (CVE & misconfiguration checks)"
    )

    # ── Lifecycle ─────────────────────────────────────────────────────

    async def run(
        self,
        target: str,
        context: dict[str, Any] | None = None,
    ) -> ModuleResult:
        """Execute all 30 built-in templates against *target*.

        Args:
            target: The domain or IP (e.g. ``"example.com"``).
            context: Shared reconnaissance context dict.  May contain
                ``'ports'`` or ``'web_servers'`` from upstream modules to
                derive additional base URLs.

        Returns:
            A :class:`ModuleResult` containing a list of
            :class:`NucleiResult` objects for every matched template.
        """
        context = context or {}
        start_time: datetime = datetime.now(timezone.utc)
        results: list[NucleiResult] = []

        try:
            base_urls: list[str] = self._build_base_urls(target, context)
            logger.info(
                "[nuclei] Scanning %d base URL(s) with %d templates …",
                len(base_urls),
                len(BUILT_IN_TEMPLATES),
            )

            semaphore = asyncio.Semaphore(self.max_concurrency)

            # Build all (url, template) combinations
            tasks: list[asyncio.Task[Optional[NucleiResult]]] = []
            for base_url in base_urls:
                for template in BUILT_IN_TEMPLATES:
                    for request_spec in template["requests"]:
                        task = asyncio.create_task(
                            self._execute_template(
                                base_url,
                                template,
                                request_spec,
                                semaphore,
                            )
                        )
                        tasks.append(task)

            # Gather all results, ignoring individual exceptions
            outcomes = await asyncio.gather(*tasks, return_exceptions=True)
            for outcome in outcomes:
                if isinstance(outcome, NucleiResult) and outcome.matched:
                    results.append(outcome)
                elif isinstance(outcome, Exception):
                    logger.debug("[nuclei] Task exception: %s", outcome)

            # Store findings in shared context for downstream modules
            context["nuclei"] = [self._result_to_dict(r) for r in results]

            self._log_summary(results)

            end_time = datetime.now(timezone.utc)
            return ModuleResult(
                module_name=self.name,
                results=results,
                start_time=start_time,
                end_time=end_time,
                status="completed",
                error=None,
                result_count=len(results),
            )

        except Exception as exc:  # noqa: BLE001
            logger.error("[nuclei] Scan failed: %s", exc, exc_info=True)
            end_time = datetime.now(timezone.utc)
            return ModuleResult(
                module_name=self.name,
                results=results,
                start_time=start_time,
                end_time=end_time,
                status="error",
                error=str(exc),
                result_count=len(results),
            )

    # ── Internal helpers ──────────────────────────────────────────────

    def _build_base_urls(
        self,
        target: str,
        context: dict[str, Any],
    ) -> list[str]:
        """Derive a list of base URLs to scan from the target and context.

        Looks for ``context['ports']`` and ``context['web_servers']`` to
        build scheme+host+port combinations.  Falls back to ``https://``
        and ``http://`` on the bare target.
        """
        urls: list[str] = []

        # Use web-server discoveries from previous modules if available
        web_servers: list[dict[str, Any]] = context.get("web_servers", [])
        for ws in web_servers:
            url: Optional[str] = ws.get("url")
            if url:
                urls.append(url.rstrip("/"))

        # Use discovered open ports
        ports: list[dict[str, Any]] = context.get("ports", [])
        http_ports = {80, 443, 8080, 8443, 8000, 8888, 3000, 5000, 9090}
        for port_info in ports:
            port_num: int = port_info.get("port", 0)
            if port_num in http_ports:
                scheme = "https" if port_num in {443, 8443} else "http"
                candidate = f"{scheme}://{target}:{port_num}"
                if candidate not in urls:
                    urls.append(candidate)

        # Fallback: ensure at least https + http are tried
        if not urls:
            urls = [f"https://{target}", f"http://{target}"]

        return urls

    async def _execute_template(
        self,
        base_url: str,
        template: Template,
        request_spec: TemplateRequest,
        semaphore: asyncio.Semaphore,
    ) -> NucleiResult:
        """Send a single template request and evaluate its matchers.

        Args:
            base_url: Scheme + host (+ optional port), no trailing slash.
            template: The full template dict.
            request_spec: A single request entry from the template.
            semaphore: Concurrency limiter.

        Returns:
            A :class:`NucleiResult` (``matched`` may be *False*).
        """
        path: str = request_spec.get("path", "/")
        full_url: str = f"{base_url}{path}"
        method: str = request_spec.get("method", "GET").upper()
        extra_headers: dict[str, str] = request_spec.get("headers", {})
        matchers: list[Matcher] = request_spec.get("matchers", [])
        condition: str = request_spec.get("matcher_condition", "and")

        async with semaphore:
            logger.debug(
                "[nuclei] %s %s  (template=%s)",
                method,
                full_url,
                template["id"],
            )
            status_code, body, headers = await fetch_url(
                full_url,
                method=method,
                headers=extra_headers,
                timeout=int(self.timeout),
            )

        # A status_code of 0 indicates a network-level failure
        if status_code == 0:
            return NucleiResult(
                url=full_url,
                template_id=template["id"],
                template_name=template["name"],
                severity=template["severity"],
                matched=False,
                evidence=[],
                cve=template.get("cve"),
                cwe=template.get("cwe"),
                reference=template["reference"],
            )

        matched, evidence = evaluate_matchers(
            matchers, condition, status_code, body, headers
        )

        return NucleiResult(
            url=full_url,
            template_id=template["id"],
            template_name=template["name"],
            severity=template["severity"],
            matched=matched,
            evidence=evidence,
            cve=template.get("cve"),
            cwe=template.get("cwe"),
            reference=template["reference"],
        )

    # ── Logging & serialisation ───────────────────────────────────────

    def _log_summary(self, results: list[NucleiResult]) -> None:
        """Log a severity-grouped summary of matched templates."""
        severity_counts: dict[str, int] = {
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
            "info": 0,
        }
        for result in results:
            sev = result.severity.lower()
            severity_counts[sev] = severity_counts.get(sev, 0) + 1

        logger.info(
            "[nuclei] Scan complete — %d finding(s): "
            "critical=%d  high=%d  medium=%d  low=%d  info=%d",
            len(results),
            severity_counts["critical"],
            severity_counts["high"],
            severity_counts["medium"],
            severity_counts["low"],
            severity_counts["info"],
        )

        for result in results:
            sev_label = result.severity.upper()
            logger.info(
                "[nuclei]  ├─ [%s] %s → %s",
                sev_label,
                result.template_id,
                result.url,
            )
            for ev in result.evidence:
                logger.debug("[nuclei]  │   └─ %s", ev)

    @staticmethod
    def _result_to_dict(result: NucleiResult) -> dict[str, Any]:
        """Serialise a :class:`NucleiResult` for the shared context dict."""
        return {
            "url": result.url,
            "template_id": result.template_id,
            "template_name": result.template_name,
            "severity": result.severity,
            "matched": result.matched,
            "evidence": result.evidence,
            "cve": result.cve,
            "cwe": result.cwe,
            "reference": result.reference,
        }
