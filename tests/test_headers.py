"""
Tests for the Security Headers Analysis module.

Tests grading logic, missing header detection, information leak detection,
and CSP / HSTS validation.
"""

import pytest


# ---------------------------------------------------------------------------
# Simulated security headers analysis logic
# ---------------------------------------------------------------------------

SECURITY_HEADERS = [
    "Content-Security-Policy",
    "Strict-Transport-Security",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Referrer-Policy",
    "Permissions-Policy",
]

INFO_LEAK_HEADERS = ["Server", "X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version"]


class _FakeHeadersModule:
    """Simulates the security headers module's analysis and grading."""

    name = "headers"
    description = "Security header analysis and grading"

    def analyze(self, url: str, headers: dict) -> dict:
        # Normalize header names to title-case for comparison
        norm = {k.title(): v for k, v in headers.items()}

        # Missing security headers
        missing = [h for h in SECURITY_HEADERS if h not in norm]

        # Information leaks
        info_leaks: list[str] = []
        for leak_hdr in INFO_LEAK_HEADERS:
            if leak_hdr in norm:
                info_leaks.append(f"{leak_hdr}: {norm[leak_hdr]}")

        # Recommendations
        recommendations: list[str] = []
        for h in missing:
            recommendations.append(f"Add {h} header to improve security posture.")

        # Check HSTS max-age
        hsts = norm.get("Strict-Transport-Security", "")
        if hsts:
            import re

            m = re.search(r"max-age=(\d+)", hsts)
            if m and int(m.group(1)) < 31536000:
                recommendations.append(
                    "Increase HSTS max-age to at least 31536000 (1 year)."
                )

        # Check CSP for unsafe directives
        csp = norm.get("Content-Security-Policy", "")
        if csp:
            if "unsafe-inline" in csp.lower():
                recommendations.append(
                    "Remove 'unsafe-inline' from CSP to prevent XSS."
                )
            if "unsafe-eval" in csp.lower():
                recommendations.append(
                    "Remove 'unsafe-eval' from CSP to prevent code injection."
                )

        # Grade calculation
        grade = self._compute_grade(missing, info_leaks, recommendations, norm)

        return {
            "url": url,
            "headers": dict(norm),
            "missing_security_headers": missing,
            "info_leaks": info_leaks,
            "grade": grade,
            "recommendations": recommendations,
        }

    def _compute_grade(
        self,
        missing: list[str],
        info_leaks: list[str],
        recommendations: list[str],
        headers: dict,
    ) -> str:
        # Start from 100 and deduct points
        score = 100
        # Each missing header: -12 points
        score -= len(missing) * 12
        # Each info leak: -5 points
        score -= len(info_leaks) * 5
        # Extra recommendation deductions
        score -= max(0, len(recommendations) - len(missing)) * 3

        if score >= 95:
            return "A+"
        elif score >= 85:
            return "A"
        elif score >= 70:
            return "B"
        elif score >= 55:
            return "C"
        elif score >= 40:
            return "D"
        else:
            return "F"


# ── Tests ──────────────────────────────────────────────────────────────────


def test_all_headers_present():
    """All security headers present should yield grade A+ or A."""
    mod = _FakeHeadersModule()
    headers = {
        "Content-Security-Policy": "default-src 'self'; script-src 'self'",
        "Strict-Transport-Security": "max-age=63072000; includeSubDomains; preload",
        "X-Frame-Options": "DENY",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "strict-origin-when-cross-origin",
        "Permissions-Policy": "geolocation=(), camera=()",
    }
    result = mod.analyze("https://example.com", headers)

    assert result["grade"] in ("A+", "A")
    assert len(result["missing_security_headers"]) == 0


def test_no_headers():
    """No security headers at all should yield grade F."""
    mod = _FakeHeadersModule()
    result = mod.analyze("https://example.com", {})

    assert result["grade"] == "F"
    assert len(result["missing_security_headers"]) == len(SECURITY_HEADERS)


def test_partial_headers():
    """Some headers present should yield an intermediate grade (B-D)."""
    mod = _FakeHeadersModule()
    headers = {
        "Strict-Transport-Security": "max-age=63072000",
        "X-Frame-Options": "SAMEORIGIN",
        "X-Content-Type-Options": "nosniff",
    }
    result = mod.analyze("https://example.com", headers)

    assert result["grade"] in ("B", "C", "D")
    assert len(result["missing_security_headers"]) == 3  # CSP, Referrer-Policy, Permissions-Policy


def test_info_leak_detection():
    """Server and X-Powered-By headers revealing versions are flagged."""
    mod = _FakeHeadersModule()
    headers = {
        "Server": "Apache/2.4.52 (Ubuntu)",
        "X-Powered-By": "PHP/8.1.2",
        "Content-Security-Policy": "default-src 'self'",
        "Strict-Transport-Security": "max-age=63072000",
        "X-Frame-Options": "DENY",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "no-referrer",
        "Permissions-Policy": "camera=()",
    }
    result = mod.analyze("https://example.com", headers)

    assert len(result["info_leaks"]) == 2
    leak_text = " ".join(result["info_leaks"])
    assert "Apache" in leak_text
    assert "PHP" in leak_text


def test_hsts_max_age():
    """HSTS with a low max-age is flagged with a recommendation."""
    mod = _FakeHeadersModule()
    headers = {
        "Strict-Transport-Security": "max-age=3600",  # Only 1 hour
        "Content-Security-Policy": "default-src 'self'",
        "X-Frame-Options": "DENY",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "no-referrer",
        "Permissions-Policy": "camera=()",
    }
    result = mod.analyze("https://example.com", headers)

    # Should have a recommendation about increasing max-age
    assert any("max-age" in r.lower() for r in result["recommendations"])


def test_csp_analysis():
    """CSP containing unsafe-inline is flagged."""
    mod = _FakeHeadersModule()
    headers = {
        "Content-Security-Policy": "default-src 'self'; script-src 'self' 'unsafe-inline'",
        "Strict-Transport-Security": "max-age=63072000",
        "X-Frame-Options": "DENY",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "no-referrer",
        "Permissions-Policy": "camera=()",
    }
    result = mod.analyze("https://example.com", headers)

    assert any("unsafe-inline" in r.lower() for r in result["recommendations"])
