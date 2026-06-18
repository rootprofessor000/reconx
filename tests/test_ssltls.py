"""
Offline tests for the SSL/TLS analyzer module (reconx.modules.ssltls).

All raw TLS I/O is isolated behind ``SSLAnalyzer._fetch_cert`` which these
tests patch with an ``AsyncMock``.  No network access occurs; the rest of the
module (cert parsing, expiry math, grading, port collection) runs for real.
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
from unittest.mock import AsyncMock, patch

from reconx.core.config import get_default_config
from reconx.core.models import ModuleResult, SSLResult
from reconx.modules.ssltls import SSLAnalyzer

# ---------------------------------------------------------------------------
# Helpers: build realistic ``getpeercert()``-style cert dicts.
# ---------------------------------------------------------------------------

_FMT = "%b %d %H:%M:%S %Y GMT"


def _fmt(dt: datetime) -> str:
    return dt.strftime(_FMT)


def _ca_signed_cert(days_valid: int = 200) -> dict:
    """A normal, CA-signed cert that is currently valid for *days_valid* days."""
    now = datetime.now(timezone.utc)
    return {
        "subject": ((("commonName", "example.com"),),),
        "issuer": ((("commonName", "DigiCert Global CA"),),),
        "notBefore": _fmt(now - timedelta(days=30)),
        "notAfter": _fmt(now + timedelta(days=days_valid)),
        "subjectAltName": (
            ("DNS", "example.com"),
            ("DNS", "www.example.com"),
        ),
    }


def _expired_cert() -> dict:
    now = datetime.now(timezone.utc)
    return {
        "subject": ((("commonName", "old.example.com"),),),
        "issuer": ((("commonName", "Legacy CA"),),),
        "notBefore": _fmt(now - timedelta(days=800)),
        "notAfter": _fmt(now - timedelta(days=10)),
        "subjectAltName": (("DNS", "old.example.com"),),
    }


def _self_signed_cert() -> dict:
    now = datetime.now(timezone.utc)
    dn = ((("commonName", "self.example.com"),),)
    return {
        "subject": dn,
        "issuer": dn,
        "notBefore": _fmt(now - timedelta(days=5)),
        "notAfter": _fmt(now + timedelta(days=300)),
        "subjectAltName": (("DNS", "self.example.com"),),
    }


def _info(cert: dict, **overrides) -> dict:
    """Build a ``_fetch_cert`` return dict, the seam contract."""
    base = {
        "connected": True,
        "cert": cert,
        "protocol": "TLSv1.3",
        "cipher": "TLS_AES_256_GCM_SHA384",
        "supported_protocols": ["TLSv1.2", "TLSv1.3"],
    }
    base.update(overrides)
    return base


def _make_module() -> SSLAnalyzer:
    return SSLAnalyzer(get_default_config())


# ---------------------------------------------------------------------------
# (a) Clear positive detection — expired certificate.
# ---------------------------------------------------------------------------


def test_expired_certificate_detected():
    mod = _make_module()
    with patch.object(
        SSLAnalyzer,
        "_fetch_cert",
        new=AsyncMock(return_value=_info(_expired_cert())),
    ):
        res = mod.run("example.com", {})
        res = asyncio.run(res) if asyncio.iscoroutine(res) else res

    assert isinstance(res, ModuleResult)
    assert res.status == "completed"
    assert res.result_count == 1

    finding = res.results[0]
    assert isinstance(finding, SSLResult)
    assert finding.host == "example.com"
    assert finding.port == 443
    assert finding.expired is True
    assert finding.valid is False
    assert finding.grade == "F"
    assert any("expired" in issue.lower() for issue in finding.issues)
    assert finding.days_until_expiry is not None and finding.days_until_expiry < 0


# ---------------------------------------------------------------------------
# (a2) Self-signed + weak protocol/cipher positive detection & field correctness.
# ---------------------------------------------------------------------------


def test_self_signed_and_weak_protocol_and_cipher():
    mod = _make_module()
    info = _info(
        _self_signed_cert(),
        protocol="TLSv1.0",
        cipher="ECDHE-RSA-RC4-SHA",
        supported_protocols=["TLSv1.0", "TLSv1.1", "TLSv1.2"],
    )
    with patch.object(SSLAnalyzer, "_fetch_cert", new=AsyncMock(return_value=info)):
        res = asyncio.run(mod.run("https://self.example.com/login", {}))

    assert res.result_count == 1
    finding = res.results[0]
    # Scheme/path stripped down to bare host.
    assert finding.host == "self.example.com"
    assert finding.self_signed is True
    assert finding.valid is False
    assert finding.subject == "self.example.com"
    assert finding.issuer == "self.example.com"
    assert set(finding.weak_protocols) == {"TLSv1.0", "TLSv1.1"}
    assert finding.cipher == "ECDHE-RSA-RC4-SHA"
    assert any("self-signed" in i.lower() for i in finding.issues)
    assert any("weak protocol" in i.lower() for i in finding.issues)
    assert any("weak cipher" in i.lower() for i in finding.issues)
    assert finding.grade == "F"  # self-signed dominates


# ---------------------------------------------------------------------------
# (b) Clean negative — healthy cert produces a result with NO issues, grade A.
# ---------------------------------------------------------------------------


def test_clean_certificate_no_issues_grade_a():
    mod = _make_module()
    with patch.object(
        SSLAnalyzer,
        "_fetch_cert",
        new=AsyncMock(return_value=_info(_ca_signed_cert(days_valid=200))),
    ):
        res = asyncio.run(mod.run("example.com", {}))

    assert res.status == "completed"
    assert res.result_count == 1
    finding = res.results[0]
    assert finding.valid is True
    assert finding.expired is False
    assert finding.self_signed is False
    assert finding.issues == []
    assert finding.weak_protocols == []
    assert finding.grade == "A"
    assert finding.protocol == "TLSv1.3"
    assert "example.com" in finding.san
    assert "www.example.com" in finding.san
    assert finding.days_until_expiry is not None and finding.days_until_expiry > 100


# ---------------------------------------------------------------------------
# (b2) Expiring-soon (< 30 days) is flagged but not failed.
# ---------------------------------------------------------------------------


def test_expiring_soon_flagged_grade_b():
    mod = _make_module()
    with patch.object(
        SSLAnalyzer,
        "_fetch_cert",
        new=AsyncMock(return_value=_info(_ca_signed_cert(days_valid=10))),
    ):
        res = asyncio.run(mod.run("example.com", {}))

    finding = res.results[0]
    assert finding.expired is False
    assert finding.valid is True
    assert any("expiring soon" in i.lower() for i in finding.issues)
    assert finding.grade == "B"


# ---------------------------------------------------------------------------
# (c) All I/O fails / unreachable -> no findings, no crash, status completed.
# ---------------------------------------------------------------------------


def test_all_io_fails_no_findings():
    mod = _make_module()
    # _fetch_cert reports the handshake never connected.
    failed = {
        "connected": False,
        "cert": {},
        "protocol": None,
        "cipher": None,
        "supported_protocols": [],
    }
    with patch.object(SSLAnalyzer, "_fetch_cert", new=AsyncMock(return_value=failed)):
        res = asyncio.run(mod.run("example.com", {}))

    assert res.status == "completed"
    assert res.result_count == 0
    assert res.results == []


def test_fetch_cert_raises_is_swallowed():
    mod = _make_module()
    with patch.object(
        SSLAnalyzer,
        "_fetch_cert",
        new=AsyncMock(side_effect=OSError("connection reset")),
    ):
        res = asyncio.run(mod.run("example.com", {}))

    # gather(return_exceptions=True) within per-port helper -> graceful 0 findings.
    assert res.status == "completed"
    assert res.result_count == 0


# ---------------------------------------------------------------------------
# (d) Port collection: pulls extra TLS port (8443) from context['portscan'].
# ---------------------------------------------------------------------------


def test_extra_tls_port_from_portscan_context():
    from reconx.core.models import PortResult

    mod = _make_module()
    context = {
        "portscan": {
            "example.com": [
                PortResult(host="example.com", port=80, state="open", service="http"),
                PortResult(host="example.com", port=443, state="open", service="https"),
                PortResult(host="example.com", port=8443, state="open", service="https-alt"),
                PortResult(host="example.com", port=22, state="open", service="ssh"),
            ]
        }
    }

    with patch.object(
        SSLAnalyzer,
        "_fetch_cert",
        new=AsyncMock(return_value=_info(_ca_signed_cert())),
    ):
        res = asyncio.run(mod.run("example.com", context))

    ports = sorted(r.port for r in res.results)
    # 443 (default) and 8443 (from portscan) are TLS ports; 80/22 are not.
    assert ports == [443, 8443]
    assert res.result_count == 2
    # Results were written back into the shared context under the module name.
    assert "ssltls" in context
    assert context["ssltls"] == res.results
