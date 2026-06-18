"""
Offline tests for the DNS Enumeration module (reconx.modules.dnsenum).

All raw DNS / AXFR I/O is patched at the module's seams so the suite runs fast
and fully offline:

  * ``DNSEnumerator._query``       -> AsyncMock returning ``(value, ttl)`` lists.
  * ``DNSEnumerator._attempt_axfr``-> AsyncMock returning ``(bool, evidence)``.

The tests exercise: a clear positive (records + a successful zone transfer),
a clean negative (no records -> zero findings), an all-I/O-fails path that
must not crash, and field/value correctness on the result model.
"""

import asyncio
from unittest.mock import AsyncMock, patch

from reconx.core.config import get_default_config
from reconx.core.models import DNSRecordResult
from reconx.modules.dnsenum import DNSEnumerator


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_module():
    cfg = get_default_config()
    return DNSEnumerator(cfg)


def _fake_query_factory(records_by_type):
    """Build an AsyncMock side_effect for ``_query(domain, rtype)``."""

    async def _side_effect(domain, rtype):
        return list(records_by_type.get(rtype.upper(), []))

    return AsyncMock(side_effect=_side_effect)


# ---------------------------------------------------------------------------
# (a) Clear positive detection
# ---------------------------------------------------------------------------


def test_positive_detection_with_records_and_axfr():
    """Records for multiple types are emitted; a successful AXFR adds a finding."""
    records = {
        "A": [("93.184.216.34", 300)],
        "AAAA": [("2606:2800:220:1:248:1893:25c8:1946", 300)],
        "MX": [("10 mail.example.com", 3600)],
        "NS": [("ns1.example.com", 86400), ("ns2.example.com", 86400)],
        "TXT": [('v=spf1 include:_spf.example.com ~all', 3600)],
        "SOA": [("ns1.example.com hostmaster.example.com 1 2 3 4 5", 3600)],
        "CAA": [("0 issue letsencrypt.org", 3600)],
        "CNAME": [],
    }

    mod = _make_module()

    with patch.object(mod, "_query", _fake_query_factory(records)), patch.object(
        mod,
        "_attempt_axfr",
        AsyncMock(return_value=(True, "ns1.example.com: AXFR succeeded, 42 answer record(s) transferred (zone exposed)")),
    ):
        res = asyncio.run(mod.run("https://example.com/path?x=1", {}))

    assert res.status == "completed"
    # 1 A + 1 AAAA + 1 MX + 2 NS + 1 TXT + 1 SOA + 1 CAA = 8 records
    # plus AXFR findings (one per name server that transferred -> both NS mocked True)
    record_types = [r.record_type for r in res.results]
    assert record_types.count("A") == 1
    assert record_types.count("NS") == 2
    assert "AXFR" in record_types
    assert res.result_count == len(res.results)
    # Every result is a real model object, not a dict.
    assert all(isinstance(r, DNSRecordResult) for r in res.results)


# ---------------------------------------------------------------------------
# (b) Clean negative -> zero findings
# ---------------------------------------------------------------------------


def test_clean_negative_no_records():
    """When no record type resolves, the module returns zero findings, no AXFR."""
    mod = _make_module()
    empty_query = AsyncMock(return_value=[])
    axfr_mock = AsyncMock(return_value=(False, "refused"))

    with patch.object(mod, "_query", empty_query), patch.object(
        mod, "_attempt_axfr", axfr_mock
    ):
        res = asyncio.run(mod.run("example.com", {}))

    assert res.status == "completed"
    assert res.result_count == 0
    assert res.results == []
    # No NS records discovered -> AXFR must never be attempted.
    axfr_mock.assert_not_awaited()


# ---------------------------------------------------------------------------
# (c) All I/O fails / exception -> returns without crashing, status set
# ---------------------------------------------------------------------------


def test_query_raises_does_not_crash():
    """If every _query raises, the module still returns gracefully (no crash)."""
    mod = _make_module()
    boom = AsyncMock(side_effect=RuntimeError("resolver exploded"))

    with patch.object(mod, "_query", boom):
        res = asyncio.run(mod.run("example.com", {}))

    # gather(return_exceptions=True) swallows per-task failures -> completed/0.
    assert res.status == "completed"
    assert res.result_count == 0


def test_top_level_exception_returns_error_status():
    """A failure outside the gathered tasks yields status='error' with a message."""
    mod = _make_module()

    # Force an error inside run() before/around the query loop by making the
    # normalisation seam raise.
    with patch.object(
        DNSEnumerator, "_normalise_host", staticmethod(lambda t: (_ for _ in ()).throw(ValueError("bad target")))
    ):
        res = asyncio.run(mod.run("example.com", {}))

    assert res.status == "error"
    assert res.error is not None
    assert "bad target" in res.error
    assert res.result_count == 0


# ---------------------------------------------------------------------------
# (d) Field / severity / classification correctness on a result model
# ---------------------------------------------------------------------------


def test_txt_classification_and_field_correctness():
    """TXT SPF/DMARC/verification tokens populate `extra`; fields map correctly."""
    records = {
        "TXT": [
            ("v=spf1 -all", 3600),
            ("v=DMARC1; p=reject; rua=mailto:dmarc@example.com", 3600),
            ("google-site-verification=abc123def456", 3600),
            ("just-some-random-text-no-policy", 3600),
        ],
        "A": [("198.51.100.10", 120)],
    }
    mod = _make_module()

    with patch.object(mod, "_query", _fake_query_factory(records)), patch.object(
        mod, "_attempt_axfr", AsyncMock(return_value=(False, "refused"))
    ):
        ctx: dict = {}
        res = asyncio.run(mod.run("example.com", ctx))

    assert res.status == "completed"

    # context is populated under the module name with the same result list.
    assert "dnsenum" in ctx
    assert ctx["dnsenum"] == res.results

    by_value = {r.value: r for r in res.results}

    spf = by_value["v=spf1 -all"]
    assert spf.record_type == "TXT"
    assert spf.domain == "example.com"
    assert spf.ttl == 3600
    assert "SPF" in spf.extra

    dmarc = by_value["v=DMARC1; p=reject; rua=mailto:dmarc@example.com"]
    assert "DMARC" in dmarc.extra

    gverify = by_value["google-site-verification=abc123def456"]
    assert "verification" in gverify.extra.lower()

    # Plain TXT with no policy/token -> empty extra (no false positives).
    plain = by_value["just-some-random-text-no-policy"]
    assert plain.extra == ""

    # A record carries the resolved IP and TTL with empty extra.
    a_rec = by_value["198.51.100.10"]
    assert a_rec.record_type == "A"
    assert a_rec.ttl == 120
    assert a_rec.extra == ""


def test_axfr_not_emitted_when_refused():
    """A refused/failed AXFR must NOT produce an AXFR finding (false-positive guard)."""
    records = {"NS": [("ns1.example.com", 86400)]}
    mod = _make_module()

    with patch.object(mod, "_query", _fake_query_factory(records)), patch.object(
        mod,
        "_attempt_axfr",
        AsyncMock(return_value=(False, "ns1.example.com: AXFR refused (rcode=5)")),
    ):
        res = asyncio.run(mod.run("example.com", {}))

    assert res.status == "completed"
    assert all(r.record_type != "AXFR" for r in res.results)
    # Only the single NS record should be present.
    assert res.result_count == 1
    assert res.results[0].record_type == "NS"
