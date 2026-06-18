"""
Tests for the WHOIS Lookup module (reconx.modules.whois).

All raw TCP/43 I/O is mocked via the ``_whois_query`` seam so these tests
run fully offline and deterministically.
"""

import asyncio
from unittest.mock import AsyncMock, patch

from reconx.core.config import get_default_config
from reconx.core.models import ModuleResult, WhoisResult
from reconx.modules.whois import WhoisLookup, _normalise_host, _server_for_domain


# ---------------------------------------------------------------------------
# Sample WHOIS payloads
# ---------------------------------------------------------------------------

# Registry (thin) response that advertises a registrar referral server.
REGISTRY_RESPONSE = """\
Domain Name: EXAMPLE.COM
Registry Domain ID: 2336799_DOMAIN_COM-VRSN
Registrar WHOIS Server: whois.registrar-example.com
Registrar URL: http://www.registrar-example.com
Updated Date: 2024-08-14T07:01:34Z
Creation Date: 1995-08-14T04:00:00Z
Registry Expiry Date: 2025-08-13T04:00:00Z
Registrar: Reserved Domains Inc.
Domain Status: clientTransferProhibited https://icann.org/epp#clientTransferProhibited
Name Server: A.IANA-SERVERS.NET
Name Server: B.IANA-SERVERS.NET
DNSSEC: signedDelegation
"""

# Registrar (thick) response returned after following the referral.
REGISTRAR_RESPONSE = """\
Domain Name: example.com
Registrar: Reserved Domains Inc.
Registrar WHOIS Server: whois.registrar-example.com
Updated Date: 2024-08-14T07:01:34Z
Creation Date: 1995-08-14T04:00:00Z
Registrar Registration Expiration Date: 2025-08-13T04:00:00Z
Registrant Organization: Internet Assigned Numbers Authority
Registrant Email: admin@iana.example
Admin Email: hostmaster@iana.example
Domain Status: clientTransferProhibited https://icann.org/epp#clientTransferProhibited
Domain Status: serverDeleteProhibited https://icann.org/epp#serverDeleteProhibited
Name Server: a.iana-servers.net
Name Server: b.iana-servers.net
DNSSEC: signedDelegation
"""

# Empty / "no match" boilerplate response — should yield zero findings.
NO_MATCH_RESPONSE = """\
No match for domain "NXDOMAIN-DOES-NOT-EXIST.COM".
>>> Last update of whois database: 2026-06-18T00:00:00Z <<<
"""


def _build_module() -> WhoisLookup:
    cfg = get_default_config()
    return WhoisLookup(cfg)


# ---------------------------------------------------------------------------
# (a) Clear positive detection — registry + referral hop parsed.
# ---------------------------------------------------------------------------


def test_positive_detection_with_referral():
    """A registry response with a referral is followed and fully parsed."""
    mod = _build_module()

    # First call (registry) returns the thin response advertising a referral;
    # second call (registrar) returns the thick response.
    seam = AsyncMock(side_effect=[REGISTRY_RESPONSE, REGISTRAR_RESPONSE])

    with patch.object(WhoisLookup, "_whois_query", seam):
        res = asyncio.run(mod.run("https://www.example.com/path?x=1", {}))

    assert isinstance(res, ModuleResult)
    assert res.status == "completed"
    assert res.result_count == 1

    rec = res.results[0]
    assert isinstance(rec, WhoisResult)
    assert rec.domain == "www.example.com"
    assert rec.registrar == "Reserved Domains Inc."
    assert rec.creation_date == "1995-08-14T04:00:00Z"
    assert rec.expiration_date == "2025-08-13T04:00:00Z"
    assert rec.updated_date == "2024-08-14T07:01:34Z"
    assert rec.registrant_org == "Internet Assigned Numbers Authority"
    assert rec.dnssec == "signedDelegation"
    assert "a.iana-servers.net" in rec.name_servers
    assert "b.iana-servers.net" in rec.name_servers
    # Two distinct domain status codes.
    assert "clientTransferProhibited" in rec.status
    assert "serverDeleteProhibited" in rec.status
    # Emails extracted via regex.
    assert "admin@iana.example" in rec.emails
    # Raw retained but truncated to a few KB.
    assert rec.raw
    assert len(rec.raw) <= 8192

    # The referral hop was actually taken (two queries issued), and the
    # second was directed at the advertised registrar server.
    assert seam.await_count == 2
    assert seam.await_args_list[1].args[0] == "whois.registrar-example.com"


# ---------------------------------------------------------------------------
# (b) Clean negative — "No match" boilerplate -> zero findings.
# ---------------------------------------------------------------------------


def test_clean_negative_no_match():
    """A 'No match' response is content-validated away to zero findings."""
    mod = _build_module()
    seam = AsyncMock(return_value=NO_MATCH_RESPONSE)

    with patch.object(WhoisLookup, "_whois_query", seam):
        res = asyncio.run(mod.run("nxdomain-does-not-exist.com", {}))

    assert res.status == "completed"
    assert res.result_count == 0
    assert res.results == []


# ---------------------------------------------------------------------------
# (c) All I/O fails -> module returns without crashing, status set to error.
# ---------------------------------------------------------------------------


def test_io_failure_sets_error_status():
    """When the socket seam raises, run() returns an error ModuleResult."""
    mod = _build_module()
    seam = AsyncMock(side_effect=OSError("connection refused"))

    with patch.object(WhoisLookup, "_whois_query", seam):
        res = asyncio.run(mod.run("example.com", {}))

    assert isinstance(res, ModuleResult)
    assert res.status == "error"
    assert res.error is not None
    assert "connection refused" in res.error
    assert res.result_count == 0


# ---------------------------------------------------------------------------
# (d) Field / value correctness on the result model + context write.
# ---------------------------------------------------------------------------


def test_field_correctness_and_context_write():
    """Single-hop registrar response parses fields and writes to context."""
    mod = _build_module()
    # No referral followed for .org (PIR) in this single response; the
    # response here is self-contained (referral points back to same server).
    org_response = (
        "Domain Name: example.org\n"
        "Registrar: Public Interest Registry\n"
        "Updated Date: 2023-01-02T00:00:00Z\n"
        "Creation Date: 2000-05-05T00:00:00Z\n"
        "Registry Expiry Date: 2030-05-05T00:00:00Z\n"
        "Registrant Organization: ICANN\n"
        "Name Server: ns1.example.org\n"
        "Domain Status: ok https://icann.org/epp#ok\n"
        "DNSSEC: unsigned\n"
        "Registrant Email: contact@example.org\n"
    )
    seam = AsyncMock(return_value=org_response)
    ctx: dict = {}

    with patch.object(WhoisLookup, "_whois_query", seam):
        res = asyncio.run(mod.run("example.org", ctx))

    assert res.status == "completed"
    assert res.result_count == 1

    # Context wired under the module name (same parsed records).
    assert "whois" in ctx
    assert len(ctx["whois"]) == 1
    assert ctx["whois"][0] is res.results[0]

    rec = ctx["whois"][0]
    assert isinstance(rec, WhoisResult)
    assert rec.domain == "example.org"
    assert rec.registrar == "Public Interest Registry"
    assert rec.dnssec == "unsigned"
    assert rec.status == ["ok"]
    assert rec.name_servers == ["ns1.example.org"]
    assert "contact@example.org" in rec.emails

    # The .org TLD selected the PIR WHOIS server for the first query.
    assert seam.await_args_list[0].args[0] == "whois.pir.org"


# ---------------------------------------------------------------------------
# Pure-helper sanity checks (offline, no I/O).
# ---------------------------------------------------------------------------


def test_helpers_host_normalisation_and_server_map():
    """Host normalisation strips scheme/path; TLD map selects servers."""
    assert _normalise_host("https://Sub.Example.COM/a/b?c=1") == "sub.example.com"
    assert _normalise_host("example.io:43") == "example.io"
    assert _normalise_host("user@host.net") == "host.net"

    assert _server_for_domain("foo.com") == "whois.verisign-grs.com"
    assert _server_for_domain("foo.net") == "whois.verisign-grs.com"
    assert _server_for_domain("foo.org") == "whois.pir.org"
    assert _server_for_domain("foo.io") == "whois.nic.io"
    assert _server_for_domain("foo.info") == "whois.afilias.net"
    # Unknown TLD falls back to IANA.
    assert _server_for_domain("foo.xyz") == "whois.iana.org"
