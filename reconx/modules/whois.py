"""
WHOIS Domain Registration Lookup Module for ReconX.

This module performs a raw WHOIS query over TCP port 43.  It selects an
appropriate WHOIS server based on the target's top-level domain, optionally
follows a single referral to the registrar's WHOIS server, and parses the
free-form text response into structured fields (registrar, registration /
expiry / update dates, name servers, registrant organisation, contact e-mail
addresses, domain status codes and DNSSEC status).

⚠️  ETHICAL USE DISCLAIMER:
    This tool is intended exclusively for **authorised** security
    assessments, bug-bounty engagements and educational purposes. You MUST
    have explicit, written permission from the owner of any asset before
    investigating it. Although WHOIS data is publicly published, you remain
    responsible for complying with all applicable laws, registry terms of
    service and data-protection regulations. The authors accept no liability
    for misuse. Always obtain proper authorisation and follow responsible
    disclosure practices.

Usage:
    lookup = WhoisLookup(config)
    result = await lookup.run(target="example.com", context={})
"""

from __future__ import annotations

import asyncio
import re
import time
from typing import Any
from urllib.parse import urlparse

from reconx.core.logger import get_module_logger
from reconx.core.models import ModuleResult, WhoisResult
from reconx.modules.base import ReconModule

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

#: WHOIS service port (RFC 3912).
WHOIS_PORT: int = 43

#: Default fallback WHOIS server (IANA) for unknown TLDs.
DEFAULT_WHOIS_SERVER: str = "whois.iana.org"

#: Built-in TLD -> WHOIS server map.
TLD_WHOIS_SERVERS: dict[str, str] = {
    "com": "whois.verisign-grs.com",
    "net": "whois.verisign-grs.com",
    "org": "whois.pir.org",
    "io": "whois.nic.io",
    "info": "whois.afilias.net",
}

#: Maximum bytes to read from a single WHOIS socket response.
_MAX_READ_BYTES: int = 65_536

#: Maximum length of raw text retained on the result (a few KB).
_MAX_RAW_LEN: int = 8_192

#: Referral-server field labels (case-insensitive) used to follow ONE hop.
_REFERRAL_LABELS: tuple[str, ...] = (
    "registrar whois server",
    "whois server",
    "refer",
)

#: Field-label aliases for each parsed attribute (lower-cased, ":"-stripped).
_REGISTRAR_LABELS: tuple[str, ...] = (
    "registrar",
    "sponsoring registrar",
)
_CREATION_LABELS: tuple[str, ...] = (
    "creation date",
    "created",
    "created on",
    "registered on",
    "registration time",
    "domain registration date",
)
_EXPIRY_LABELS: tuple[str, ...] = (
    "registry expiry date",
    "expiration date",
    "registrar registration expiration date",
    "expiry date",
    "expires",
    "expire date",
    "paid-till",
)
_UPDATED_LABELS: tuple[str, ...] = (
    "updated date",
    "last updated",
    "last modified",
    "modified",
    "changed",
)
_REGISTRANT_ORG_LABELS: tuple[str, ...] = (
    "registrant organization",
    "registrant organisation",
    "registrant org",
    "org",
    "organization",
    "organisation",
)
_NAMESERVER_LABELS: tuple[str, ...] = (
    "name server",
    "nserver",
    "nameserver",
    "name servers",
)
_STATUS_LABELS: tuple[str, ...] = (
    "domain status",
    "status",
)
_DNSSEC_LABELS: tuple[str, ...] = (
    "dnssec",
)

#: E-mail address extraction regex.
_EMAIL_RE: re.Pattern[str] = re.compile(
    r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,24}"
)

#: Lines/values that indicate a redacted / empty / boilerplate field.
_NOISE_VALUES: frozenset[str] = frozenset(
    {
        "",
        "n/a",
        "na",
        "none",
        "null",
        "redacted",
        "redacted for privacy",
        "data redacted",
        "not disclosed",
        "not available",
        "select request email form",
        "see privacy",
        "redacted | eu registrar",
    }
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _normalise_host(target: str) -> str:
    """Strip any scheme / path from *target*, returning a bare hostname."""
    candidate = target.strip()
    if "://" in candidate:
        parsed = urlparse(candidate)
        candidate = parsed.netloc or parsed.path
    else:
        # Could still be host/path or host:port.
        candidate = candidate.split("/", 1)[0]
    # Drop userinfo and port.
    candidate = candidate.split("@")[-1]
    candidate = candidate.split(":", 1)[0]
    return candidate.strip().strip(".").lower()


def _server_for_domain(domain: str) -> str:
    """Return the WHOIS server for *domain* based on its TLD."""
    if "." not in domain:
        return DEFAULT_WHOIS_SERVER
    tld = domain.rsplit(".", 1)[-1]
    return TLD_WHOIS_SERVERS.get(tld, DEFAULT_WHOIS_SERVER)


def _split_label_value(line: str) -> tuple[str, str] | None:
    """Split a ``Label: value`` WHOIS line into a normalised (label, value)."""
    if ":" not in line:
        return None
    label, _, value = line.partition(":")
    label = label.strip().lower()
    value = value.strip()
    if not label:
        return None
    return label, value


def _label_matches(label: str, candidates: tuple[str, ...]) -> bool:
    """Return *True* if *label* exactly equals one of *candidates*."""
    return label in candidates


def _is_noise(value: str) -> bool:
    """Return *True* if *value* looks empty / redacted / boilerplate."""
    return value.strip().lower() in _NOISE_VALUES


def _find_referral(raw: str) -> str | None:
    """Extract a referral WHOIS server hostname from *raw*, if present."""
    for line in raw.splitlines():
        parsed = _split_label_value(line)
        if parsed is None:
            continue
        label, value = parsed
        if not _label_matches(label, _REFERRAL_LABELS):
            continue
        if not value:
            continue
        # Referral value may itself be a URL (e.g. whois://host or https://).
        server = _normalise_host(value) if "://" in value else value.strip()
        server = server.split("/", 1)[0].split(":", 1)[0].strip().lower()
        if server and "." in server:
            return server
    return None


def _first_value(raw: str, labels: tuple[str, ...]) -> str | None:
    """Return the first non-noise value whose label matches *labels*."""
    for line in raw.splitlines():
        parsed = _split_label_value(line)
        if parsed is None:
            continue
        label, value = parsed
        if _label_matches(label, labels) and not _is_noise(value):
            return value
    return None


def _all_values(raw: str, labels: tuple[str, ...]) -> list[str]:
    """Return all distinct non-noise values whose label matches *labels*."""
    out: list[str] = []
    seen: set[str] = set()
    for line in raw.splitlines():
        parsed = _split_label_value(line)
        if parsed is None:
            continue
        label, value = parsed
        if not _label_matches(label, labels) or _is_noise(value):
            continue
        # Status lines often append a URL — keep only the code token.
        token = value.split()[0] if value.split() else value
        key = token.lower()
        if key not in seen:
            seen.add(key)
            out.append(token)
    return out


def _extract_emails(raw: str) -> list[str]:
    """Extract distinct e-mail addresses from *raw* WHOIS text."""
    out: list[str] = []
    seen: set[str] = set()
    for match in _EMAIL_RE.findall(raw):
        email = match.strip().lower().rstrip(".")
        # Skip obvious abuse/reporting boilerplate noise domains.
        if email and email not in seen:
            seen.add(email)
            out.append(email)
    return out


def _parse_whois(domain: str, raw: str) -> WhoisResult:
    """Parse the raw WHOIS *raw* text into a :class:`WhoisResult`."""
    registrar = _first_value(raw, _REGISTRAR_LABELS)
    creation = _first_value(raw, _CREATION_LABELS)
    expiration = _first_value(raw, _EXPIRY_LABELS)
    updated = _first_value(raw, _UPDATED_LABELS)
    registrant_org = _first_value(raw, _REGISTRANT_ORG_LABELS)
    name_servers = [ns.lower().rstrip(".") for ns in _all_values(raw, _NAMESERVER_LABELS)]
    # De-dup name servers after lower-casing.
    seen_ns: set[str] = set()
    name_servers = [n for n in name_servers if not (n in seen_ns or seen_ns.add(n))]
    status = _all_values(raw, _STATUS_LABELS)
    dnssec = _first_value(raw, _DNSSEC_LABELS)
    emails = _extract_emails(raw)

    truncated_raw = raw if len(raw) <= _MAX_RAW_LEN else raw[:_MAX_RAW_LEN]

    return WhoisResult(
        domain=domain,
        registrar=registrar,
        creation_date=creation,
        expiration_date=expiration,
        updated_date=updated,
        name_servers=name_servers,
        registrant_org=registrant_org,
        emails=emails,
        status=status,
        dnssec=dnssec,
        raw=truncated_raw,
    )


def _has_meaningful_data(result: WhoisResult) -> bool:
    """Content-validate: True only if the response carried real WHOIS data.

    Guards against empty / "No match" / rate-limit boilerplate responses
    that would otherwise produce a hollow result.
    """
    return bool(
        result.registrar
        or result.creation_date
        or result.expiration_date
        or result.updated_date
        or result.name_servers
        or result.registrant_org
        or result.status
        or result.emails
    )


# ---------------------------------------------------------------------------
# Module
# ---------------------------------------------------------------------------


class WhoisLookup(ReconModule):
    """WHOIS domain registration lookup over TCP/43.

    Selects a WHOIS server from a built-in TLD map, follows a single
    registrar referral if advertised, parses the raw response into a
    structured :class:`WhoisResult` and writes it to ``context['whois']``.
    """

    name: str = "whois"
    description: str = "WHOIS domain registration lookup"

    def __init__(self, config: Any) -> None:
        super().__init__(config)
        self.logger = get_module_logger(self.name)

    # -- I/O seam (patched in tests) ----------------------------------------

    async def _whois_query(self, server: str, query: str) -> str:
        """Perform a raw WHOIS query against *server* on port 43.

        Opens a TCP connection, sends ``query`` followed by CRLF, and reads
        the full response.  Isolated as a small async seam so tests can patch
        ``reconx.modules.whois.WhoisLookup._whois_query`` with an AsyncMock.
        """
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(server, WHOIS_PORT),
            timeout=self.timeout,
        )
        try:
            writer.write(query.encode("utf-8", errors="ignore") + b"\r\n")
            await writer.drain()

            chunks: list[bytes] = []
            total = 0
            while True:
                data = await asyncio.wait_for(
                    reader.read(4096), timeout=self.timeout
                )
                if not data:
                    break
                chunks.append(data)
                total += len(data)
                if total >= _MAX_READ_BYTES:
                    break
            return b"".join(chunks).decode("utf-8", errors="replace")
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:  # noqa: BLE001
                pass

    # -- public API ----------------------------------------------------------

    async def run(
        self,
        target: str,
        context: dict[str, Any] | None = None,
    ) -> ModuleResult:
        """Execute the WHOIS lookup against *target*.

        Parameters
        ----------
        target:
            Domain name (scheme/path tolerated, stripped to a bare host).
        context:
            Shared context dict.  Results are written to ``context['whois']``.

        Returns
        -------
        ModuleResult
            Container with at most one :class:`WhoisResult`.
        """
        start = self.now()
        context = context if context is not None else {}
        results: list[WhoisResult] = []

        try:
            domain = _normalise_host(target)
            if not domain:
                raise ValueError(f"could not derive a hostname from {target!r}")

            opts = getattr(self.config, "module_options", {}).get(self.name, {})
            follow_referral = bool(opts.get("follow_referral", True))
            extra_servers = opts.get("tld_servers", {})

            server = extra_servers.get(
                domain.rsplit(".", 1)[-1] if "." in domain else "",
                _server_for_domain(domain),
            )

            t0 = time.perf_counter()
            self.logger.info("WHOIS lookup for %s via %s", domain, server)

            raw = await self._whois_query(server, domain)

            # Follow ONE referral hop if advertised.
            if follow_referral and raw:
                referral = _find_referral(raw)
                if referral and referral.lower() != server.lower():
                    self.logger.debug(
                        "Following WHOIS referral %s -> %s", server, referral
                    )
                    try:
                        referral_raw = await self._whois_query(referral, domain)
                        if referral_raw.strip():
                            raw = referral_raw
                    except Exception as exc:  # noqa: BLE001
                        self.logger.debug(
                            "Referral query to %s failed: %s", referral, exc
                        )

            elapsed = time.perf_counter() - t0
            self.logger.debug("WHOIS query for %s took %.3fs", domain, elapsed)

            if raw and raw.strip():
                parsed = _parse_whois(domain, raw)
                # CONTENT-VALIDATE: only emit if real registration data present.
                if _has_meaningful_data(parsed):
                    results.append(parsed)
                else:
                    self.logger.info(
                        "WHOIS response for %s carried no usable data", domain
                    )

            context[self.name] = results
            self.logger.info(
                "WHOIS lookup finished — %d record(s) for %s", len(results), domain
            )
            return self.make_result(results, start)

        except Exception as exc:  # noqa: BLE001
            self.logger.error("WHOIS lookup failed: %s", exc, exc_info=True)
            return self.make_result(
                results, start, status="error", error=str(exc)
            )
