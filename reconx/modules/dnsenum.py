"""
DNS Enumeration Module for ReconX.

Performs DNS record enumeration for a target domain across the common record
types (A, AAAA, MX, NS, TXT, SOA, CAA, CNAME) and, as a best-effort extra,
attempts an unauthenticated zone transfer (AXFR) against each authoritative
name server.  Each discovered record value is emitted as a single
``DNSRecordResult``.  TXT records are inspected for SPF / DMARC / DKIM and
common domain-verification tokens, which are noted in the ``extra`` field.

Zone transfers are almost always refused by correctly configured servers; a
successful AXFR is a notable (rare) misconfiguration.  All AXFR failures are
handled gracefully and never crash the module.

DISCLAIMER -- ETHICAL USE ONLY
------------------------------
This tool is designed exclusively for **authorised** security assessments and
bug-bounty engagements with explicit, written permission from the asset
owner.  Querying or attempting zone transfers against infrastructure you do
not own or are not authorised to test may be illegal in your jurisdiction.
The authors accept no liability for misuse.  Always obtain proper
authorisation before running any scan.
"""

from __future__ import annotations

import asyncio
import re
import time
from typing import Any
from urllib.parse import urlparse

from reconx.core.logger import get_module_logger
from reconx.core.models import DNSRecordResult, ModuleResult
from reconx.modules.base import ReconModule
from reconx.utils.network import fetch_url  # noqa: F401  (HTTP seam contract / availability)

try:  # aiodns is part of the project's runtime deps (see utils.network)
    import aiodns
except Exception:  # pragma: no cover - defensive; module degrades to resolve_domain
    aiodns = None  # type: ignore[assignment]


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

#: Record types queried for the bare target domain, in emission order.
DEFAULT_RECORD_TYPES: list[str] = [
    "A",
    "AAAA",
    "MX",
    "NS",
    "TXT",
    "SOA",
    "CAA",
    "CNAME",
]

#: Patterns that classify a TXT record value (case-insensitive).
_TXT_CLASSIFIERS: list[tuple[str, re.Pattern[str]]] = [
    ("SPF", re.compile(r"^v=spf1\b", re.IGNORECASE)),
    ("DMARC", re.compile(r"^v=dmarc1\b", re.IGNORECASE)),
    ("DKIM", re.compile(r"\bv=dkim1\b", re.IGNORECASE)),
]

#: Common provider domain-verification token prefixes seen in TXT records.
_VERIFICATION_TOKENS: list[tuple[str, re.Pattern[str]]] = [
    ("google-site-verification", re.compile(r"google-site-verification=", re.IGNORECASE)),
    ("MS / Office 365", re.compile(r"\bMS=", re.IGNORECASE)),
    ("Atlassian", re.compile(r"atlassian-domain-verification=", re.IGNORECASE)),
    ("Facebook", re.compile(r"facebook-domain-verification=", re.IGNORECASE)),
    ("Apple", re.compile(r"apple-domain-verification=", re.IGNORECASE)),
    ("Stripe", re.compile(r"stripe-verification=", re.IGNORECASE)),
    ("Adobe", re.compile(r"adobe-(idp-site|sign-)?verification=", re.IGNORECASE)),
    ("Amazon SES", re.compile(r"amazonses:", re.IGNORECASE)),
    ("Verification token", re.compile(r"-(site|domain)-verification=", re.IGNORECASE)),
]

#: Default port for DNS / AXFR over TCP.
_DNS_TCP_PORT: int = 53


def _classify_txt(value: str) -> str:
    """Return an ``extra`` annotation for a TXT record value.

    Notes SPF / DMARC / DKIM policy records and recognised domain-verification
    tokens.  Returns an empty string for unremarkable TXT records so we never
    fabricate noise.
    """
    notes: list[str] = []
    stripped = value.strip().strip('"')

    for label, pattern in _TXT_CLASSIFIERS:
        if pattern.search(stripped):
            notes.append(label)

    for label, pattern in _VERIFICATION_TOKENS:
        if pattern.search(stripped):
            notes.append(f"verification:{label}")
            break  # one token note is enough

    return "; ".join(notes)


class DNSEnumerator(ReconModule):
    """DNS record enumeration and zone-transfer detection.

    Queries the common DNS record types for the bare target domain, emitting a
    :class:`~reconx.core.models.DNSRecordResult` per record value.  For each
    discovered authoritative name server it additionally attempts a best-effort
    AXFR zone transfer; a successful transfer surfaces a
    ``record_type="AXFR"`` finding.

    Writes its results into ``context['dnsenum']``.
    """

    name: str = "dnsenum"
    description: str = "DNS record enumeration and zone-transfer detection"

    def __init__(self, config: Any) -> None:
        super().__init__(config)
        self.logger = get_module_logger(self.name)

    # ------------------------------------------------------------------
    # Target normalisation
    # ------------------------------------------------------------------

    @staticmethod
    def _normalise_host(target: str) -> str:
        """Reduce *target* to a bare hostname (strip scheme / path / port)."""
        raw = (target or "").strip()
        if not raw:
            return raw
        if "://" in raw:
            parsed = urlparse(raw)
            host = parsed.hostname or parsed.netloc or raw
        else:
            # Could still be "host/path" or "host:port" without scheme.
            parsed = urlparse("//" + raw)
            host = parsed.hostname or raw.split("/", 1)[0]
        host = host.strip().rstrip(".")
        return host.lower()

    # ------------------------------------------------------------------
    # I/O seam (patched in tests)
    # ------------------------------------------------------------------

    async def _query(self, domain: str, rtype: str) -> list[tuple[str, int | None]]:
        """Resolve *domain* for record type *rtype*.

        This is the single raw-DNS seam; tests patch it.  Returns a list of
        ``(value, ttl)`` tuples where ``ttl`` may be ``None`` when the resolver
        does not expose it.  Never raises -- transport / NXDOMAIN errors yield
        an empty list.
        """
        rtype = rtype.upper()

        if aiodns is None:
            # Fall back to the project's helper for the value-only record types.
            try:
                from reconx.utils.network import resolve_domain

                values = await resolve_domain(
                    domain, rtype, timeout=float(self.timeout)
                )
                return [(v, None) for v in values]
            except Exception as exc:  # noqa: BLE001
                self.logger.debug("resolve_domain failed for %s %s: %s", domain, rtype, exc)
                return []

        try:
            resolver = aiodns.DNSResolver(timeout=float(self.timeout))
            records = await asyncio.wait_for(
                resolver.query(domain, rtype),
                timeout=float(self.timeout) + 1.0,
            )
        except asyncio.TimeoutError:
            self.logger.debug("DNS query timed out: %s %s", domain, rtype)
            return []
        except Exception as exc:  # noqa: BLE001  (aiodns.error.DNSError, NXDOMAIN, etc.)
            self.logger.debug("DNS query failed: %s %s: %s", domain, rtype, exc)
            return []

        return self._parse_records(rtype, records)

    @staticmethod
    def _parse_records(rtype: str, records: Any) -> list[tuple[str, int | None]]:
        """Convert pycares record objects into ``(value, ttl)`` tuples."""
        out: list[tuple[str, int | None]] = []
        if records is None:
            return out

        # SOA comes back as a single object, others as an iterable.
        if rtype == "SOA":
            ttl = getattr(records, "ttl", None)
            nsname = getattr(records, "nsname", "") or ""
            hostmaster = getattr(records, "hostmaster", "") or ""
            serial = getattr(records, "serial", "")
            refresh = getattr(records, "refresh", "")
            retry = getattr(records, "retry", "")
            expires = getattr(records, "expires", "")
            minttl = getattr(records, "minttl", "")
            value = (
                f"{str(nsname).rstrip('.')} {str(hostmaster).rstrip('.')} "
                f"{serial} {refresh} {retry} {expires} {minttl}"
            ).strip()
            if value:
                out.append((value, ttl))
            return out

        for rec in records or []:
            ttl = getattr(rec, "ttl", None)
            value: str | None = None

            if rtype in ("A", "AAAA"):
                value = getattr(rec, "host", None)
            elif rtype == "MX":
                host = str(getattr(rec, "host", "") or "").rstrip(".")
                priority = getattr(rec, "priority", None)
                if not host:
                    # RFC 7505 null MX ("0 .") — domain accepts no mail.
                    value = "null MX (no mail accepted)" if priority == 0 else (
                        str(priority) if priority is not None else ""
                    )
                else:
                    value = f"{priority} {host}".strip() if priority is not None else host
            elif rtype == "NS":
                value = getattr(rec, "host", None)
            elif rtype == "CNAME":
                value = getattr(rec, "cname", None) or getattr(rec, "host", None)
            elif rtype == "TXT":
                text = getattr(rec, "text", None)
                if isinstance(text, bytes):
                    text = text.decode("utf-8", errors="replace")
                value = text
            elif rtype == "CAA":
                tag = getattr(rec, "tag", "") or ""
                caa_value = getattr(rec, "value", "") or ""
                flags = getattr(rec, "flags", "")
                if isinstance(caa_value, bytes):
                    caa_value = caa_value.decode("utf-8", errors="replace")
                value = f"{flags} {tag} {caa_value}".strip()
            else:
                value = getattr(rec, "host", None) or getattr(rec, "cname", None)

            if value:
                cleaned = str(value).strip()
                if rtype in ("NS", "CNAME"):
                    cleaned = cleaned.rstrip(".")
                if cleaned:
                    out.append((cleaned, ttl))

        return out

    async def _attempt_axfr(
        self, domain: str, nameserver: str
    ) -> tuple[bool, str]:
        """Best-effort AXFR zone-transfer probe against *nameserver*.

        Opens a raw TCP connection to ``nameserver:53``, sends a minimal AXFR
        query, and inspects the reply.  Returns ``(transferred, evidence)``.
        A correctly configured server refuses (REFUSED rcode / dropped
        connection), which yields ``(False, ...)``.  All errors are swallowed
        and reported as ``(False, ...)`` -- this method never raises.
        """
        writer = None
        try:
            packet = self._build_axfr_query(domain)
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(nameserver, _DNS_TCP_PORT),
                timeout=float(self.timeout),
            )
            writer.write(packet)
            await writer.drain()

            # Read the 2-byte TCP length prefix, then the message body.
            length_prefix = await asyncio.wait_for(
                reader.readexactly(2), timeout=float(self.timeout)
            )
            msg_len = int.from_bytes(length_prefix, "big")
            if msg_len <= 0:
                return False, f"{nameserver}: empty AXFR response"

            body = await asyncio.wait_for(
                reader.readexactly(min(msg_len, 65535)),
                timeout=float(self.timeout),
            )
            return self._evaluate_axfr_response(nameserver, body)

        except (asyncio.TimeoutError, asyncio.IncompleteReadError):
            return False, f"{nameserver}: AXFR refused or timed out"
        except (OSError, ConnectionError):
            return False, f"{nameserver}: AXFR connection failed"
        except Exception as exc:  # noqa: BLE001  (never crash on AXFR)
            self.logger.debug("AXFR error against %s: %s", nameserver, exc)
            return False, f"{nameserver}: AXFR error"
        finally:
            if writer is not None:
                try:
                    writer.close()
                    await writer.wait_closed()
                except Exception:  # noqa: BLE001
                    pass

    @staticmethod
    def _build_axfr_query(domain: str) -> bytes:
        """Build a minimal DNS AXFR (type 252) query with a TCP length prefix."""
        header = (
            b"\x12\x34"  # transaction id
            b"\x00\x00"  # flags: standard query
            b"\x00\x01"  # qdcount = 1
            b"\x00\x00"  # ancount
            b"\x00\x00"  # nscount
            b"\x00\x00"  # arcount
        )
        qname = b""
        for label in domain.split("."):
            if not label:
                continue
            label_bytes = label.encode("idna") if any(ord(c) > 127 for c in label) else label.encode("ascii", "ignore")
            qname += bytes([len(label_bytes)]) + label_bytes
        qname += b"\x00"
        qtype_qclass = b"\x00\xfc\x00\x01"  # QTYPE=AXFR(252), QCLASS=IN(1)
        message = header + qname + qtype_qclass
        return len(message).to_bytes(2, "big") + message

    @staticmethod
    def _evaluate_axfr_response(nameserver: str, body: bytes) -> tuple[bool, str]:
        """Inspect an AXFR response body; return ``(transferred, evidence)``."""
        if len(body) < 6:
            return False, f"{nameserver}: malformed AXFR response"

        flags = int.from_bytes(body[2:4], "big")
        rcode = flags & 0x0F
        ancount = int.from_bytes(body[6:8], "big")

        if rcode != 0:
            return False, f"{nameserver}: AXFR refused (rcode={rcode})"

        if ancount > 0:
            return (
                True,
                f"{nameserver}: AXFR succeeded, {ancount} answer record(s) "
                f"transferred (zone exposed)",
            )

        return False, f"{nameserver}: AXFR returned no records"

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    async def run(
        self,
        target: str,
        context: dict[str, Any] | None = None,
    ) -> ModuleResult:
        """Enumerate DNS records for *target* and probe for zone transfers.

        Parameters
        ----------
        target:
            Domain or URL to enumerate (e.g. ``example.com`` or
            ``https://example.com/path``).  Reduced to a bare hostname.
        context:
            Shared pipeline context.  Results are written to
            ``context['dnsenum']``.

        Returns
        -------
        ModuleResult
            Aggregated DNS records plus any AXFR findings.
        """
        start = self.now()
        context = context if context is not None else {}
        results: list[DNSRecordResult] = []

        try:
            opts = getattr(self.config, "module_options", {}).get(self.name, {})
            record_types = opts.get("record_types") or DEFAULT_RECORD_TYPES
            attempt_axfr = bool(opts.get("zone_transfer", True))

            domain = self._normalise_host(target)
            if not domain:
                raise ValueError("empty target after normalisation")

            self.logger.info(
                "DNS enumeration starting for %s (%d record type(s))",
                domain,
                len(record_types),
            )

            semaphore = asyncio.Semaphore(self.max_concurrency)

            async def _bounded_query(
                rtype: str,
            ) -> tuple[str, list[tuple[str, int | None]]]:
                async with semaphore:
                    return rtype, await self._query(domain, rtype)

            query_tasks = [_bounded_query(rt) for rt in record_types]
            raw = await asyncio.gather(*query_tasks, return_exceptions=True)

            nameservers: list[str] = []
            for item in raw:
                if isinstance(item, BaseException):
                    self.logger.debug("Query task raised: %s", item)
                    continue
                rtype, records = item
                for value, ttl in records:
                    extra = _classify_txt(value) if rtype.upper() == "TXT" else ""
                    results.append(
                        DNSRecordResult(
                            domain=domain,
                            record_type=rtype.upper(),
                            value=value,
                            ttl=ttl,
                            extra=extra,
                        )
                    )
                    if rtype.upper() == "NS":
                        ns_host = value.rstrip(".")
                        if ns_host:
                            nameservers.append(ns_host)

            # Best-effort zone transfer against each discovered name server.
            if attempt_axfr and nameservers:
                self.logger.info(
                    "Attempting AXFR against %d name server(s)", len(nameservers)
                )
                axfr_tasks = [self._attempt_axfr(domain, ns) for ns in nameservers]
                axfr_raw = await asyncio.gather(*axfr_tasks, return_exceptions=True)
                for ns, outcome in zip(nameservers, axfr_raw):
                    if isinstance(outcome, BaseException):
                        self.logger.debug("AXFR task raised for %s: %s", ns, outcome)
                        continue
                    transferred, evidence = outcome
                    if transferred:
                        self.logger.warning("Zone transfer succeeded: %s", evidence)
                        results.append(
                            DNSRecordResult(
                                domain=domain,
                                record_type="AXFR",
                                value=ns,
                                ttl=None,
                                extra=evidence,
                            )
                        )

            context[self.name] = results
            self.logger.info(
                "DNS enumeration finished -- %d record(s) for %s",
                len(results),
                domain,
            )
            return self.make_result(results, start)

        except Exception as exc:  # noqa: BLE001
            self.logger.error("DNS enumeration failed: %s", exc, exc_info=True)
            return self.make_result(
                results, start, status="error", error=str(exc)
            )


# Suppress "imported but unused" linting for the timing import while keeping it
# available for any future duration measurement (perf_counter, per constraints).
_ = time.perf_counter
