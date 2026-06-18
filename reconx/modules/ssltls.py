"""
SSL/TLS Certificate & Protocol Analyzer Module for ReconX.

This module performs a TLS handshake against the target host (on port 443 plus
any additional TLS ports surfaced by the ``portscan`` module, e.g. 8443) and
inspects the negotiated connection and the presented X.509 certificate.

Checks performed:
  1. Certificate validity — parses issuer/subject (commonName / organizationName),
     notBefore / notAfter, computes days until expiry and the expired flag.
  2. Self-signed detection — issuer == subject.
  3. Subject Alternative Names (SANs).
  4. Negotiated protocol & cipher (from the live TLS object).
  5. Supported-protocol enumeration — pins handshakes to TLSv1.0 / 1.1 / 1.2 / 1.3
     and records which succeed; weak_protocols = succeeded SSLv3 / TLSv1.0 / TLSv1.1.
  6. Weak-cipher detection (RC4 / 3DES / NULL / EXPORT) and expiry-soon (< 30 days).
  7. A letter grade (A..F) derived from the discovered issues.

DISCLAIMER -- ETHICAL USE ONLY
------------------------------
This tool is designed exclusively for **authorised** security assessments.
Scanning targets without explicit, written permission from the asset owner is
illegal in most jurisdictions.  The authors accept no liability for misuse.
Always obtain proper authorisation before running any scan.
"""

from __future__ import annotations

import asyncio
import ssl
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

from reconx.core.logger import get_module_logger
from reconx.core.models import ModuleResult, SSLResult
from reconx.modules.base import ReconModule

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

#: Default TLS port if none is discovered/configured.
DEFAULT_TLS_PORT: int = 443

#: Map of human-readable protocol name -> the ssl.TLSVersion enum to pin.
_PROTOCOL_VERSIONS: dict[str, Any] = {}
for _name, _attr in (
    ("SSLv3", "SSLv3"),
    ("TLSv1.0", "TLSv1"),
    ("TLSv1.1", "TLSv1_1"),
    ("TLSv1.2", "TLSv1_2"),
    ("TLSv1.3", "TLSv1_3"),
):
    _ver = getattr(ssl.TLSVersion, _attr, None)
    if _ver is not None:
        _PROTOCOL_VERSIONS[_name] = _ver

#: Protocols considered weak / deprecated if a handshake succeeds with them.
WEAK_PROTOCOLS: set[str] = {"SSLv3", "TLSv1.0", "TLSv1.1"}

#: Substrings (upper-cased) that mark a cipher suite as weak.
WEAK_CIPHER_TOKENS: tuple[str, ...] = ("RC4", "3DES", "DES", "NULL", "EXPORT", "MD5")

#: Number of days below which a certificate is flagged as "expiring soon".
EXPIRY_WARN_DAYS: int = 30

#: Certificate timestamp format used by the ``ssl`` module
#: (e.g. ``"Jun  1 12:00:00 2025 GMT"``).
_CERT_DATE_FORMAT: str = "%b %d %H:%M:%S %Y %Z"


# ---------------------------------------------------------------------------
# Pure helpers (no I/O — easily unit tested)
# ---------------------------------------------------------------------------


def _normalise_host(target: str) -> str:
    """Reduce an arbitrary target string to a bare hostname.

    Strips any scheme/path so that ``https://example.com/foo`` -> ``example.com``.
    """
    candidate = target.strip()
    if "://" not in candidate:
        candidate = "//" + candidate
    parsed = urlparse(candidate)
    host = parsed.hostname or candidate.replace("//", "", 1)
    return host.strip("/")


def _name_to_str(name: Any) -> str | None:
    """Convert a parsed cert distinguished-name structure to a readable string.

    The ``ssl`` module returns issuer/subject as a tuple of RDN tuples, e.g.
    ``((('commonName', 'example.com'),), (('organizationName', 'Example'),))``.
    Prefers commonName, falling back to organizationName, else a joined form.
    """
    if not name:
        return None
    fields: dict[str, str] = {}
    try:
        for rdn in name:
            for key, value in rdn:
                fields.setdefault(str(key), str(value))
    except (TypeError, ValueError):
        return str(name)
    if "commonName" in fields:
        return fields["commonName"]
    if "organizationName" in fields:
        return fields["organizationName"]
    return ", ".join(f"{k}={v}" for k, v in fields.items()) or None


def _parse_cert_date(value: str | None) -> datetime | None:
    """Parse a certificate ``notBefore``/``notAfter`` timestamp into UTC."""
    if not value:
        return None
    try:
        dt = datetime.strptime(value, _CERT_DATE_FORMAT)
        return dt.replace(tzinfo=timezone.utc)
    except (ValueError, TypeError):
        return None


def _extract_sans(cert: dict[str, Any]) -> list[str]:
    """Extract DNS Subject Alternative Names from a parsed certificate dict."""
    sans: list[str] = []
    for entry in cert.get("subjectAltName", ()) or ():
        try:
            kind, value = entry
        except (TypeError, ValueError):
            continue
        if str(kind).lower() == "dns":
            sans.append(str(value))
    return sans


def _is_weak_cipher(cipher_name: str | None) -> bool:
    """Return True if the cipher suite name contains a known-weak token."""
    if not cipher_name:
        return False
    upper = cipher_name.upper()
    return any(token in upper for token in WEAK_CIPHER_TOKENS)


def _grade_from_issues(issues: list[str], valid: bool) -> str:
    """Derive an A..F letter grade from the list of discovered issues."""
    text = " ".join(issues).lower()
    # Critical conditions -> failing grade.
    if not valid or "expired" in text or "self-signed" in text:
        return "F"
    if "weak protocol" in text or "weak cipher" in text:
        return "C"
    if "expiring" in text:
        return "B"
    if issues:
        return "B"
    return "A"


# ---------------------------------------------------------------------------
# Module
# ---------------------------------------------------------------------------


class SSLAnalyzer(ReconModule):
    """SSL/TLS certificate and protocol analyser.

    Performs a TLS handshake against the target host on port 443 (and any
    additional TLS ports discovered by the ``portscan`` module) and reports
    on certificate validity, supported protocols, negotiated cipher, and any
    security issues.  Writes its results into ``context['ssltls']``.
    """

    name: str = "ssltls"
    description: str = "SSL/TLS certificate and protocol analysis"

    def __init__(self, config: Any) -> None:
        super().__init__(config)
        self.logger = get_module_logger(self.name)

    # -- public API ----------------------------------------------------------

    async def run(
        self,
        target: str,
        context: dict[str, Any] | None = None,
    ) -> ModuleResult:
        """Execute the SSL/TLS analysis against *target*.

        Parameters
        ----------
        target:
            Hostname or URL of the asset to analyse.
        context:
            Shared context dict.  If ``context['portscan']`` is present any
            TLS-capable ports it surfaces (443, 8443, ...) are also analysed.
            Results are written back to ``context['ssltls']``.

        Returns
        -------
        ModuleResult
            One :class:`SSLResult` per analysed ``host:port``.
        """
        start = self.now()
        context = context if context is not None else {}
        results: list[SSLResult] = []

        try:
            host = _normalise_host(target)
            ports = self._collect_ports(context)
            self.logger.info(
                "SSL/TLS analysis starting for %s on port(s): %s",
                host,
                ", ".join(str(p) for p in ports),
            )

            semaphore = asyncio.Semaphore(self.max_concurrency)
            tasks = [self._analyse_port(host, port, semaphore) for port in ports]
            raw_results = await asyncio.gather(*tasks, return_exceptions=True)

            for item in raw_results:
                if isinstance(item, BaseException):
                    self.logger.warning("TLS analysis task raised: %s", item)
                    continue
                if isinstance(item, SSLResult):
                    results.append(item)

            context[self.name] = results
            self.logger.info(
                "SSL/TLS analysis finished — %d host:port result(s)", len(results)
            )
            return self.make_result(results, start)

        except Exception as exc:  # noqa: BLE001
            self.logger.error("SSL/TLS analysis failed: %s", exc, exc_info=True)
            return self.make_result(
                results, start, status="error", error=str(exc)
            )

    # -- port collection -----------------------------------------------------

    def _collect_ports(self, context: dict[str, Any]) -> list[int]:
        """Build the ordered, de-duplicated list of TLS ports to analyse.

        Always includes 443.  Pulls additional ports from
        ``context['portscan']`` (which may be a dict of ``{host: [PortResult]}``
        or a flat list of port results / ints) and from optional module config.
        Only common TLS-bearing ports are added from the port scan.
        """
        opts = getattr(self.config, "module_options", {}).get(self.name, {})
        ports: list[int] = [DEFAULT_TLS_PORT]

        # Operator-configured extra ports.
        for raw in opts.get("ports", []) or []:
            try:
                ports.append(int(raw))
            except (TypeError, ValueError):
                continue

        tls_hint_ports = {443, 8443, 993, 995, 465, 636, 989, 990, 9443, 4443}
        for port in self._iter_portscan_ports(context):
            if port in tls_hint_ports:
                ports.append(port)

        seen: set[int] = set()
        ordered: list[int] = []
        for port in ports:
            if port not in seen:
                seen.add(port)
                ordered.append(port)
        return ordered

    @staticmethod
    def _iter_portscan_ports(context: dict[str, Any]) -> list[int]:
        """Yield candidate port numbers from a ``portscan`` context entry."""
        scan = context.get("portscan")
        if scan is None:
            return []

        entries: list[Any] = []
        if isinstance(scan, dict):
            for value in scan.values():
                if isinstance(value, list):
                    entries.extend(value)
                else:
                    entries.append(value)
        elif isinstance(scan, list):
            entries.extend(scan)
        else:
            entries.append(scan)

        ports: list[int] = []
        for entry in entries:
            port: Any = None
            if isinstance(entry, int):
                port = entry
            elif isinstance(entry, dict):
                port = entry.get("port")
            else:
                port = getattr(entry, "port", None)
            if port is None:
                continue
            try:
                ports.append(int(port))
            except (TypeError, ValueError):
                continue
        return ports

    # -- per-port analysis ---------------------------------------------------

    async def _analyse_port(
        self,
        host: str,
        port: int,
        semaphore: asyncio.Semaphore,
    ) -> SSLResult | None:
        """Fetch the certificate for *host:port* and build an :class:`SSLResult`.

        Returns ``None`` if the TLS handshake could not be completed at all
        (so we never emit a bogus result for an unreachable / non-TLS port).
        """
        async with semaphore:
            try:
                info = await self._fetch_cert(host, port)
            except Exception as exc:  # noqa: BLE001
                self.logger.debug("TLS fetch failed for %s:%d: %s", host, port, exc)
                return None

        if not info or not info.get("connected"):
            return None

        return self._build_result(host, port, info)

    # -- result construction (pure, given an info dict) ----------------------

    def _build_result(
        self,
        host: str,
        port: int,
        info: dict[str, Any],
    ) -> SSLResult:
        """Translate a raw ``_fetch_cert`` info dict into an :class:`SSLResult`."""
        cert: dict[str, Any] = info.get("cert") or {}

        issuer = _name_to_str(cert.get("issuer"))
        subject = _name_to_str(cert.get("subject"))
        not_before_dt = _parse_cert_date(cert.get("notBefore"))
        not_after_dt = _parse_cert_date(cert.get("notAfter"))
        sans = _extract_sans(cert)

        # Self-signed: issuer matches subject (and both are present).
        self_signed = bool(issuer and subject and issuer == subject)

        # Expiry computation.
        days_until_expiry: int | None = None
        expired = False
        now = datetime.now(timezone.utc)
        if not_after_dt is not None:
            delta = not_after_dt - now
            days_until_expiry = delta.days
            expired = not_after_dt <= now

        # When chain verification failed we may have no parsed cert, but the
        # verify error still tells us *why* (expired / self-signed / mismatch).
        verify_error = str(info.get("verify_error") or "")
        vlow = verify_error.lower()
        hostname_mismatch = False
        if vlow:
            if "expired" in vlow:
                expired = True
            if "self" in vlow and "sign" in vlow:
                self_signed = True
            if "hostname" in vlow or "doesn't match" in vlow or "ip address mismatch" in vlow:
                hostname_mismatch = True

        protocol = info.get("protocol")
        cipher = info.get("cipher")
        supported = list(info.get("supported_protocols", []) or [])
        weak_protocols = [p for p in supported if p in WEAK_PROTOCOLS]

        # A cert is "valid" if we got one, it isn't expired, and isn't self-signed.
        valid = bool(cert) and not expired and not self_signed

        issues: list[str] = []
        if not cert:
            if verify_error:
                issues.append(f"Certificate validation failed: {verify_error}")
            else:
                issues.append("No certificate could be parsed")
        if hostname_mismatch:
            issues.append("Certificate hostname mismatch")
        if expired:
            issues.append("Certificate expired")
        if self_signed:
            issues.append("Self-signed certificate")
        if (
            not expired
            and days_until_expiry is not None
            and days_until_expiry < EXPIRY_WARN_DAYS
        ):
            issues.append(
                f"Certificate expiring soon ({days_until_expiry} day(s) left)"
            )
        for proto in weak_protocols:
            issues.append(f"Weak protocol supported: {proto}")
        if _is_weak_cipher(cipher):
            issues.append(f"Weak cipher negotiated: {cipher}")

        grade = _grade_from_issues(issues, valid)

        return SSLResult(
            host=host,
            port=port,
            valid=valid,
            expired=expired,
            self_signed=self_signed,
            issuer=issuer,
            subject=subject,
            not_before=cert.get("notBefore"),
            not_after=cert.get("notAfter"),
            days_until_expiry=days_until_expiry,
            protocol=protocol,
            supported_protocols=supported,
            weak_protocols=weak_protocols,
            cipher=cipher,
            san=sans,
            issues=issues,
            grade=grade,
        )

    # -- raw TLS I/O seam (patched in tests) ---------------------------------

    async def _fetch_cert(self, host: str, port: int) -> dict[str, Any]:
        """Perform all raw TLS work for *host:port* and return a plain dict.

        This is the single seam that touches the network.  Tests patch this
        method so the rest of the module can be exercised fully offline.

        Returns a dict with keys:
            ``connected``           — bool, whether the primary handshake worked.
            ``cert``                — parsed peer certificate dict (may be ``{}``).
            ``protocol``            — negotiated protocol string (e.g. TLSv1.3).
            ``cipher``              — negotiated cipher suite name.
            ``supported_protocols`` — list of protocol names that handshook OK.
        """
        info: dict[str, Any] = {
            "connected": False,
            "cert": {},
            "protocol": None,
            "cipher": None,
            "supported_protocols": [],
            "verify_error": None,
        }

        async def _handshake(ctx: "ssl.SSLContext") -> dict[str, Any] | None:
            """Run one handshake and return negotiated params + parsed cert."""
            writer = None
            try:
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(host, port, ssl=ctx, server_hostname=host),
                    timeout=self.timeout,
                )
                ssl_obj = writer.get_extra_info("ssl_object")
                if ssl_obj is None:
                    return None
                data: dict[str, Any] = {
                    "protocol": ssl_obj.version(),
                    "cipher": None,
                    "cert": {},
                }
                cipher_tuple = ssl_obj.cipher()
                if cipher_tuple:
                    data["cipher"] = cipher_tuple[0]
                try:
                    cert = ssl_obj.getpeercert()
                    if cert:
                        data["cert"] = cert
                except (ValueError, ssl.SSLError):
                    pass
                return data
            finally:
                if writer is not None:
                    try:
                        writer.close()
                        await writer.wait_closed()
                    except Exception:  # noqa: BLE001
                        pass

        # --- 1) Verifying handshake: REQUIRED to populate getpeercert(). ---
        # CPython only exposes the parsed peer certificate when the chain is
        # actually verified; a CERT_NONE context returns an empty dict.
        try:
            data = await _handshake(ssl.create_default_context())
            if data:
                info["connected"] = True
                info["protocol"] = data["protocol"]
                info["cipher"] = data["cipher"]
                info["cert"] = data["cert"]
        except ssl.SSLCertVerificationError as exc:
            info["verify_error"] = str(getattr(exc, "verify_message", "") or exc)
        except ssl.SSLError as exc:
            info["verify_error"] = str(exc)
        except (asyncio.TimeoutError, OSError) as exc:
            self.logger.debug("Verifying TLS handshake failed %s:%d: %s", host, port, exc)

        # --- 2) Tolerant fallback: untrusted/expired/self-signed certs. ---
        # We still learn the negotiated protocol/cipher even if the cert dict
        # stays empty; the *reason* lives in verify_error from step 1.
        if not info["cert"]:
            tctx = ssl.create_default_context()
            tctx.check_hostname = False
            tctx.verify_mode = ssl.CERT_NONE
            try:
                data = await _handshake(tctx)
                if data:
                    info["connected"] = True
                    info["protocol"] = info["protocol"] or data["protocol"]
                    info["cipher"] = info["cipher"] or data["cipher"]
                    if data["cert"]:
                        info["cert"] = data["cert"]
            except (asyncio.TimeoutError, OSError, ssl.SSLError) as exc:
                self.logger.debug("Tolerant TLS handshake failed %s:%d: %s", host, port, exc)

        if not info["connected"]:
            return info

        # --- Enumerate supported protocol versions via pinned handshakes. ---
        supported: list[str] = []
        for proto_name, version in _PROTOCOL_VERSIONS.items():
            if await self._probe_protocol(host, port, version):
                supported.append(proto_name)
        info["supported_protocols"] = supported

        return info

    async def _probe_protocol(self, host: str, port: int, version: Any) -> bool:
        """Attempt a handshake pinned to exactly one TLS *version*.

        Returns ``True`` if the handshake succeeded with that version only.
        """
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            ctx.minimum_version = version
            ctx.maximum_version = version
        except (ValueError, ssl.SSLError):
            # The local OpenSSL build refuses to pin this (deprecated) version.
            return False

        writer = None
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port, ssl=ctx, server_hostname=host),
                timeout=self.timeout,
            )
            ssl_obj = writer.get_extra_info("ssl_object")
            return ssl_obj is not None
        except (asyncio.TimeoutError, OSError, ssl.SSLError):
            return False
        except Exception:  # noqa: BLE001
            return False
        finally:
            if writer is not None:
                try:
                    writer.close()
                    await writer.wait_closed()
                except Exception:  # noqa: BLE001
                    pass
