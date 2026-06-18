"""
reconx.modules.portscan
~~~~~~~~~~~~~~~~~~~~~~~

Asynchronous TCP port scanner with service detection and banner grabbing.

Scans the primary target on the full default port list (~100 ports) and
optionally scans discovered subdomains on a reduced set of top-20 ports.
Banners are grabbed by sending protocol-specific probes and reading the
initial server response.
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from reconx.modules.base import ReconModule
from reconx.core.models import PortResult, ModuleResult
from reconx.core.logger import get_module_logger
from reconx.utils.network import resolve_domain


# ──────────────────────────────────────────────────────────────────────
# Service / port look-up tables
# ──────────────────────────────────────────────────────────────────────

SERVICE_MAP: Dict[int, str] = {
    20: "ftp-data",
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "dns",
    67: "dhcp",
    69: "tftp",
    80: "http",
    110: "pop3",
    111: "rpcbind",
    119: "nntp",
    123: "ntp",
    135: "msrpc",
    137: "netbios-ns",
    139: "netbios-ssn",
    143: "imap",
    161: "snmp",
    162: "snmptrap",
    179: "bgp",
    389: "ldap",
    443: "https",
    445: "microsoft-ds",
    465: "smtps",
    514: "syslog",
    515: "printer",
    523: "ibm-db2",
    587: "submission",
    636: "ldaps",
    873: "rsync",
    993: "imaps",
    995: "pop3s",
    1080: "socks",
    1433: "mssql",
    1434: "mssql-udp",
    1521: "oracle",
    1723: "pptp",
    2049: "nfs",
    2181: "zookeeper",
    3306: "mysql",
    3389: "ms-wbt-server",
    5432: "postgresql",
    5672: "amqp",
    5900: "vnc",
    6379: "redis",
    6443: "kubernetes-api",
    8080: "http-proxy",
    8443: "https-alt",
    8888: "sun-answerbook",
    9090: "zeus-admin",
    9200: "elasticsearch",
    9300: "elasticsearch-transport",
    27017: "mongodb",
}

# Top-100 commonly scanned TCP ports
DEFAULT_PORTS: List[int] = sorted(
    set(SERVICE_MAP.keys())
    | {
        81, 82, 83, 88, 444, 500, 548, 554, 631, 888,
        902, 1025, 1026, 1027, 1028, 1029, 1194, 1883,
        2000, 2082, 2083, 2086, 2087, 2222, 2375, 2376,
        3000, 3128, 3268, 3690,
        4000, 4443, 4567, 4848,
        5000, 5001, 5601, 5985, 5986,
        6000, 6066,
        7001, 7002, 7443, 7474,
        8000, 8001, 8008, 8081, 8082, 8083, 8084, 8085,
        8086, 8087, 8088, 8089, 8090, 8161, 8444, 8500,
        8834, 8880,
        9000, 9001, 9042, 9091, 9100, 9160, 9443, 9999,
        10000, 10443, 11211, 15672, 27018, 50000,
    }
)

TOP20_PORTS: List[int] = [
    21, 22, 23, 25, 53, 80, 110, 143, 443, 445,
    993, 995, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 9200,
]

# Protocol-specific banner probes
_HTTP_PROBE = b"HEAD / HTTP/1.0\r\nHost: target\r\n\r\n"
_SMTP_PROBE = b"EHLO reconx\r\n"
_GENERIC_PROBE = b"\r\n"

BANNER_PROBES: Dict[int, bytes] = {
    21: b"",         # FTP — server sends banner on connect
    22: b"",         # SSH — server sends banner on connect
    23: b"",         # Telnet — server sends banner on connect
    25: _SMTP_PROBE,
    80: _HTTP_PROBE,
    110: b"",        # POP3 — server sends banner on connect
    143: b"",        # IMAP — server sends banner on connect
    443: _HTTP_PROBE,
    587: _SMTP_PROBE,
    3306: b"",       # MySQL — server sends banner on connect
    5432: b"",       # PostgreSQL — server sends banner on connect
    6379: b"INFO\r\n",  # Redis
    8000: _HTTP_PROBE,
    8080: _HTTP_PROBE,
    8443: _HTTP_PROBE,
    8888: _HTTP_PROBE,
    9200: _HTTP_PROBE,
    27017: b"",      # MongoDB — may send banner on connect
}


class PortScanner(ReconModule):
    """Asynchronous TCP port scanner with banner grabbing."""

    name: str = "portscan"
    description: str = "Async TCP port scanner with banner grabbing"

    async def scan_port(
        self,
        host: str,
        port: int,
        timeout: float = 3.0,
    ) -> Optional[PortResult]:
        """Attempt a TCP connect to *host*:*port* and grab any banner.

        Parameters
        ----------
        host:
            Target hostname or IP address.
        port:
            TCP port number.
        timeout:
            Connection timeout in seconds.

        Returns
        -------
        PortResult | None
            A result object if the port is open, otherwise ``None``.
        """
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port),
                timeout=timeout,
            )
        except (asyncio.TimeoutError, OSError, ConnectionRefusedError):
            return None
        except Exception:  # noqa: BLE001
            return None

        banner: Optional[str] = None
        try:
            probe = BANNER_PROBES.get(port, _GENERIC_PROBE)
            if probe:
                writer.write(probe)
                await writer.drain()

            raw = await asyncio.wait_for(reader.read(1024), timeout=2.0)
            if raw:
                banner = raw.decode("utf-8", errors="replace").strip()
        except (asyncio.TimeoutError, OSError):
            pass
        except Exception:  # noqa: BLE001
            pass
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:  # noqa: BLE001
                pass

        service = SERVICE_MAP.get(port, "unknown")

        # Try to extract version info from banner
        version: Optional[str] = None
        if banner:
            # SSH version
            if port == 22 and banner.startswith("SSH-"):
                version = banner.split("\n")[0]
            # HTTP Server header
            elif "Server:" in banner:
                for line in banner.split("\n"):
                    if line.lower().startswith("server:"):
                        version = line.split(":", 1)[1].strip()
                        break

        return PortResult(
            host=host,
            port=port,
            state="open",
            service=service,
            banner=banner,
            version=version,
        )

    async def scan_host(
        self,
        host: str,
        ports: List[int],
    ) -> List[PortResult]:
        """Scan all *ports* on *host* concurrently.

        Parameters
        ----------
        host:
            Target hostname or IP.
        ports:
            List of TCP port numbers to probe.

        Returns
        -------
        list[PortResult]
            Open ports with service and banner information.
        """
        semaphore = asyncio.Semaphore(self.max_concurrency)

        async def _bounded_scan(port: int) -> Optional[PortResult]:
            async with semaphore:
                return await self.scan_port(host, port, timeout=self.timeout)

        tasks = [asyncio.create_task(_bounded_scan(p)) for p in ports]
        results = await asyncio.gather(*tasks, return_exceptions=True)

        open_ports: List[PortResult] = []
        for r in results:
            if isinstance(r, PortResult):
                open_ports.append(r)
        return open_ports

    async def run(self, target: str, context: Dict[str, Any]) -> ModuleResult:
        """Scan the primary target and (optionally) discovered subdomains.

        Parameters
        ----------
        target:
            Primary target hostname or IP.
        context:
            Pipeline context.  Reads ``context['subdomains']`` if present.
            Sets ``context['ports']`` = ``{host: [PortResult, ...]}``.

        Returns
        -------
        ModuleResult
        """
        start_time = self.now()
        ports = getattr(self.config, "ports", None) or DEFAULT_PORTS
        self.logger.info("Starting port scan on %s (%d ports)", target, len(ports))

        all_results: List[PortResult] = []
        port_context: Dict[str, List[PortResult]] = {}

        # Scan primary target
        primary_results = await self.scan_host(target, ports)
        all_results.extend(primary_results)
        port_context[target] = primary_results
        self.logger.info(
            "Host %s: %d open ports", target, len(primary_results)
        )

        # Scan subdomains on reduced port set
        subdomains: List[str] = context.get("subdomains", [])
        if subdomains:
            self.logger.info(
                "Scanning %d subdomains on top-%d ports",
                len(subdomains),
                len(TOP20_PORTS),
            )
            for sub in subdomains:
                if sub == target:
                    continue
                try:
                    sub_results = await self.scan_host(sub, TOP20_PORTS)
                    all_results.extend(sub_results)
                    port_context[sub] = sub_results
                    if sub_results:
                        self.logger.info(
                            "Host %s: %d open ports", sub, len(sub_results)
                        )
                except Exception as exc:  # noqa: BLE001
                    self.logger.warning("Error scanning %s: %s", sub, exc)

        context["ports"] = port_context
        self.logger.info(
            "Port scan complete: %d total open ports across %d hosts",
            len(all_results),
            len(port_context),
        )
        return self.make_result(all_results, start_time)
