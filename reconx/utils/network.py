"""Network utility functions for ReconX.

Provides async DNS resolution, HTTP fetching, host liveness checks,
and service banner grabbing built on ``aiohttp`` and ``aiodns``.
"""

from __future__ import annotations

import asyncio
import logging
import ssl
from typing import Any, Iterator, Optional

import aiohttp
import aiodns

logger = logging.getLogger("reconx.network")

# Maximum response body size to prevent memory issues (1 MB)
_MAX_BODY_SIZE: int = 1_048_576


# ---------------------------------------------------------------------------
# DNS resolution
# ---------------------------------------------------------------------------

async def resolve_domain(
    domain: str,
    record_type: str = "A",
    timeout: float = 5.0,
) -> list[str]:
    """Resolve a domain name via DNS.

    Uses :mod:`aiodns` for non-blocking resolution.

    Args:
        domain: The domain name to resolve (e.g., ``"example.com"``).
        record_type: DNS record type, such as ``A`` or ``CNAME``.
        timeout: Maximum seconds to wait for the DNS response.

    Returns:
        A list of resolved record values, or an empty list if resolution fails.
    """
    try:
        resolver = aiodns.DNSResolver()
        result = await asyncio.wait_for(
            resolver.query(domain, record_type),
            timeout=timeout,
        )
        values: list[str] = []
        for record in result or []:
            value = getattr(record, "host", None) or getattr(record, "cname", None)
            if value:
                values.append(str(value).rstrip("."))
        logger.debug("Resolved %s %s -> %s", domain, record_type, values)
        return values
    except asyncio.TimeoutError:
        logger.debug("DNS resolution timed out for %s", domain)
    except aiodns.error.DNSError as exc:
        logger.debug("DNS resolution failed for %s: %s", domain, exc)
    except Exception as exc:
        logger.debug("Unexpected error resolving %s: %s", domain, exc)

    return []


class FetchResult(dict):
    """HTTP response object with tuple and dict-style compatibility."""

    def __init__(
        self,
        status_code: int,
        body: str,
        headers: dict[str, str],
        *,
        url: str = "",
        error: str = "",
    ) -> None:
        super().__init__(
            status_code=status_code,
            status=status_code,
            body=body,
            headers=headers,
            url=url,
            error=error,
        )
        self.status_code = status_code
        self.status = status_code
        self.body = body
        self.headers = headers
        self.url = url
        self.error = error

    def __iter__(self) -> Iterator[Any]:
        yield self.status_code
        yield self.body
        yield self.headers


# ---------------------------------------------------------------------------
# HTTP fetching
# ---------------------------------------------------------------------------

def get_default_headers() -> dict[str, str]:
    """Return default HTTP headers with a realistic browser User-Agent.

    Returns:
        Dictionary of commonly expected HTTP request headers.
    """
    return {
        "User-Agent": (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
            "AppleWebKit/537.36 (KHTML, like Gecko) "
            "Chrome/120.0.0.0 Safari/537.36"
        ),
        "Accept": (
            "text/html,application/xhtml+xml,application/xml;"
            "q=0.9,image/avif,image/webp,*/*;q=0.8"
        ),
        "Accept-Language": "en-US,en;q=0.9",
        "Accept-Encoding": "gzip, deflate, br",
        "Connection": "keep-alive",
    }


async def fetch_url(
    url: str,
    method: str = "GET",
    timeout: int = 10,
    headers: Optional[dict[str, str]] = None,
    follow_redirects: bool = True,
    verify_ssl: bool = False,
) -> FetchResult:
    """Fetch a URL and return the response status, body, and headers.

    Args:
        url: The URL to fetch.
        method: HTTP method to use.
        timeout: Request timeout in seconds.
        headers: Optional custom headers (merged with defaults).
        follow_redirects: Whether to follow HTTP 3xx redirects.
        verify_ssl: Whether to verify SSL certificates.

    Returns:
        A :class:`FetchResult` that can be unpacked as
        ``(status_code, body, response_headers)`` or accessed like a dict.
    """
    request_headers = get_default_headers()
    if headers:
        request_headers.update(headers)

    ssl_context: ssl.SSLContext | bool = False if not verify_ssl else True

    connector = aiohttp.TCPConnector(ssl=ssl_context)
    client_timeout = aiohttp.ClientTimeout(total=timeout)

    try:
        async with aiohttp.ClientSession(
            connector=connector,
            timeout=client_timeout,
            headers=request_headers,
        ) as session:
            async with session.request(
                method.upper(),
                url,
                allow_redirects=follow_redirects,
            ) as response:
                # Read body with size cap
                body = await response.text(errors="replace")
                if len(body) > _MAX_BODY_SIZE:
                    body = body[:_MAX_BODY_SIZE]

                resp_headers = {k: v for k, v in response.headers.items()}

                logger.debug("Fetched %s → %d (%d bytes)", url, response.status, len(body))
                return FetchResult(
                    response.status,
                    body,
                    resp_headers,
                    url=str(response.url),
                )

    except asyncio.TimeoutError:
        logger.debug("Request timed out for %s", url)
    except aiohttp.ClientError as exc:
        logger.debug("HTTP error for %s: %s", url, exc)
    except Exception as exc:
        logger.debug("Unexpected error fetching %s: %s", url, exc)

    return FetchResult(0, "", {}, url=url, error="request failed")


# ---------------------------------------------------------------------------
# Liveness check
# ---------------------------------------------------------------------------

async def check_alive(host: str, timeout: float = 5.0) -> bool:
    """Check whether a host is alive by probing HTTPS, then HTTP.

    A host is considered alive if either protocol returns a status
    code below 500.

    Args:
        host: Domain name or IP address to probe.
        timeout: Per-request timeout in seconds.

    Returns:
        ``True`` if the host responds, ``False`` otherwise.
    """
    for scheme in ("https", "http"):
        url = f"{scheme}://{host}"
        status, _, _ = await fetch_url(url, timeout=int(timeout), verify_ssl=False)
        if 0 < status < 500:
            logger.debug("Host %s is alive (%s → %d)", host, scheme, status)
            return True

    logger.debug("Host %s appears down", host)
    return False


# ---------------------------------------------------------------------------
# Banner grabbing
# ---------------------------------------------------------------------------

async def grab_banner(
    host: str, port: int, timeout: float = 3.0
) -> Optional[str]:
    """Attempt to grab a service banner from a host:port.

    Opens a raw TCP connection, sends a CR/LF probe, and reads up to
    1024 bytes of response data.

    Args:
        host: Target hostname or IP address.
        port: Target TCP port.
        timeout: Connection and read timeout in seconds.

    Returns:
        The banner string (stripped), or ``None`` if banner grabbing fails.
    """
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port),
            timeout=timeout,
        )

        # Send a minimal probe
        writer.write(b"\r\n")
        await writer.drain()

        # Read banner
        data = await asyncio.wait_for(reader.read(1024), timeout=timeout)
        writer.close()
        await writer.wait_closed()

        if data:
            banner = data.decode("utf-8", errors="replace").strip()
            logger.debug("Banner from %s:%d → %s", host, port, banner[:80])
            return banner

    except asyncio.TimeoutError:
        logger.debug("Banner grab timed out for %s:%d", host, port)
    except ConnectionRefusedError:
        logger.debug("Connection refused for %s:%d", host, port)
    except OSError as exc:
        logger.debug("OS error grabbing banner from %s:%d: %s", host, port, exc)
    except Exception as exc:
        logger.debug("Unexpected error grabbing banner from %s:%d: %s", host, port, exc)

    return None
