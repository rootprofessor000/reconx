"""ReconX modules package.

Provides the MODULE_REGISTRY mapping module names to their classes,
and imports all available module classes.
"""

from reconx.modules.base import ReconModule

# Module registry maps module name -> module class.
MODULE_REGISTRY: dict[str, type[ReconModule]] = {}


def register(cls: type[ReconModule]) -> type[ReconModule]:
    """Decorator to register a module class in the global registry.

    Args:
        cls: The module class to register.

    Returns:
        The same class, unmodified.
    """
    MODULE_REGISTRY[cls.name] = cls
    return cls


def get_module(name: str) -> type[ReconModule] | None:
    """Retrieve a registered module class by name.

    Args:
        name: The module's ``name`` attribute (e.g., ``"subdomain"``).

    Returns:
        The module class, or ``None`` if not found.
    """
    return MODULE_REGISTRY.get(name)


def list_modules() -> list[str]:
    """Return a sorted list of all registered module names."""
    return sorted(MODULE_REGISTRY.keys())


# ---------------------------------------------------------------------------
# Auto-import all modules so they register themselves in MODULE_REGISTRY.
# ---------------------------------------------------------------------------
from reconx.modules.subdomain import SubdomainEnumerator  # noqa: E402,F401
from reconx.modules.portscan import PortScanner  # noqa: E402,F401
from reconx.modules.techfp import TechFingerprinter  # noqa: E402,F401
from reconx.modules.screenshot import ScreenshotCapture  # noqa: E402,F401
from reconx.modules.subtakeover import SubdomainTakeover  # noqa: E402,F401
from reconx.modules.headers import SecurityHeadersAnalyzer  # noqa: E402,F401
from reconx.modules.dirbrute import DirBruteForcer  # noqa: E402,F401
from reconx.modules.jsanalyzer import JSAnalyzer  # noqa: E402,F401
from reconx.modules.sqli import SQLiScanner  # noqa: E402,F401
from reconx.modules.xss import XSSScanner  # noqa: E402,F401
from reconx.modules.ssrf import SSRFDetector  # noqa: E402,F401
from reconx.modules.csrf import CSRFChecker  # noqa: E402,F401
from reconx.modules.nuclei import NucleiScanner  # noqa: E402,F401
from reconx.modules.git import GitScanner  # noqa: E402,F401
from reconx.modules.bucket import BucketScanner  # noqa: E402,F401
from reconx.modules.cms import CMSScanner  # noqa: E402,F401
from reconx.modules.waf import WAFScanner  # noqa: E402,F401
from reconx.modules.cors import CORSScanner  # noqa: E402,F401
from reconx.modules.dnsenum import DNSEnumerator  # noqa: E402,F401
from reconx.modules.whois import WhoisLookup  # noqa: E402,F401
from reconx.modules.wayback import WaybackHarvester  # noqa: E402,F401
from reconx.modules.favicon import FaviconHasher  # noqa: E402,F401
from reconx.modules.openredirect import OpenRedirectScanner  # noqa: E402,F401
from reconx.modules.lfi import LFIScanner  # noqa: E402,F401
from reconx.modules.cmdinjection import CmdInjectionScanner  # noqa: E402,F401
from reconx.modules.crlf import CRLFScanner  # noqa: E402,F401
from reconx.modules.hostheader import HostHeaderScanner  # noqa: E402,F401
from reconx.modules.apidiscover import APIDiscoverer  # noqa: E402,F401
from reconx.modules.paramminer import ParamMiner  # noqa: E402,F401
from reconx.modules.ssltls import SSLAnalyzer  # noqa: E402,F401
from reconx.modules.cookies import CookieAnalyzer  # noqa: E402,F401
from reconx.modules.clickjacking import ClickjackingScanner  # noqa: E402,F401
from reconx.modules.jwt import JWTAnalyzer  # noqa: E402,F401

# Populate registry from imported modules
for _cls in [
    SubdomainEnumerator,
    PortScanner,
    TechFingerprinter,
    ScreenshotCapture,
    SubdomainTakeover,
    SecurityHeadersAnalyzer,
    DirBruteForcer,
    JSAnalyzer,
    SQLiScanner,
    XSSScanner,
    SSRFDetector,
    CSRFChecker,
    NucleiScanner,
    GitScanner,
    BucketScanner,
    CMSScanner,
    WAFScanner,
    CORSScanner,
    DNSEnumerator,
    WhoisLookup,
    WaybackHarvester,
    FaviconHasher,
    OpenRedirectScanner,
    LFIScanner,
    CmdInjectionScanner,
    CRLFScanner,
    HostHeaderScanner,
    APIDiscoverer,
    ParamMiner,
    SSLAnalyzer,
    CookieAnalyzer,
    ClickjackingScanner,
    JWTAnalyzer,
]:
    register(_cls)


__all__ = [
    "ReconModule",
    "MODULE_REGISTRY",
    "register",
    "get_module",
    "list_modules",
    "SubdomainEnumerator",
    "PortScanner",
    "TechFingerprinter",
    "ScreenshotCapture",
    "SubdomainTakeover",
    "SecurityHeadersAnalyzer",
    "DirBruteForcer",
    "JSAnalyzer",
    "SQLiScanner",
    "XSSScanner",
    "SSRFDetector",
    "CSRFChecker",
    "NucleiScanner",
    "GitScanner",
    "BucketScanner",
    "CMSScanner",
    "WAFScanner",
    "CORSScanner",
    "DNSEnumerator",
    "WhoisLookup",
    "WaybackHarvester",
    "FaviconHasher",
    "OpenRedirectScanner",
    "LFIScanner",
    "CmdInjectionScanner",
    "CRLFScanner",
    "HostHeaderScanner",
    "APIDiscoverer",
    "ParamMiner",
    "SSLAnalyzer",
    "CookieAnalyzer",
    "ClickjackingScanner",
    "JWTAnalyzer",
]
