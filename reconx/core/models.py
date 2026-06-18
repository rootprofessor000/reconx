"""Pydantic v2 data models for ReconX scan results.

Defines structured data models for every module output type, the aggregated
module result container, and the top-level scan report. All models support
serialization via ``to_dict()`` and ORM-style instantiation via
``model_config = ConfigDict(from_attributes=True)``.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Optional

from pydantic import BaseModel, ConfigDict, Field


RESULT_MODEL_CONFIG = ConfigDict(from_attributes=True, extra="allow")


# ---------------------------------------------------------------------------
# Target
# ---------------------------------------------------------------------------

class Target(BaseModel):
    """Represents a reconnaissance target.

    Attributes:
        domain: The target domain name (e.g., ``example.com``).
        created_at: Timestamp when the target was created.
    """

    model_config = ConfigDict(from_attributes=True)

    domain: str
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

    def to_dict(self) -> dict[str, Any]:
        """Serialize the model to a plain dictionary."""
        return self.model_dump(mode="json")

    def __repr__(self) -> str:
        return f"<Target domain='{self.domain}'>"


# ---------------------------------------------------------------------------
# Subdomain Enumeration
# ---------------------------------------------------------------------------

class SubdomainResult(BaseModel):
    """Result from subdomain enumeration.

    Attributes:
        subdomain: Discovered subdomain (e.g., ``api.example.com``).
        ip: Resolved IPv4/IPv6 address, if available.
        source: Tool or data source that found this subdomain.
        is_alive: Whether the subdomain responds to HTTP(S) probes.
    """

    model_config = RESULT_MODEL_CONFIG

    subdomain: str
    ip: Optional[str] = None
    ip_addresses: list[str] = Field(default_factory=list)
    source: str
    is_alive: bool = False
    cname_chain: list[str] = Field(default_factory=list)

    def model_post_init(self, __context: Any) -> None:
        if self.ip is None and self.ip_addresses:
            self.ip = self.ip_addresses[0]
        elif self.ip and not self.ip_addresses:
            self.ip_addresses = [self.ip]

    def to_dict(self) -> dict[str, Any]:
        return self.model_dump(mode="json")

    def __repr__(self) -> str:
        status = "alive" if self.is_alive else "dead"
        return f"<SubdomainResult {self.subdomain} ({status}) via {self.source}>"


# ---------------------------------------------------------------------------
# Port Scanning
# ---------------------------------------------------------------------------

class PortResult(BaseModel):
    """Result from a port scan.

    Attributes:
        port: The port number (1-65535).
        state: Port state — ``open``, ``closed``, or ``filtered``.
        service: Identified service name (e.g., ``http``, ``ssh``).
        banner: Raw service banner, if captured.
        host: The host (IP or domain) this port belongs to.
    """

    model_config = RESULT_MODEL_CONFIG

    port: int
    state: str
    service: str = "unknown"
    banner: Optional[str] = None
    host: str
    version: Optional[str] = None

    def to_dict(self) -> dict[str, Any]:
        return self.model_dump(mode="json")

    def __repr__(self) -> str:
        return f"<PortResult {self.host}:{self.port} ({self.state}/{self.service})>"


# ---------------------------------------------------------------------------
# Technology Fingerprinting
# ---------------------------------------------------------------------------

class TechResult(BaseModel):
    """Detected technology / software component.

    Attributes:
        name: Technology name (e.g., ``nginx``, ``React``).
        version: Detected version string, if available.
        category: Category such as ``web-server``, ``framework``, ``cdn``.
        confidence: Detection confidence from 0.0 to 1.0.
        source: How the technology was detected (header, body, script, etc.).
    """

    model_config = RESULT_MODEL_CONFIG

    url: Optional[str] = None
    name: str
    version: Optional[str] = None
    category: str
    confidence: float = 0.0
    source: str = ""
    evidence: str = ""
    implies: list[str] = Field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return self.model_dump(mode="json")

    def __repr__(self) -> str:
        ver = f" v{self.version}" if self.version else ""
        return f"<TechResult {self.name}{ver} [{self.category}] ({self.confidence:.0%})>"


# ---------------------------------------------------------------------------
# Screenshot Capture
# ---------------------------------------------------------------------------

class ScreenshotResult(BaseModel):
    """Result of a web-page screenshot capture.

    Attributes:
        url: The URL that was screenshotted.
        filepath: Local path to the saved image file.
        timestamp: When the screenshot was taken.
        success: Whether the capture succeeded.
        error: Error message if the capture failed.
    """

    model_config = RESULT_MODEL_CONFIG

    url: str
    filepath: str = ""
    file_path: str = ""
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    success: bool = True
    error: Optional[str] = None
    status_code: Optional[int] = None
    title: Optional[str] = None
    viewport: Optional[str] = None

    def model_post_init(self, __context: Any) -> None:
        if not self.filepath and self.file_path:
            self.filepath = self.file_path
        elif self.filepath and not self.file_path:
            self.file_path = self.filepath
        if self.error:
            self.success = False

    def to_dict(self) -> dict[str, Any]:
        return self.model_dump(mode="json")

    def __repr__(self) -> str:
        status = "✓" if self.success else "✗"
        return f"<ScreenshotResult [{status}] {self.url}>"


# ---------------------------------------------------------------------------
# HTTP Security Headers
# ---------------------------------------------------------------------------

class HeadersResult(BaseModel):
    """HTTP security-header analysis result.

    Attributes:
        url: The URL whose headers were analysed.
        missing_headers: Security headers that *should* be present but aren't.
        present_headers: Mapping of header-name → header-value for found headers.
        score: Numeric score (0-100) representing header security posture.
        grade: Letter grade (A+ through F).
    """

    model_config = RESULT_MODEL_CONFIG

    url: str
    missing_headers: list[str] = Field(default_factory=list)
    missing_security_headers: list[str] = Field(default_factory=list)
    present_headers: dict[str, str] = Field(default_factory=dict)
    headers: dict[str, str] = Field(default_factory=dict)
    info_leaks: dict[str, str] = Field(default_factory=dict)
    recommendations: list[str] = Field(default_factory=list)
    score: int = 0
    grade: str = "F"

    def model_post_init(self, __context: Any) -> None:
        if not self.missing_security_headers and self.missing_headers:
            self.missing_security_headers = list(self.missing_headers)
        elif self.missing_security_headers and not self.missing_headers:
            self.missing_headers = list(self.missing_security_headers)
        if not self.headers and self.present_headers:
            self.headers = dict(self.present_headers)

    def to_dict(self) -> dict[str, Any]:
        return self.model_dump(mode="json")

    def __repr__(self) -> str:
        return f"<HeadersResult {self.url} grade={self.grade} score={self.score}>"


# ---------------------------------------------------------------------------
# Subdomain Takeover
# ---------------------------------------------------------------------------

class SubTakeoverResult(BaseModel):
    """Subdomain-takeover vulnerability check result.

    Attributes:
        subdomain: The subdomain tested.
        cname: CNAME record value, if any.
        service: Identified third-party service (e.g., ``GitHub Pages``).
        vulnerable: Whether a takeover is possible.
        evidence: Description of the evidence supporting the finding.
    """

    model_config = RESULT_MODEL_CONFIG

    subdomain: str
    cname: Optional[str] = None
    service: Optional[str] = None
    vulnerable: bool = False
    is_vulnerable: Optional[bool] = None
    provider: Optional[str] = None
    confidence: str = "low"
    evidence: str = ""

    def model_post_init(self, __context: Any) -> None:
        if self.is_vulnerable is None:
            self.is_vulnerable = self.vulnerable
        else:
            self.vulnerable = self.is_vulnerable
        if self.provider is None and self.service is not None:
            self.provider = self.service
        elif self.service is None and self.provider is not None:
            self.service = self.provider

    def to_dict(self) -> dict[str, Any]:
        return self.model_dump(mode="json")

    def __repr__(self) -> str:
        vuln = "VULNERABLE" if self.vulnerable else "safe"
        return f"<SubTakeoverResult {self.subdomain} [{vuln}]>"


# ---------------------------------------------------------------------------
# Directory Brute-Force
# ---------------------------------------------------------------------------

class DirBruteResult(BaseModel):
    """Single finding from directory / path brute-forcing.

    Attributes:
        url: Base URL that was tested.
        path: Discovered path (e.g., ``/admin``).
        status_code: HTTP response status code.
        content_length: Response body length in bytes.
        redirect: Redirect target URL, if a 3xx was returned.
    """

    model_config = RESULT_MODEL_CONFIG

    url: str
    path: str
    status_code: int
    content_length: int = 0
    redirect: Optional[str] = None
    redirect_url: Optional[str] = None
    content_type: Optional[str] = None

    def model_post_init(self, __context: Any) -> None:
        if self.redirect is None and self.redirect_url is not None:
            self.redirect = self.redirect_url
        elif self.redirect_url is None and self.redirect is not None:
            self.redirect_url = self.redirect

    def to_dict(self) -> dict[str, Any]:
        return self.model_dump(mode="json")

    def __repr__(self) -> str:
        return f"<DirBruteResult {self.path} [{self.status_code}] {self.content_length}B>"


# ---------------------------------------------------------------------------
# JavaScript Analysis
# ---------------------------------------------------------------------------

class JSAnalysisResult(BaseModel):
    """Results from analysing JavaScript files for secrets and endpoints.

    Attributes:
        url: The JS file URL that was analysed.
        secrets: List of detected secrets, each a dict with keys like
                 ``type``, ``value``, ``line``.
        endpoints: API endpoints extracted from the JS source.
        interesting_findings: Other noteworthy patterns (debug flags, comments, etc.).
    """

    model_config = RESULT_MODEL_CONFIG

    url: str
    size_bytes: int = 0
    secrets: list[dict[str, Any]] = Field(default_factory=list)
    secrets_found: list[dict[str, Any]] = Field(default_factory=list)
    endpoints: list[str] = Field(default_factory=list)
    endpoints_found: list[str] = Field(default_factory=list)
    interesting_findings: list[str] = Field(default_factory=list)
    interesting_patterns: list[dict[str, Any]] = Field(default_factory=list)
    source_maps: list[str] = Field(default_factory=list)

    def model_post_init(self, __context: Any) -> None:
        if not self.secrets and self.secrets_found:
            self.secrets = list(self.secrets_found)
        elif self.secrets and not self.secrets_found:
            self.secrets_found = list(self.secrets)
        if not self.endpoints and self.endpoints_found:
            self.endpoints = list(self.endpoints_found)
        elif self.endpoints and not self.endpoints_found:
            self.endpoints_found = list(self.endpoints)
        if not self.interesting_findings and self.interesting_patterns:
            self.interesting_findings = [
                str(item.get("pattern", item)) if isinstance(item, dict) else str(item)
                for item in self.interesting_patterns
            ]

    def to_dict(self) -> dict[str, Any]:
        return self.model_dump(mode="json")

    @property
    def total_findings(self) -> int:
        """Total number of findings across all categories."""
        return len(self.secrets) + len(self.endpoints) + len(self.interesting_findings)

    def __repr__(self) -> str:
        return (
            f"<JSAnalysisResult {self.url} "
            f"secrets={len(self.secrets)} endpoints={len(self.endpoints)}>"
        )


# ---------------------------------------------------------------------------
# SQL Injection
# ---------------------------------------------------------------------------

class SQLiResult(BaseModel):
    """SQL injection scan result.

    Attributes:
        url: The URL that was tested.
        parameter: The HTTP parameter that was injected.
        method: HTTP method used for the test (GET or POST).
        payload: The injection payload that triggered a finding.
        evidence: Response content that confirms the vulnerability.
        injection_type: Classification of the injection technique
                        (``error-based``, ``time-based``, ``union-based``,
                        ``boolean-based``).
        severity: Risk rating — ``critical``, ``high``, ``medium``, or ``low``.
    """

    model_config = RESULT_MODEL_CONFIG

    url: str
    parameter: str
    method: str = "GET"
    payload: str
    evidence: str
    injection_type: str  # error-based, time-based, union-based, boolean-based
    severity: str = "high"  # critical, high, medium, low

    def to_dict(self) -> dict[str, Any]:
        return self.model_dump(mode="json")

    def __repr__(self) -> str:
        return (
            f"<SQLiResult {self.url} param={self.parameter} "
            f"type={self.injection_type} [{self.severity}]>"
        )


# ---------------------------------------------------------------------------
# Cross-Site Scripting (XSS)
# ---------------------------------------------------------------------------

class XSSResult(BaseModel):
    """Cross-site scripting scan result.

    Attributes:
        url: The URL that was tested.
        parameter: The HTTP parameter where reflection was found.
        method: HTTP method used for the test.
        payload: The XSS payload that was reflected.
        context: Where the payload appeared — ``html-attribute``,
                 ``html-body``, ``javascript``, or ``url``.
        reflected: Whether the payload was reflected in the response.
        severity: Risk rating.
    """

    model_config = RESULT_MODEL_CONFIG

    url: str
    parameter: str
    method: str = "GET"
    payload: str
    context: str  # html-attribute, html-body, javascript, url
    reflected: bool = True
    severity: str = "high"

    def to_dict(self) -> dict[str, Any]:
        return self.model_dump(mode="json")

    def __repr__(self) -> str:
        return (
            f"<XSSResult {self.url} param={self.parameter} "
            f"context={self.context} [{self.severity}]>"
        )


# ---------------------------------------------------------------------------
# Server-Side Request Forgery (SSRF)
# ---------------------------------------------------------------------------

class SSRFResult(BaseModel):
    """Server-side request forgery scan result.

    Attributes:
        url: The URL that was tested.
        parameter: The parameter that was injected.
        payload: The SSRF payload used.
        evidence: Response content confirming internal data leakage.
        internal_url: The internal URL/resource that was accessed.
        severity: Risk rating.
    """

    model_config = RESULT_MODEL_CONFIG

    url: str
    parameter: str
    payload: str
    evidence: str
    internal_url: str
    severity: str = "critical"

    def to_dict(self) -> dict[str, Any]:
        return self.model_dump(mode="json")

    def __repr__(self) -> str:
        return (
            f"<SSRFResult {self.url} param={self.parameter} "
            f"internal={self.internal_url} [{self.severity}]>"
        )


# ---------------------------------------------------------------------------
# Cross-Site Request Forgery (CSRF)
# ---------------------------------------------------------------------------

class CSRFResult(BaseModel):
    """CSRF vulnerability scan result.

    Attributes:
        url: The page URL containing the form.
        form_action: The form's action attribute (submission URL).
        method: The form's HTTP method.
        has_csrf_token: Whether a CSRF token was found in the form.
        has_samesite_cookie: Whether session cookies have SameSite set.
        severity: Risk rating.
        evidence: Description of the CSRF weakness.
    """

    model_config = RESULT_MODEL_CONFIG

    url: str
    form_action: str
    method: str
    has_csrf_token: bool = False
    has_samesite_cookie: bool = False
    severity: str = "medium"
    evidence: str = ""

    def to_dict(self) -> dict[str, Any]:
        return self.model_dump(mode="json")

    def __repr__(self) -> str:
        token = "token" if self.has_csrf_token else "NO-token"
        return (
            f"<CSRFResult {self.url} action={self.form_action} "
            f"{self.method} {token} [{self.severity}]>"
        )


# ---------------------------------------------------------------------------
# Nuclei-Style Template Scanning
# ---------------------------------------------------------------------------

class NucleiResult(BaseModel):
    """Nuclei-style template scan result.

    Attributes:
        url: The URL that matched the template.
        template_id: Unique template identifier.
        template_name: Human-readable template name.
        severity: Risk rating — ``critical``, ``high``, ``medium``,
                  ``low``, or ``info``.
        matched: Whether the template fully matched.
        evidence: Response content confirming the match.
        cve: Associated CVE identifier, if applicable.
        cwe: Associated CWE identifier, if applicable.
        reference: URL to further documentation.
    """

    model_config = RESULT_MODEL_CONFIG

    url: str
    template_id: str
    template_name: str
    severity: str  # critical, high, medium, low, info
    matched: bool = True
    evidence: Any = ""
    cve: Optional[str] = None
    cwe: Optional[str] = None
    reference: str = ""

    def to_dict(self) -> dict[str, Any]:
        return self.model_dump(mode="json")

    def __repr__(self) -> str:
        cve_str = f" {self.cve}" if self.cve else ""
        return (
            f"<NucleiResult {self.template_id}{cve_str} "
            f"[{self.severity}] {self.url}>"
        )


# ---------------------------------------------------------------------------
# Exposed VCS / Sensitive File Detection (git)
# ---------------------------------------------------------------------------

class GitExposureResult(BaseModel):
    """Exposed version-control directory or sensitive file finding.

    Attributes:
        url: The full URL that was probed (e.g. ``https://x/.git/config``).
        path: The path component that was tested (e.g. ``/.git/config``).
        exposure_type: Classification — ``git``, ``svn``, ``hg``, ``env``,
                       ``ds_store``, ``backup``, or ``config``.
        status_code: HTTP status code returned.
        content_length: Response body length in bytes.
        evidence: Snippet or reason the path is considered exposed.
        severity: Risk rating — ``critical``, ``high``, ``medium``, ``low``.
    """

    model_config = RESULT_MODEL_CONFIG

    url: str
    path: str
    exposure_type: str = "git"
    status_code: int = 0
    content_length: int = 0
    evidence: str = ""
    severity: str = "high"

    def to_dict(self) -> dict[str, Any]:
        return self.model_dump(mode="json")

    def __repr__(self) -> str:
        return (
            f"<GitExposureResult {self.path} [{self.status_code}] "
            f"{self.exposure_type} ({self.severity})>"
        )


# ---------------------------------------------------------------------------
# Cloud Storage Bucket Exposure (bucket)
# ---------------------------------------------------------------------------

class BucketResult(BaseModel):
    """Cloud storage bucket discovery / exposure finding.

    Attributes:
        name: The candidate bucket name that was tested.
        provider: Cloud provider — ``aws-s3``, ``gcp``, or ``azure``.
        url: The bucket endpoint URL that was probed.
        exists: Whether the bucket appears to exist.
        public: Whether the bucket is publicly accessible (not 403).
        listable: Whether the bucket lists its contents anonymously.
        status_code: HTTP status code returned by the probe.
        severity: Risk rating.
        evidence: Description of the evidence supporting the finding.
    """

    model_config = RESULT_MODEL_CONFIG

    name: str
    provider: str
    url: str
    exists: bool = False
    public: bool = False
    listable: bool = False
    status_code: int = 0
    severity: str = "medium"
    evidence: str = ""

    def to_dict(self) -> dict[str, Any]:
        return self.model_dump(mode="json")

    def __repr__(self) -> str:
        state = "listable" if self.listable else ("public" if self.public else "exists")
        return f"<BucketResult {self.name} [{self.provider}] {state}>"


# ---------------------------------------------------------------------------
# CMS Fingerprinting (cms)
# ---------------------------------------------------------------------------

class CMSResult(BaseModel):
    """Content-management-system fingerprint result.

    Attributes:
        url: The URL that was fingerprinted.
        cms: The detected CMS name (e.g. ``WordPress``).
        version: Detected version string, if available.
        confidence: Detection confidence from 0.0 to 1.0.
        evidence: How the CMS was detected.
        detected_paths: Known CMS paths that responded successfully.
        interesting_findings: Notable extras (exposed users, readme, etc.).
    """

    model_config = RESULT_MODEL_CONFIG

    url: str
    cms: str
    version: Optional[str] = None
    confidence: float = 0.0
    evidence: str = ""
    detected_paths: list[str] = Field(default_factory=list)
    interesting_findings: list[str] = Field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return self.model_dump(mode="json")

    def __repr__(self) -> str:
        ver = f" v{self.version}" if self.version else ""
        return f"<CMSResult {self.cms}{ver} ({self.confidence:.0%}) {self.url}>"


# ---------------------------------------------------------------------------
# Web Application Firewall Detection (waf)
# ---------------------------------------------------------------------------

class WAFResult(BaseModel):
    """Web-application-firewall detection result.

    Attributes:
        url: The URL that was probed.
        waf_name: Identified WAF product (e.g. ``Cloudflare``).
        manufacturer: Vendor/manufacturer of the WAF.
        detected: Whether a WAF was detected at all.
        confidence: Detection confidence — ``high``, ``medium``, or ``low``.
        evidence: Signature(s) that triggered the detection.
        trigger: Which probe surfaced the WAF (``baseline``, ``payload``).
    """

    model_config = RESULT_MODEL_CONFIG

    url: str
    waf_name: str
    manufacturer: str = ""
    detected: bool = True
    confidence: str = "medium"
    evidence: str = ""
    trigger: str = "baseline"

    def to_dict(self) -> dict[str, Any]:
        return self.model_dump(mode="json")

    def __repr__(self) -> str:
        return f"<WAFResult {self.waf_name} ({self.confidence}) {self.url}>"


# ---------------------------------------------------------------------------
# CORS Misconfiguration (cors)
# ---------------------------------------------------------------------------

class CORSResult(BaseModel):
    """Cross-origin-resource-sharing misconfiguration finding.

    Attributes:
        url: The endpoint that was tested.
        origin_tested: The ``Origin`` header value that was sent.
        acao: The ``Access-Control-Allow-Origin`` value returned.
        acac: Whether ``Access-Control-Allow-Credentials: true`` was returned.
        vulnerable: Whether the configuration is exploitable.
        misconfig_type: Classification — ``reflected-origin``,
                        ``wildcard-with-credentials``, ``null-origin``,
                        ``trusted-subdomain``, ``prefix-match``,
                        ``suffix-match``, or ``wildcard``.
        severity: Risk rating.
        evidence: Description of the weakness.
    """

    model_config = RESULT_MODEL_CONFIG

    url: str
    origin_tested: str
    acao: Optional[str] = None
    acac: bool = False
    vulnerable: bool = False
    misconfig_type: str = ""
    severity: str = "medium"
    evidence: str = ""

    def to_dict(self) -> dict[str, Any]:
        return self.model_dump(mode="json")

    def __repr__(self) -> str:
        vuln = "VULNERABLE" if self.vulnerable else "safe"
        return (
            f"<CORSResult {self.url} origin={self.origin_tested} "
            f"[{vuln}/{self.misconfig_type}]>"
        )


# ---------------------------------------------------------------------------
# DNS Records Enumeration (dnsenum)
# ---------------------------------------------------------------------------

class DNSRecordResult(BaseModel):
    """A single DNS record discovered during enumeration."""

    model_config = RESULT_MODEL_CONFIG

    domain: str
    record_type: str  # A, AAAA, MX, NS, TXT, SOA, CAA, CNAME, SRV, PTR
    value: str
    ttl: Optional[int] = None
    extra: str = ""

    def to_dict(self) -> dict[str, Any]:
        return self.model_dump(mode="json")

    def __repr__(self) -> str:
        return f"<DNSRecordResult {self.domain} {self.record_type} {self.value}>"


# ---------------------------------------------------------------------------
# WHOIS Lookup (whois)
# ---------------------------------------------------------------------------

class WhoisResult(BaseModel):
    """WHOIS registration information for a domain."""

    model_config = RESULT_MODEL_CONFIG

    domain: str
    registrar: Optional[str] = None
    creation_date: Optional[str] = None
    expiration_date: Optional[str] = None
    updated_date: Optional[str] = None
    name_servers: list[str] = Field(default_factory=list)
    registrant_org: Optional[str] = None
    emails: list[str] = Field(default_factory=list)
    status: list[str] = Field(default_factory=list)
    dnssec: Optional[str] = None
    raw: str = ""

    def to_dict(self) -> dict[str, Any]:
        return self.model_dump(mode="json")

    def __repr__(self) -> str:
        return f"<WhoisResult {self.domain} registrar={self.registrar}>"


# ---------------------------------------------------------------------------
# Archived URL Harvesting (wayback)
# ---------------------------------------------------------------------------

class ArchivedURLResult(BaseModel):
    """A URL harvested from a web-archive / passive source."""

    model_config = RESULT_MODEL_CONFIG

    url: str
    timestamp: Optional[str] = None
    source: str = "wayback"  # wayback, commoncrawl, urlscan, otx
    status_code: Optional[int] = None
    mime_type: Optional[str] = None
    interesting: bool = False

    def to_dict(self) -> dict[str, Any]:
        return self.model_dump(mode="json")

    def __repr__(self) -> str:
        return f"<ArchivedURLResult {self.url} [{self.source}]>"


# ---------------------------------------------------------------------------
# Favicon Fingerprinting (favicon)
# ---------------------------------------------------------------------------

class FaviconResult(BaseModel):
    """Favicon hash fingerprint result."""

    model_config = RESULT_MODEL_CONFIG

    url: str
    hash: str
    hash_type: str = "mmh3"  # mmh3, md5, sha256
    technology: Optional[str] = None
    status_code: Optional[int] = None
    evidence: str = ""

    def to_dict(self) -> dict[str, Any]:
        return self.model_dump(mode="json")

    def __repr__(self) -> str:
        tech = f" -> {self.technology}" if self.technology else ""
        return f"<FaviconResult {self.hash} ({self.hash_type}){tech}>"


# ---------------------------------------------------------------------------
# Open Redirect (openredirect)
# ---------------------------------------------------------------------------

class OpenRedirectResult(BaseModel):
    """Open-redirect vulnerability finding."""

    model_config = RESULT_MODEL_CONFIG

    url: str
    parameter: str
    payload: str
    redirect_to: str = ""
    redirect_type: str = "header"  # header (3xx Location), meta, javascript
    severity: str = "medium"
    evidence: str = ""

    def to_dict(self) -> dict[str, Any]:
        return self.model_dump(mode="json")

    def __repr__(self) -> str:
        return f"<OpenRedirectResult {self.url} param={self.parameter} -> {self.redirect_to}>"


# ---------------------------------------------------------------------------
# Local File Inclusion / Path Traversal (lfi)
# ---------------------------------------------------------------------------

class LFIResult(BaseModel):
    """Local file inclusion / path traversal finding."""

    model_config = RESULT_MODEL_CONFIG

    url: str
    parameter: str
    payload: str
    file_read: str = ""  # which file content was leaked (e.g. /etc/passwd)
    evidence: str = ""
    severity: str = "high"

    def to_dict(self) -> dict[str, Any]:
        return self.model_dump(mode="json")

    def __repr__(self) -> str:
        return f"<LFIResult {self.url} param={self.parameter} [{self.severity}]>"


# ---------------------------------------------------------------------------
# OS Command Injection (cmdinjection)
# ---------------------------------------------------------------------------

class CmdInjectionResult(BaseModel):
    """OS command-injection finding."""

    model_config = RESULT_MODEL_CONFIG

    url: str
    parameter: str
    payload: str
    technique: str = "time-based"  # time-based, output-based, blind
    evidence: str = ""
    severity: str = "critical"

    def to_dict(self) -> dict[str, Any]:
        return self.model_dump(mode="json")

    def __repr__(self) -> str:
        return (
            f"<CmdInjectionResult {self.url} param={self.parameter} "
            f"type={self.technique} [{self.severity}]>"
        )


# ---------------------------------------------------------------------------
# CRLF Injection / Response Splitting (crlf)
# ---------------------------------------------------------------------------

class CRLFResult(BaseModel):
    """CRLF-injection / HTTP response-splitting finding."""

    model_config = RESULT_MODEL_CONFIG

    url: str
    parameter: str
    payload: str
    injected_header: str = ""  # the header/value successfully injected
    evidence: str = ""
    severity: str = "medium"

    def to_dict(self) -> dict[str, Any]:
        return self.model_dump(mode="json")

    def __repr__(self) -> str:
        return f"<CRLFResult {self.url} param={self.parameter} [{self.severity}]>"


# ---------------------------------------------------------------------------
# Host Header Injection (hostheader)
# ---------------------------------------------------------------------------

class HostHeaderResult(BaseModel):
    """Host-header injection / poisoning finding."""

    model_config = RESULT_MODEL_CONFIG

    url: str
    payload: str
    technique: str = ""  # host-override, x-forwarded-host, absolute-uri, dup-host
    reflected: bool = False
    evidence: str = ""
    severity: str = "medium"

    def to_dict(self) -> dict[str, Any]:
        return self.model_dump(mode="json")

    def __repr__(self) -> str:
        return f"<HostHeaderResult {self.url} {self.technique} [{self.severity}]>"


# ---------------------------------------------------------------------------
# API / Schema Discovery (apidiscover)
# ---------------------------------------------------------------------------

class APIEndpointResult(BaseModel):
    """Discovered API schema / endpoint surface."""

    model_config = RESULT_MODEL_CONFIG

    url: str
    api_type: str  # swagger, openapi, graphql, wsdl, wadl, rest, postman
    status_code: int = 0
    introspection: bool = False  # GraphQL introspection enabled
    evidence: str = ""
    sensitive: bool = False
    severity: str = "info"

    def to_dict(self) -> dict[str, Any]:
        return self.model_dump(mode="json")

    def __repr__(self) -> str:
        return f"<APIEndpointResult {self.url} [{self.api_type}]>"


# ---------------------------------------------------------------------------
# Hidden Parameter Discovery (paramminer)
# ---------------------------------------------------------------------------

class ParamResult(BaseModel):
    """A hidden / unlinked HTTP parameter discovered via fuzzing."""

    model_config = RESULT_MODEL_CONFIG

    url: str
    parameter: str
    method: str = "GET"
    evidence: str = ""  # reflected / length-change / status-change
    status_code: int = 0
    length_delta: int = 0

    def to_dict(self) -> dict[str, Any]:
        return self.model_dump(mode="json")

    def __repr__(self) -> str:
        return f"<ParamResult {self.url} {self.method} {self.parameter}>"


# ---------------------------------------------------------------------------
# SSL / TLS Analysis (ssltls)
# ---------------------------------------------------------------------------

class SSLResult(BaseModel):
    """SSL/TLS certificate and protocol analysis result."""

    model_config = RESULT_MODEL_CONFIG

    host: str
    port: int = 443
    valid: bool = True
    expired: bool = False
    self_signed: bool = False
    issuer: Optional[str] = None
    subject: Optional[str] = None
    not_before: Optional[str] = None
    not_after: Optional[str] = None
    days_until_expiry: Optional[int] = None
    protocol: Optional[str] = None  # negotiated protocol, e.g. TLSv1.3
    supported_protocols: list[str] = Field(default_factory=list)
    weak_protocols: list[str] = Field(default_factory=list)
    cipher: Optional[str] = None
    san: list[str] = Field(default_factory=list)
    issues: list[str] = Field(default_factory=list)
    grade: str = "A"

    def to_dict(self) -> dict[str, Any]:
        return self.model_dump(mode="json")

    def __repr__(self) -> str:
        return f"<SSLResult {self.host}:{self.port} grade={self.grade} expired={self.expired}>"


# ---------------------------------------------------------------------------
# Cookie Security (cookies)
# ---------------------------------------------------------------------------

class CookieResult(BaseModel):
    """Security analysis of a single HTTP cookie."""

    model_config = RESULT_MODEL_CONFIG

    url: str
    name: str
    secure: bool = False
    httponly: bool = False
    samesite: Optional[str] = None
    issues: list[str] = Field(default_factory=list)
    severity: str = "low"

    def to_dict(self) -> dict[str, Any]:
        return self.model_dump(mode="json")

    def __repr__(self) -> str:
        return f"<CookieResult {self.name} secure={self.secure} httponly={self.httponly}>"


# ---------------------------------------------------------------------------
# Clickjacking (clickjacking)
# ---------------------------------------------------------------------------

class ClickjackingResult(BaseModel):
    """Clickjacking / framing-protection analysis result."""

    model_config = RESULT_MODEL_CONFIG

    url: str
    protected: bool = False
    x_frame_options: Optional[str] = None
    csp_frame_ancestors: Optional[str] = None
    severity: str = "medium"
    evidence: str = ""

    def to_dict(self) -> dict[str, Any]:
        return self.model_dump(mode="json")

    def __repr__(self) -> str:
        state = "protected" if self.protected else "FRAMEABLE"
        return f"<ClickjackingResult {self.url} [{state}]>"


# ---------------------------------------------------------------------------
# JWT Analysis (jwt)
# ---------------------------------------------------------------------------

class JWTResult(BaseModel):
    """Analysis of a discovered JSON Web Token."""

    model_config = RESULT_MODEL_CONFIG

    url: str
    source: str = ""  # cookie, header, body, localstorage-hint
    token: str = ""
    algorithm: Optional[str] = None
    claims: dict[str, Any] = Field(default_factory=dict)
    issues: list[str] = Field(default_factory=list)
    severity: str = "info"

    def to_dict(self) -> dict[str, Any]:
        return self.model_dump(mode="json")

    def __repr__(self) -> str:
        return f"<JWTResult alg={self.algorithm} issues={len(self.issues)} {self.url}>"


# ---------------------------------------------------------------------------
# Module Result Container
# ---------------------------------------------------------------------------

class ModuleResult(BaseModel):
    """Container for a single module's execution results.

    Attributes:
        module_name: Identifier of the module that produced these results.
        results: List of result objects (serialized to dicts for storage).
        start_time: When the module began executing.
        end_time: When the module finished executing.
        status: Execution status — ``completed``, ``error``, or ``skipped``.
        error: Error message if ``status`` is ``error``.
        result_count: Number of findings produced.
    """

    model_config = RESULT_MODEL_CONFIG

    module_name: str
    results: list[Any] = Field(default_factory=list)
    start_time: datetime
    end_time: datetime
    status: str = "completed"
    error: Optional[str] = None
    result_count: int = 0

    def to_dict(self) -> dict[str, Any]:
        return self.model_dump(mode="json")

    @property
    def duration_seconds(self) -> float:
        """Wall-clock duration of the module run in seconds."""
        return (self.end_time - self.start_time).total_seconds()

    @property
    def execution_time(self) -> float:
        """Backward-compatible alias for report templates."""
        return self.duration_seconds

    @property
    def is_success(self) -> bool:
        """Whether the module completed without errors."""
        return self.status == "completed"

    @property
    def success(self) -> bool:
        """Backward-compatible alias for report templates."""
        return self.is_success

    def __repr__(self) -> str:
        return (
            f"<ModuleResult {self.module_name} "
            f"status={self.status} findings={self.result_count} "
            f"duration={self.duration_seconds:.1f}s>"
        )


# ---------------------------------------------------------------------------
# Scan Report
# ---------------------------------------------------------------------------

class ScanReport(BaseModel):
    """Top-level report aggregating all module results for a scan.

    Attributes:
        target: The reconnaissance target.
        module_results: Ordered list of each module's result container.
        start_time: Overall scan start timestamp.
        end_time: Overall scan end timestamp.
        total_findings: Sum of findings across all modules.
        config: Snapshot of the scan configuration used.
    """

    model_config = RESULT_MODEL_CONFIG

    target: Target
    module_results: list[ModuleResult] = Field(default_factory=list)
    start_time: datetime
    end_time: datetime
    total_findings: int = 0
    config: dict[str, Any] = Field(default_factory=dict)
    scan_id: str = ""

    def to_dict(self) -> dict[str, Any]:
        return self.model_dump(mode="json")

    @property
    def duration_seconds(self) -> float:
        """Total scan duration in seconds."""
        return (self.end_time - self.start_time).total_seconds()

    @property
    def duration(self) -> float:
        """Backward-compatible alias for report templates."""
        return self.duration_seconds

    @property
    def successful_modules(self) -> list[ModuleResult]:
        """Modules that completed without errors."""
        return [m for m in self.module_results if m.is_success]

    @property
    def failed_modules(self) -> list[ModuleResult]:
        """Modules that encountered errors."""
        return [m for m in self.module_results if not m.is_success]

    def get_module_result(self, module_name: str) -> Optional[ModuleResult]:
        """Retrieve results for a specific module by name.

        Args:
            module_name: The module identifier to look up.

        Returns:
            The corresponding ``ModuleResult``, or ``None`` if not found.
        """
        for result in self.module_results:
            if result.module_name == module_name:
                return result
        return None

    def summary(self) -> str:
        """Generate a human-readable summary of the scan."""
        lines = [
            f"Scan Report for {self.target.domain}",
            f"Duration: {self.duration_seconds:.1f}s",
            f"Total Findings: {self.total_findings}",
            f"Modules Run: {len(self.module_results)}",
            f"Successful: {len(self.successful_modules)}",
            f"Failed: {len(self.failed_modules)}",
        ]
        for mr in self.module_results:
            status_icon = "✓" if mr.is_success else "✗"
            lines.append(f"  [{status_icon}] {mr.module_name}: {mr.result_count} findings")
        return "\n".join(lines)

    def __repr__(self) -> str:
        return (
            f"<ScanReport target='{self.target.domain}' "
            f"modules={len(self.module_results)} "
            f"findings={self.total_findings} "
            f"duration={self.duration_seconds:.1f}s>"
        )
