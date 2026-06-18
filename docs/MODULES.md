# 📦 ReconX — Module Reference

Detailed documentation for all **33 reconnaissance modules** included in ReconX,
grouped by category and listed in pipeline execution order.

Each entry lists the module's **CLI name**, a one-line description, its key
**configuration options** (from `configs/default.yaml`), and the **output
result fields** (from `reconx/core/models.py`).

> All modules are **enabled by default** except `screenshot`, which requires the
> optional Playwright extra. CLI flags always override config-file values.

---

## Module Overview

| # | Module | Category | Description | Default |
|---|--------|----------|-------------|---------|
| 1 | `subdomain` | Passive recon | Multi-source subdomain enumeration | ✅ |
| 2 | `dnsenum` | Passive recon | DNS record enumeration & zone-transfer detection | ✅ |
| 3 | `whois` | Passive recon | WHOIS domain registration lookup | ✅ |
| 4 | `wayback` | Passive recon | Historical/archived URL harvesting | ✅ |
| 5 | `portscan` | Passive recon | Async TCP port scanner with banner grabbing | ✅ |
| 6 | `ssltls` | Passive recon | SSL/TLS certificate & protocol analysis | ✅ |
| 7 | `techfp` | Fingerprinting | HTTP-based technology fingerprinting | ✅ |
| 8 | `favicon` | Fingerprinting | Favicon hash fingerprinting for asset correlation | ✅ |
| 9 | `waf` | Fingerprinting | Web application firewall (WAF) detection | ✅ |
| 10 | `cms` | Fingerprinting | CMS fingerprinting & version detection | ✅ |
| 11 | `headers` | HTTP posture | HTTP security headers analysis | ✅ |
| 12 | `cookies` | HTTP posture | HTTP cookie security flag analysis | ✅ |
| 13 | `clickjacking` | HTTP posture | Clickjacking / framing-protection detection | ✅ |
| 14 | `cors` | HTTP posture | CORS misconfiguration detection | ✅ |
| 15 | `jwt` | HTTP posture | JSON Web Token discovery & weakness analysis | ✅ |
| 16 | `dirbrute` | Content discovery | Directory & file brute forcing | ✅ |
| 17 | `git` | Content discovery | Exposed VCS directories & sensitive file detection | ✅ |
| 18 | `bucket` | Content discovery | Cloud storage bucket discovery & exposure (S3/GCS/Azure) | ✅ |
| 19 | `jsanalyzer` | Content discovery | JavaScript file analysis for secrets & endpoints | ✅ |
| 20 | `apidiscover` | Content discovery | API schema & GraphQL discovery (Swagger/OpenAPI/GraphQL/WSDL) | ✅ |
| 21 | `paramminer` | Content discovery | Hidden/unlinked HTTP parameter discovery | ✅ |
| 22 | `subtakeover` | Content discovery | Subdomain takeover vulnerability detection | ✅ |
| 23 | `openredirect` | Active scanning | Open redirect vulnerability detection | ✅ |
| 24 | `lfi` | Active scanning | Local file inclusion & path traversal detection | ✅ |
| 25 | `cmdinjection` | Active scanning | OS command injection detection (output- & time-based) | ✅ |
| 26 | `crlf` | Active scanning | CRLF injection / HTTP response splitting detection | ✅ |
| 27 | `hostheader` | Active scanning | Host header injection / poisoning detection | ✅ |
| 28 | `sqli` | Active scanning | SQL injection vulnerability scanner | ✅ |
| 29 | `xss` | Active scanning | Cross-site scripting vulnerability scanner | ✅ |
| 30 | `ssrf` | Active scanning | Server-side request forgery detection | ✅ |
| 31 | `csrf` | Active scanning | Cross-site request forgery vulnerability checker | ✅ |
| 32 | `nuclei` | Active scanning | Template-based vulnerability scanner (CVE & misconfig) | ✅ |
| 33 | `screenshot` | Visual | Web page screenshot capture | ❌ |

---

# 🛰️ Passive Recon / Discovery

## 1. Subdomain Enumeration (`subdomain`)

Discovers subdomains for a target domain using passive sources and optional
DNS brute-forcing. Wildcard entries are normalized and duplicates across
sources are merged automatically.

### Configuration

```yaml
subdomain:
  enabled: true
  sources: [crtsh, dnsdumpster, hackertarget]
  wordlist: null            # path to a DNS brute-force wordlist
  resolve_dns: true         # resolve discovered subdomains to IPs
  max_concurrent_dns: 100   # concurrent DNS resolutions
```

### Output — `SubdomainResult`

```json
{
  "subdomain": "api.example.com",
  "ip": "93.184.216.34",
  "ip_addresses": ["93.184.216.34"],
  "source": "crtsh",
  "is_alive": true,
  "cname_chain": []
}
```

---

## 2. DNS Enumeration (`dnsenum`)

Enumerates DNS records across multiple record types and attempts an AXFR zone
transfer against each authoritative name server.

### Configuration

```yaml
dnsenum:
  enabled: true
  record_types: [A, AAAA, MX, NS, TXT, SOA, CAA, CNAME]
  zone_transfer: true   # attempt AXFR against each authoritative NS
  timeout: 10
```

### Output — `DNSRecordResult`

```json
{
  "domain": "example.com",
  "record_type": "MX",
  "value": "10 mail.example.com",
  "ttl": 3600,
  "extra": ""
}
```

---

## 3. WHOIS Lookup (`whois`)

Retrieves domain registration details via WHOIS, optionally following a single
registrar referral.

### Configuration

```yaml
whois:
  enabled: true
  follow_referral: true   # follow one registrar WHOIS-server referral
  timeout: 10
```

### Output — `WhoisResult`

```json
{
  "domain": "example.com",
  "registrar": "Example Registrar, Inc.",
  "creation_date": "1995-08-14",
  "expiration_date": "2026-08-13",
  "updated_date": "2025-08-14",
  "name_servers": ["ns1.example.com", "ns2.example.com"],
  "registrant_org": "Example Org",
  "emails": ["abuse@example.com"],
  "status": ["clientTransferProhibited"],
  "dnssec": "unsigned",
  "raw": "..."
}
```

---

## 4. Wayback / Archived URL Harvesting (`wayback`)

Harvests historical and archived URLs from passive sources (Wayback Machine,
AlienVault OTX), flagging interesting paths.

### Configuration

```yaml
wayback:
  enabled: true
  sources: [wayback, otx]   # passive sources to query
  max_urls: 5000            # cap on collected URLs
  timeout: 20
```

### Output — `ArchivedURLResult`

```json
{
  "url": "https://example.com/old/admin.php",
  "timestamp": "20190104020304",
  "source": "wayback",
  "status_code": 200,
  "mime_type": "text/html",
  "interesting": true
}
```

---

## 5. Port Scanner (`portscan`)

Asynchronous TCP port scanner with service identification and optional banner
grabbing, built on `asyncio.open_connection` for high concurrency.

### Configuration

```yaml
portscan:
  enabled: true
  ports: [21, 22, 25, 53, 80, 110, 143, 443, 445, 993, 995,
          3306, 3389, 5432, 8000, 8080, 8443, 8888, 9090]
  banner_grab: true
  max_concurrent: 200
```

You can also override ports via CLI: `--ports 80,443,8000-8100`.

### Output — `PortResult`

```json
{
  "port": 443,
  "state": "open",
  "service": "https",
  "banner": null,
  "host": "example.com",
  "version": null
}
```

**Port states:** `open` (connection established), `closed` (refused),
`filtered` (timed out / firewalled).

---

## 6. SSL/TLS Analysis (`ssltls`)

Inspects the X.509 certificate and TLS posture of a host: validity, expiry,
self-signing, issuer/subject, SANs, negotiated protocol/cipher, and (optionally)
all supported protocol versions, flagging weak/deprecated ones.

### Configuration

```yaml
ssltls:
  enabled: true
  enumerate_protocols: true   # extra handshakes to list supported versions
  timeout: 10
```

### Output — `SSLResult`

```json
{
  "host": "example.com",
  "port": 443,
  "valid": true,
  "expired": false,
  "self_signed": false,
  "issuer": "DigiCert Inc",
  "subject": "example.com",
  "not_before": "2025-01-01",
  "not_after": "2026-01-01",
  "days_until_expiry": 197,
  "protocol": "TLSv1.3",
  "supported_protocols": ["TLSv1.2", "TLSv1.3"],
  "weak_protocols": [],
  "cipher": "TLS_AES_256_GCM_SHA384",
  "san": ["example.com", "www.example.com"],
  "issues": [],
  "grade": "A"
}
```

---

# 🔬 Fingerprinting

## 7. Technology Fingerprinting (`techfp`)

Identifies technologies, frameworks, CDNs, and libraries by analysing HTTP
headers, response body, cookies, and script tags. Matches below
`min_confidence` are discarded.

### Configuration

```yaml
techfp:
  enabled: true
  min_confidence: 0.3      # 0.0–1.0 threshold to report a match
  include_evidence: true   # include the raw evidence string
```

### Output — `TechResult`

```json
{
  "url": "https://example.com",
  "name": "WordPress",
  "version": "6.4.2",
  "category": "CMS",
  "confidence": 0.9,
  "source": "body",
  "evidence": "Body match: wp-content/themes",
  "implies": ["PHP", "MySQL"]
}
```

---

## 8. Favicon Hasher (`favicon`)

Downloads the site favicon and computes a hash (MurmurHash3 / md5 / sha256) for
asset correlation and technology identification against known fingerprints.

### Configuration

```yaml
favicon:
  enabled: true
  timeout: 10
```

### Output — `FaviconResult`

```json
{
  "url": "https://example.com/favicon.ico",
  "hash": "-1234567890",
  "hash_type": "mmh3",
  "technology": "GitLab",
  "status_code": 200,
  "evidence": "Known favicon hash match"
}
```

---

## 9. WAF Detection (`waf`)

Detects web application firewalls from response signatures. With `active_probe`
enabled, it also sends a malicious-looking request and compares the reaction to
the baseline.

### Configuration

```yaml
waf:
  enabled: true
  active_probe: true   # send a malicious-looking probe in addition to baseline
  timeout: 10
```

### Output — `WAFResult`

```json
{
  "url": "https://example.com",
  "waf_name": "Cloudflare",
  "manufacturer": "Cloudflare, Inc.",
  "detected": true,
  "confidence": "high",
  "evidence": "Server: cloudflare; cf-ray header present",
  "trigger": "baseline"
}
```

`trigger` is `baseline` or `payload`, indicating which probe surfaced the WAF.

---

## 10. CMS Scanner (`cms`)

Fingerprints content-management systems and attempts version detection. When
`confirm_paths` is enabled, it probes known CMS paths to confirm the match and
surface interesting findings (exposed users, readmes, etc.).

### Configuration

```yaml
cms:
  enabled: true
  confirm_paths: true   # probe known CMS paths to confirm / version-detect
  timeout: 10
```

### Output — `CMSResult`

```json
{
  "url": "https://example.com",
  "cms": "WordPress",
  "version": "6.4.2",
  "confidence": 0.9,
  "evidence": "meta generator tag",
  "detected_paths": ["/wp-login.php", "/wp-json/"],
  "interesting_findings": ["User enumeration via /?author=1"]
}
```

---

# 🛡️ HTTP Posture Analysis

## 11. Security Headers Analysis (`headers`)

Analyses HTTP response headers for security best practices, assigns a numeric
score and letter grade (A+ → F), flags missing headers and information leaks,
and emits recommendations.

### Configuration

```yaml
headers:
  enabled: true
  target_grade: "B"        # grades below this are flagged
  follow_redirects: true
```

### Output — `HeadersResult`

```json
{
  "url": "https://example.com",
  "missing_headers": ["Content-Security-Policy"],
  "missing_security_headers": ["Content-Security-Policy"],
  "present_headers": {"Strict-Transport-Security": "max-age=63072000"},
  "headers": {"Strict-Transport-Security": "max-age=63072000"},
  "info_leaks": {"Server": "nginx/1.21.0"},
  "recommendations": ["Add a Content-Security-Policy header..."],
  "score": 75,
  "grade": "B"
}
```

| Grade | Meaning |
|-------|---------|
| A+ | All security headers present, no issues |
| A | All present, minor issues |
| B | Most present |
| C | Some missing |
| D | Many missing |
| F | No security headers |

---

## 12. Cookie Analysis (`cookies`)

Inspects `Set-Cookie` headers and flags missing `Secure`, `HttpOnly`, and
`SameSite` attributes per cookie.

### Configuration

```yaml
cookies:
  enabled: true
  timeout: 10
```

### Output — `CookieResult`

```json
{
  "url": "https://example.com",
  "name": "session",
  "secure": false,
  "httponly": true,
  "samesite": null,
  "issues": ["Missing Secure flag", "Missing SameSite attribute"],
  "severity": "medium"
}
```

---

## 13. Clickjacking Scanner (`clickjacking`)

Determines whether a page can be framed by checking for `X-Frame-Options` and
the CSP `frame-ancestors` directive.

### Configuration

```yaml
clickjacking:
  enabled: true
  timeout: 10
```

### Output — `ClickjackingResult`

```json
{
  "url": "https://example.com",
  "protected": false,
  "x_frame_options": null,
  "csp_frame_ancestors": null,
  "severity": "medium",
  "evidence": "No X-Frame-Options or CSP frame-ancestors directive"
}
```

---

## 14. CORS Scanner (`cors`)

Detects Cross-Origin Resource Sharing misconfigurations by sending crafted
`Origin` headers and inspecting the `Access-Control-Allow-Origin` /
`Access-Control-Allow-Credentials` response.

### Configuration

```yaml
cors:
  enabled: true
  extra_paths: ["/api", "/api/v1"]   # endpoints to test beyond the root
  timeout: 10
```

### Output — `CORSResult`

```json
{
  "url": "https://example.com/api",
  "origin_tested": "https://evil.com",
  "acao": "https://evil.com",
  "acac": true,
  "vulnerable": true,
  "misconfig_type": "reflected-origin",
  "severity": "high",
  "evidence": "Origin reflected with credentials allowed"
}
```

`misconfig_type` is one of `reflected-origin`, `wildcard-with-credentials`,
`null-origin`, `trusted-subdomain`, `prefix-match`, `suffix-match`, `wildcard`.

---

## 15. JWT Analyzer (`jwt`)

Discovers JSON Web Tokens (in cookies, headers, or body) and inspects them for
weaknesses such as `alg: none`, weak signing algorithms, and sensitive claims.

### Configuration

```yaml
jwt:
  enabled: true
  timeout: 10
```

### Output — `JWTResult`

```json
{
  "url": "https://example.com",
  "source": "cookie",
  "token": "eyJhbGciOiJ...",
  "algorithm": "HS256",
  "claims": {"sub": "user", "role": "admin"},
  "issues": ["Sensitive claim exposed: role"],
  "severity": "medium"
}
```

`source` is one of `cookie`, `header`, `body`, `localstorage-hint`.

---

# 📂 Content & Asset Discovery

## 16. Directory Brute-Force (`dirbrute`)

Brute-forces common directories and files against the target web server using a
wordlist and configurable extensions, reporting paths whose status codes match
the configured set.

### Configuration

```yaml
dirbrute:
  enabled: true
  wordlist: null   # null falls back to a built-in common list
  extensions: ["", ".php", ".html", ".js", ".txt", ".bak"]
  status_codes: [200, 201, 204, 301, 302, 307, 401, 403]
  max_concurrent: 50
```

### Output — `DirBruteResult`

```json
{
  "url": "https://example.com",
  "path": "/admin",
  "status_code": 403,
  "content_length": 287,
  "redirect": null,
  "redirect_url": null,
  "content_type": "text/html"
}
```

---

## 17. Git / VCS Exposure (`git`)

Probes for exposed version-control directories (`.git`, `.svn`, `.hg`) and
sensitive files (`.env`, `.DS_Store`, backups, configs). Can optionally scan
alive subdomains discovered earlier.

### Configuration

```yaml
git:
  enabled: true
  scan_subdomains: false   # also probe alive subdomains from the subdomain module
  timeout: 10
```

### Output — `GitExposureResult`

```json
{
  "url": "https://example.com/.git/config",
  "path": "/.git/config",
  "exposure_type": "git",
  "status_code": 200,
  "content_length": 92,
  "evidence": "Valid .git/config contents returned",
  "severity": "high"
}
```

`exposure_type` is one of `git`, `svn`, `hg`, `env`, `ds_store`, `backup`, `config`.

---

## 18. Bucket Scanner (`bucket`)

Generates candidate cloud-storage bucket names from the target and probes
AWS S3, GCP, and Azure endpoints for existence, public access, and anonymous
listing.

### Configuration

```yaml
bucket:
  enabled: true
  providers: [aws-s3, gcp, azure]
  max_candidates: 40   # cap on candidate bucket names
  timeout: 10
```

### Output — `BucketResult`

```json
{
  "name": "example-backups",
  "provider": "aws-s3",
  "url": "https://example-backups.s3.amazonaws.com",
  "exists": true,
  "public": true,
  "listable": true,
  "status_code": 200,
  "severity": "high",
  "evidence": "Anonymous ListBucket succeeded"
}
```

---

## 19. JavaScript Analyzer (`jsanalyzer`)

Downloads and analyses JavaScript files for secrets (API keys, tokens, AWS
keys), API endpoints, interesting patterns, and source maps. Files larger than
`max_file_size` are skipped.

### Configuration

```yaml
jsanalyzer:
  enabled: true
  max_file_size: 5242880     # 5 MB
  extra_secret_patterns: []  # additional regex patterns
```

### Output — `JSAnalysisResult`

```json
{
  "url": "https://example.com/assets/app.js",
  "size_bytes": 184320,
  "secrets": [{"type": "AWS_KEY", "value": "AKIA..."}],
  "secrets_found": [{"type": "AWS_KEY", "value": "AKIA..."}],
  "endpoints": ["/api/v1/users", "/api/v1/admin/config"],
  "endpoints_found": ["/api/v1/users", "/api/v1/admin/config"],
  "interesting_findings": ["debug=true flag found"],
  "interesting_patterns": [],
  "source_maps": ["https://example.com/assets/app.js.map"]
}
```

---

## 20. API Discoverer (`apidiscover`)

Discovers API schemas and documentation surfaces — Swagger/OpenAPI, GraphQL,
WSDL, WADL, REST, Postman — and (optionally) sends a GraphQL introspection probe
to detected GraphQL endpoints.

### Configuration

```yaml
apidiscover:
  enabled: true
  graphql_introspection: true   # probe discovered GraphQL endpoints
  timeout: 10
```

### Output — `APIEndpointResult`

```json
{
  "url": "https://example.com/swagger.json",
  "api_type": "swagger",
  "status_code": 200,
  "introspection": false,
  "evidence": "Valid OpenAPI document",
  "sensitive": false,
  "severity": "info"
}
```

`api_type` is one of `swagger`, `openapi`, `graphql`, `wsdl`, `wadl`, `rest`,
`postman`.

---

## 21. Parameter Miner (`paramminer`)

Discovers hidden / unlinked HTTP parameters by fuzzing candidate names and
detecting reflection, response-length changes, and status-code changes.

### Configuration

```yaml
paramminer:
  enabled: true
  max_candidates: 150   # cap on candidate parameter names to test
  timeout: 10
```

### Output — `ParamResult`

```json
{
  "url": "https://example.com/search",
  "parameter": "debug",
  "method": "GET",
  "evidence": "reflected",
  "status_code": 200,
  "length_delta": 142
}
```

---

## 22. Subdomain Takeover (`subtakeover`)

Checks discovered subdomains for takeover potential by analysing CNAME records
and matching them against known provider fingerprints (can-i-take-over-xyz).
Best run after the `subdomain` module.

### Configuration

```yaml
subtakeover:
  enabled: true
  fingerprints_url: "https://raw.githubusercontent.com/EdOverflow/can-i-take-over-xyz/master/fingerprints.json"
  check_cname: true
```

### Output — `SubTakeoverResult`

```json
{
  "subdomain": "blog.example.com",
  "cname": "example-blog.herokuapp.com",
  "service": "Heroku",
  "provider": "Heroku",
  "vulnerable": true,
  "is_vulnerable": true,
  "confidence": "high",
  "evidence": "CNAME points to unclaimed Heroku app"
}
```

---

# 💥 Active Vulnerability Scanning

> **Active modules send potentially intrusive payloads.** Only run them against
> targets you are explicitly authorized to test. Use `--rate-limit` on sensitive
> targets.

## 23. Open Redirect (`openredirect`)

Tests URL parameters for open-redirect vulnerabilities via header (`Location`),
meta-refresh, and JavaScript redirects.

### Configuration

```yaml
openredirect:
  enabled: true
  max_params: 25   # max parameters to test per URL
  timeout: 10
```

### Output — `OpenRedirectResult`

```json
{
  "url": "https://example.com/go",
  "parameter": "next",
  "payload": "https://evil.com",
  "redirect_to": "https://evil.com",
  "redirect_type": "header",
  "severity": "medium",
  "evidence": "302 Location: https://evil.com"
}
```

`redirect_type` is one of `header`, `meta`, `javascript`.

---

## 24. Local File Inclusion (`lfi`)

Tests parameters for local file inclusion and path traversal by injecting
traversal payloads and detecting leaked file contents (e.g. `/etc/passwd`).

### Configuration

```yaml
lfi:
  enabled: true
  max_params: 25
  timeout: 12
```

### Output — `LFIResult`

```json
{
  "url": "https://example.com/view",
  "parameter": "file",
  "payload": "../../../../etc/passwd",
  "file_read": "/etc/passwd",
  "evidence": "root:x:0:0:root:/root:/bin/bash",
  "severity": "high"
}
```

---

## 25. Command Injection (`cmdinjection`)

Detects OS command injection using both output-based and time-based blind
techniques. The `delay` value tunes the time-based detection window.

### Configuration

```yaml
cmdinjection:
  enabled: true
  max_params: 20
  delay: 5      # seconds used for time-based blind detection
  timeout: 20
```

### Output — `CmdInjectionResult`

```json
{
  "url": "https://example.com/ping",
  "parameter": "host",
  "payload": "127.0.0.1; sleep 5",
  "technique": "time-based",
  "evidence": "Response delayed ~5s",
  "severity": "critical"
}
```

`technique` is one of `time-based`, `output-based`, `blind`.

---

## 26. CRLF Injection (`crlf`)

Tests parameters for CRLF injection / HTTP response splitting by attempting to
inject headers via encoded carriage-return/line-feed sequences.

### Configuration

```yaml
crlf:
  enabled: true
  max_params: 20
  timeout: 10
```

### Output — `CRLFResult`

```json
{
  "url": "https://example.com/redirect",
  "parameter": "url",
  "payload": "%0d%0aSet-Cookie:injected=1",
  "injected_header": "Set-Cookie: injected=1",
  "evidence": "Injected header appeared in the response",
  "severity": "medium"
}
```

---

## 27. Host Header Injection (`hostheader`)

Tests for Host-header injection / poisoning using techniques such as host
override, `X-Forwarded-Host`, absolute-URI requests, and duplicate Host headers.

### Configuration

```yaml
hostheader:
  enabled: true
  timeout: 10
```

### Output — `HostHeaderResult`

```json
{
  "url": "https://example.com",
  "payload": "evil.com",
  "technique": "x-forwarded-host",
  "reflected": true,
  "evidence": "Injected host reflected in response body",
  "severity": "medium"
}
```

`technique` is one of `host-override`, `x-forwarded-host`, `absolute-uri`,
`dup-host`.

---

## 28. SQL Injection (`sqli`)

Scans parameters for SQL injection using error-based, boolean-blind, and
time-blind techniques across multiple concurrent test threads.

### Configuration

```yaml
sqli:
  enabled: true
  max_params: 20
  timeout: 15
  test_types: [error_based, boolean_blind, time_blind]
  threads: 10
```

### Output — `SQLiResult`

```json
{
  "url": "https://example.com/item",
  "parameter": "id",
  "method": "GET",
  "payload": "1' OR '1'='1",
  "evidence": "SQL syntax error in response",
  "injection_type": "error-based",
  "severity": "high"
}
```

`injection_type` is one of `error-based`, `time-based`, `union-based`,
`boolean-based`.

---

## 29. Cross-Site Scripting (`xss`)

Scans parameters for reflected XSS by injecting context-specific payloads and
checking for unescaped reflection.

### Configuration

```yaml
xss:
  enabled: true
  max_params: 20
  timeout: 10
  test_contexts: [html_body, html_attribute, javascript]
  threads: 10
```

### Output — `XSSResult`

```json
{
  "url": "https://example.com/search",
  "parameter": "q",
  "method": "GET",
  "payload": "<script>alert(1)</script>",
  "context": "html-body",
  "reflected": true,
  "severity": "high"
}
```

`context` is one of `html-attribute`, `html-body`, `javascript`, `url`.

---

## 30. SSRF Detector (`ssrf`)

Detects server-side request forgery by injecting payloads that target internal
IP ranges and cloud metadata endpoints, and detecting internal data leakage.

### Configuration

```yaml
ssrf:
  enabled: true
  timeout: 15
  test_internal: true          # test internal/private IP ranges
  test_cloud_metadata: true    # test 169.254.169.254 etc.
  threads: 5
```

### Output — `SSRFResult`

```json
{
  "url": "https://example.com/fetch",
  "parameter": "url",
  "payload": "http://169.254.169.254/latest/meta-data/",
  "evidence": "Metadata response returned",
  "internal_url": "http://169.254.169.254/latest/meta-data/",
  "severity": "critical"
}
```

---

## 31. CSRF Checker (`csrf`)

Analyses HTML forms for CSRF protection: missing anti-CSRF tokens and absence of
SameSite cookies.

### Configuration

```yaml
csrf:
  enabled: true
  max_forms: 50   # max forms to analyse per page
  timeout: 10
```

### Output — `CSRFResult`

```json
{
  "url": "https://example.com/account",
  "form_action": "/account/update",
  "method": "POST",
  "has_csrf_token": false,
  "has_samesite_cookie": false,
  "severity": "medium",
  "evidence": "Form has no anti-CSRF token and no SameSite cookie"
}
```

---

## 32. Nuclei Scanner (`nuclei`)

Template-based vulnerability scanner that runs CVE and misconfiguration checks,
filtered by severity, across concurrent template-execution threads.

### Configuration

```yaml
nuclei:
  enabled: true
  severity_filter: [critical, high, medium, low, info]
  threads: 20
  timeout: 10
```

### Output — `NucleiResult`

```json
{
  "url": "https://example.com/.env",
  "template_id": "exposed-env-file",
  "template_name": "Exposed .env file",
  "severity": "high",
  "matched": true,
  "evidence": "DB_PASSWORD=...",
  "cve": null,
  "cwe": "CWE-200",
  "reference": "https://owasp.org/..."
}
```

`severity` is one of `critical`, `high`, `medium`, `low`, `info`.

---

# 📸 Visual

## 33. Screenshot Capture (`screenshot`)

Captures web-page screenshots using a headless Chromium browser via Playwright.
**Disabled by default** — requires the `screenshots` extra.

### Prerequisites

```bash
pip install -e '.[screenshots]'
playwright install chromium
```

### Configuration

```yaml
screenshot:
  enabled: false          # disabled by default
  viewport_width: 1280
  viewport_height: 800
  wait_after_load: 2000   # ms to wait after page load
  format: "png"
```

### Output — `ScreenshotResult`

```json
{
  "url": "https://example.com",
  "filepath": "./results/screenshots/example.com.png",
  "file_path": "./results/screenshots/example.com.png",
  "timestamp": "2026-06-18T12:00:00Z",
  "success": true,
  "error": null,
  "status_code": 200,
  "title": "Example Domain",
  "viewport": "1280x800"
}
```

Screenshots are embedded as base64 thumbnails in HTML reports. Increase
`wait_after_load` for slow-loading SPAs.

---

## Module Execution Order

When running all modules, ReconX executes them in a canonical order
(`DEFAULT_MODULE_ORDER` in `reconx/core/pipeline.py`) so that later modules can
leverage results from earlier ones via a shared context:

1. **Passive recon / discovery** — `subdomain` → `dnsenum` → `whois` → `wayback` → `portscan` → `ssltls`
2. **Fingerprinting** — `techfp` → `favicon` → `waf` → `cms`
3. **HTTP posture analysis** — `headers` → `cookies` → `clickjacking` → `cors` → `jwt`
4. **Content & asset discovery** — `dirbrute` → `git` → `bucket` → `jsanalyzer` → `apidiscover` → `paramminer` → `subtakeover`
5. **Active vulnerability scanning** — `openredirect` → `lfi` → `cmdinjection` → `crlf` → `hostheader` → `sqli` → `xss` → `ssrf` → `csrf` → `nuclei`
6. **Visual capture (last)** — `screenshot`

Selecting modules with `-m` does not change their relative order; the pipeline
always maintains the canonical sequence for whichever modules are enabled.

---

*For CLI usage, see [USAGE.md](USAGE.md). For contributing new modules, see [CONTRIBUTING.md](CONTRIBUTING.md).*
