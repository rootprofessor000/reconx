"""
reconx.modules.techfp
~~~~~~~~~~~~~~~~~~~~~

HTTP-based technology fingerprinting module.

Detects ~60 web technologies by analysing HTTP response headers,
cookies, HTML meta tags, ``<script>`` sources, and body content patterns.
Each detection is scored with a confidence value (0–1) and resolved
through an *implies* chain to surface transitive dependencies.
"""

from __future__ import annotations

import asyncio
import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set, Tuple

from reconx.modules.base import ReconModule
from reconx.core.models import TechResult, ModuleResult
from reconx.core.logger import get_module_logger
from reconx.utils.network import fetch_url


# ──────────────────────────────────────────────────────────────────────
# Comprehensive technology signature database (~60 entries)
# ──────────────────────────────────────────────────────────────────────
# Each entry: {name, category, headers, cookies, meta_tags, scripts,
#              body_patterns, implies}

TECH_SIGNATURES: List[Dict[str, Any]] = [
    # ── Web Servers ──────────────────────────────────────────────
    {"name": "Nginx", "category": "Web Server", "headers": {"Server": r"nginx"},"cookies": [], "meta_tags": {}, "scripts": [], "body_patterns": [], "implies": []},
    {"name": "Apache", "category": "Web Server", "headers": {"Server": r"Apache"},"cookies": [], "meta_tags": {}, "scripts": [], "body_patterns": [r"Apache/\d"], "implies": []},
    {"name": "Microsoft-IIS", "category": "Web Server", "headers": {"Server": r"Microsoft-IIS", "X-Powered-By": r"ASP\.NET"},"cookies": [], "meta_tags": {}, "scripts": [], "body_patterns": [], "implies": ["ASP.NET"]},
    {"name": "LiteSpeed", "category": "Web Server", "headers": {"Server": r"LiteSpeed"},"cookies": [], "meta_tags": {}, "scripts": [], "body_patterns": [], "implies": []},
    {"name": "Caddy", "category": "Web Server", "headers": {"Server": r"Caddy"},"cookies": [], "meta_tags": {}, "scripts": [], "body_patterns": [], "implies": []},
    {"name": "OpenResty", "category": "Web Server", "headers": {"Server": r"openresty"},"cookies": [], "meta_tags": {}, "scripts": [], "body_patterns": [], "implies": ["Nginx"]},

    # ── Programming Languages ────────────────────────────────────
    {"name": "PHP", "category": "Programming Language", "headers": {"X-Powered-By": r"PHP", "Server": r"PHP"},"cookies": ["PHPSESSID"], "meta_tags": {}, "scripts": [], "body_patterns": [], "implies": []},
    {"name": "ASP.NET", "category": "Programming Language", "headers": {"X-Powered-By": r"ASP\.NET", "X-AspNet-Version": r"."},"cookies": ["ASP.NET_SessionId", ".ASPXAUTH"], "meta_tags": {}, "scripts": [], "body_patterns": [r"__VIEWSTATE", r"__EVENTVALIDATION"], "implies": ["Microsoft-IIS"]},
    {"name": "Python", "category": "Programming Language", "headers": {"Server": r"Python", "X-Powered-By": r"Python"},"cookies": [], "meta_tags": {}, "scripts": [], "body_patterns": [], "implies": []},
    {"name": "Java", "category": "Programming Language", "headers": {"X-Powered-By": r"(Servlet|JSP|JSF)", "Server": r"(Tomcat|Jetty|WildFly|GlassFish)"},"cookies": ["JSESSIONID"], "meta_tags": {}, "scripts": [], "body_patterns": [], "implies": []},
    {"name": "Node.js", "category": "Programming Language", "headers": {"X-Powered-By": r"Express"},"cookies": ["connect.sid"], "meta_tags": {}, "scripts": [], "body_patterns": [], "implies": []},
    {"name": "Ruby", "category": "Programming Language", "headers": {"X-Powered-By": r"Phusion Passenger", "Server": r"(Passenger|Puma|Unicorn)"},"cookies": ["_session_id"], "meta_tags": {}, "scripts": [], "body_patterns": [], "implies": []},
    {"name": "Go", "category": "Programming Language", "headers": {"Server": r"Go-http-server"},"cookies": [], "meta_tags": {}, "scripts": [], "body_patterns": [], "implies": []},

    # ── CMS ──────────────────────────────────────────────────────
    {"name": "WordPress", "category": "CMS", "headers": {"X-Pingback": r"xmlrpc\.php", "Link": r"wp-json"},"cookies": ["wordpress_logged_in", "wp-settings"], "meta_tags": {"generator": r"WordPress"}, "scripts": [r"wp-includes/js/", r"wp-content/"], "body_patterns": [r"wp-content/", r"wp-includes/", r"/wp-json/"], "implies": ["PHP", "MySQL"]},
    {"name": "Drupal", "category": "CMS", "headers": {"X-Drupal-Cache": r".", "X-Generator": r"Drupal", "X-Drupal-Dynamic-Cache": r"."},"cookies": ["Drupal.visitor", "SSESS"], "meta_tags": {"generator": r"Drupal"}, "scripts": [r"misc/drupal\.js", r"sites/default/files/"], "body_patterns": [r"Drupal\.settings", r"sites/all/", r"sites/default/"], "implies": ["PHP"]},
    {"name": "Joomla", "category": "CMS", "headers": {"X-Content-Encoded-By": r"Joomla"},"cookies": [], "meta_tags": {"generator": r"Joomla"}, "scripts": [r"media/jui/js/", r"/media/system/js/"], "body_patterns": [r"/media/jui/", r"Joomla!"], "implies": ["PHP"]},
    {"name": "Magento", "category": "CMS", "headers": {"X-Magento-Vary": r"."},"cookies": ["PHPSESSID", "mage-cache"], "meta_tags": {"generator": r"Magento"}, "scripts": [r"static/frontend/", r"mage/"], "body_patterns": [r"Mage\.Cookies", r"magento", r"/static/version"], "implies": ["PHP"]},
    {"name": "Shopify", "category": "CMS", "headers": {"X-ShopId": r".", "X-Sorting-Hat-PodId": r"."},"cookies": ["_shopify_s", "_shopify_y"], "meta_tags": {}, "scripts": [r"cdn\.shopify\.com"], "body_patterns": [r"Shopify\.theme", r"myshopify\.com"], "implies": []},
    {"name": "Squarespace", "category": "CMS", "headers": {"Server": r"Squarespace"},"cookies": ["crumb", "SS_MID"], "meta_tags": {"generator": r"Squarespace"}, "scripts": [r"static\.squarespace\.com", r"sqsp"], "body_patterns": [r"squarespace", r"sqsp"], "implies": []},
    {"name": "Wix", "category": "CMS", "headers": {"X-Wix-Request-Id": r"."},"cookies": ["_wixCIDX"], "meta_tags": {"generator": r"Wix"}, "scripts": [r"static\.parastorage\.com", r"static\.wixstatic\.com"], "body_patterns": [r"wixsite\.com", r"_wix_browser_sess"], "implies": []},
    {"name": "Ghost", "category": "CMS", "headers": {"X-Powered-By": r"Ghost"},"cookies": ["ghost-admin-api-session"], "meta_tags": {"generator": r"Ghost"}, "scripts": [r"ghost/"], "body_patterns": [r"ghost-"], "implies": ["Node.js"]},
    {"name": "Hugo", "category": "CMS", "headers": {},"cookies": [], "meta_tags": {"generator": r"Hugo"}, "scripts": [], "body_patterns": [], "implies": []},

    # ── Frameworks ───────────────────────────────────────────────
    {"name": "Django", "category": "Framework", "headers": {"X-Frame-Options": r"(DENY|SAMEORIGIN)"},"cookies": ["csrftoken", "sessionid", "django_language"], "meta_tags": {}, "scripts": [], "body_patterns": [r"csrfmiddlewaretoken", r"__admin_media_prefix__"], "implies": ["Python"]},
    {"name": "Flask", "category": "Framework", "headers": {"Server": r"Werkzeug"},"cookies": ["session"], "meta_tags": {}, "scripts": [], "body_patterns": [], "implies": ["Python"]},
    {"name": "Ruby on Rails", "category": "Framework", "headers": {"X-Powered-By": r"Phusion Passenger", "X-Runtime": r"\d+\.\d+", "X-Request-Id": r"[0-9a-f-]{36}"},"cookies": ["_rails_session", "_session_id"], "meta_tags": {}, "scripts": [], "body_patterns": [r"csrf-token", r"authenticity_token"], "implies": ["Ruby"]},
    {"name": "Laravel", "category": "Framework", "headers": {},"cookies": ["laravel_session", "XSRF-TOKEN"], "meta_tags": {}, "scripts": [], "body_patterns": [r"laravel", r"csrf-token"], "implies": ["PHP"]},
    {"name": "Spring", "category": "Framework", "headers": {"X-Application-Context": r"."},"cookies": ["JSESSIONID"], "meta_tags": {}, "scripts": [], "body_patterns": [r"springframework", r"spring-"], "implies": ["Java"]},
    {"name": "Express.js", "category": "Framework", "headers": {"X-Powered-By": r"Express"},"cookies": ["connect.sid"], "meta_tags": {}, "scripts": [], "body_patterns": [], "implies": ["Node.js"]},
    {"name": "Next.js", "category": "Framework", "headers": {"X-Powered-By": r"Next\.js", "X-Nextjs-Cache": r"."},"cookies": ["__next", "__Secure-next-auth"], "meta_tags": {}, "scripts": [r"_next/static/", r"_next/data/"], "body_patterns": [r"__NEXT_DATA__", r"_next/"], "implies": ["React", "Node.js"]},
    {"name": "Nuxt.js", "category": "Framework", "headers": {"X-Powered-By": r"Nuxt"},"cookies": [], "meta_tags": {}, "scripts": [r"_nuxt/"], "body_patterns": [r"__NUXT__", r"_nuxt/"], "implies": ["Vue.js", "Node.js"]},
    {"name": "Angular", "category": "Framework", "headers": {},"cookies": [], "meta_tags": {}, "scripts": [r"angular[.-]", r"zone\.js"], "body_patterns": [r"ng-version=", r"ng-app", r"ng-controller"], "implies": []},
    {"name": "React", "category": "Framework", "headers": {},"cookies": [], "meta_tags": {}, "scripts": [r"react[.-]", r"react-dom"], "body_patterns": [r"data-reactroot", r"data-reactid", r"_reactRoot"], "implies": []},
    {"name": "Vue.js", "category": "Framework", "headers": {},"cookies": [], "meta_tags": {}, "scripts": [r"vue[.-]", r"vue\.min\.js", r"vue\.runtime"], "body_patterns": [r"data-v-[0-9a-f]", r"Vue\."], "implies": []},
    {"name": "Svelte", "category": "Framework", "headers": {},"cookies": [], "meta_tags": {}, "scripts": [r"svelte"], "body_patterns": [r"svelte-", r"__svelte"], "implies": []},
    {"name": "Gatsby", "category": "Framework", "headers": {"X-Powered-By": r"Gatsby"},"cookies": [], "meta_tags": {"generator": r"Gatsby"}, "scripts": [r"gatsby-"], "body_patterns": [r"gatsby-", r"___gatsby"], "implies": ["React"]},
    {"name": "Ember.js", "category": "Framework", "headers": {},"cookies": [], "meta_tags": {}, "scripts": [r"ember[.-]"], "body_patterns": [r"ember-view", r"data-ember"], "implies": []},

    # ── JavaScript Libraries ─────────────────────────────────────
    {"name": "jQuery", "category": "JavaScript Library", "headers": {},"cookies": [], "meta_tags": {}, "scripts": [r"jquery[.-]\d", r"jquery\.min\.js", r"jquery\.js"], "body_patterns": [r"jQuery v\d", r"jquery"], "implies": []},
    {"name": "Bootstrap", "category": "JavaScript Library", "headers": {},"cookies": [], "meta_tags": {}, "scripts": [r"bootstrap[.-]", r"bootstrap\.min\.js", r"bootstrap\.bundle"], "body_patterns": [r"bootstrap", r"class=\"(navbar|container|btn|col-)"], "implies": ["jQuery"]},
    {"name": "Lodash", "category": "JavaScript Library", "headers": {},"cookies": [], "meta_tags": {}, "scripts": [r"lodash[.-]", r"lodash\.min\.js"], "body_patterns": [], "implies": []},
    {"name": "Modernizr", "category": "JavaScript Library", "headers": {},"cookies": [], "meta_tags": {}, "scripts": [r"modernizr[.-]", r"modernizr\.min\.js"], "body_patterns": [r"Modernizr"], "implies": []},
    {"name": "Moment.js", "category": "JavaScript Library", "headers": {},"cookies": [], "meta_tags": {}, "scripts": [r"moment[.-]", r"moment\.min\.js"], "body_patterns": [], "implies": []},
    {"name": "Axios", "category": "JavaScript Library", "headers": {},"cookies": [], "meta_tags": {}, "scripts": [r"axios[.-]", r"axios\.min\.js"], "body_patterns": [], "implies": []},

    # ── CDN ──────────────────────────────────────────────────────
    {"name": "Cloudflare", "category": "CDN", "headers": {"Server": r"cloudflare", "CF-RAY": r".", "CF-Cache-Status": r"."},"cookies": ["__cflb", "__cfuid", "__cf_bm"], "meta_tags": {}, "scripts": [r"cdnjs\.cloudflare\.com"], "body_patterns": [], "implies": []},
    {"name": "AWS CloudFront", "category": "CDN", "headers": {"Via": r"cloudfront", "X-Amz-Cf-Id": r".", "X-Amz-Cf-Pop": r"."},"cookies": [], "meta_tags": {}, "scripts": [r"cloudfront\.net"], "body_patterns": [], "implies": []},
    {"name": "Fastly", "category": "CDN", "headers": {"Via": r"varnish", "X-Served-By": r"cache-", "X-Cache": r".", "X-Fastly-Request-ID": r"."},"cookies": [], "meta_tags": {}, "scripts": [], "body_patterns": [], "implies": ["Varnish"]},
    {"name": "Akamai", "category": "CDN", "headers": {"X-Akamai-Transformed": r".", "Server": r"AkamaiGHost"},"cookies": [], "meta_tags": {}, "scripts": [r"akamaihd\.net", r"akstat\.io"], "body_patterns": [], "implies": []},
    {"name": "Sucuri", "category": "CDN", "headers": {"Server": r"Sucuri", "X-Sucuri-ID": r"."},"cookies": ["sucuri_cloudproxy"], "meta_tags": {}, "scripts": [], "body_patterns": [], "implies": []},

    # ── Analytics ─────────────────────────────────────────────────
    {"name": "Google Analytics", "category": "Analytics", "headers": {},"cookies": ["_ga", "_gid", "_gat"], "meta_tags": {}, "scripts": [r"google-analytics\.com/analytics\.js", r"googletagmanager\.com/gtag/js", r"google-analytics\.com/ga\.js"], "body_patterns": [r"UA-\d{4,10}-\d{1,4}", r"G-[A-Z0-9]{10}"], "implies": []},
    {"name": "Google Tag Manager", "category": "Analytics", "headers": {},"cookies": [], "meta_tags": {}, "scripts": [r"googletagmanager\.com/gtm\.js"], "body_patterns": [r"GTM-[A-Z0-9]+", r"googletagmanager"], "implies": []},
    {"name": "Matomo", "category": "Analytics", "headers": {},"cookies": ["_pk_id", "_pk_ses"], "meta_tags": {}, "scripts": [r"matomo\.js", r"piwik\.js"], "body_patterns": [r"Matomo", r"Piwik", r"_paq\.push"], "implies": []},
    {"name": "Hotjar", "category": "Analytics", "headers": {},"cookies": ["_hj"], "meta_tags": {}, "scripts": [r"static\.hotjar\.com", r"hotjar\.com"], "body_patterns": [r"hotjar", r"hj\.q"], "implies": []},
    {"name": "Facebook Pixel", "category": "Analytics", "headers": {},"cookies": ["_fbp"], "meta_tags": {}, "scripts": [r"connect\.facebook\.net/en_US/fbevents\.js"], "body_patterns": [r"fbq\(", r"facebook\.net/signals"], "implies": []},

    # ── Security ─────────────────────────────────────────────────
    {"name": "reCAPTCHA", "category": "Security", "headers": {},"cookies": [], "meta_tags": {}, "scripts": [r"google\.com/recaptcha/", r"gstatic\.com/recaptcha/"], "body_patterns": [r"g-recaptcha", r"recaptcha"], "implies": []},
    {"name": "hCaptcha", "category": "Security", "headers": {},"cookies": [], "meta_tags": {}, "scripts": [r"hcaptcha\.com/"], "body_patterns": [r"h-captcha", r"hcaptcha"], "implies": []},
    {"name": "Wordfence", "category": "Security", "headers": {},"cookies": ["wfwaf-authcookie"], "meta_tags": {}, "scripts": [r"wordfence"], "body_patterns": [r"wordfence", r"wf-scan"], "implies": ["WordPress"]},

    # ── Cache ────────────────────────────────────────────────────
    {"name": "Varnish", "category": "Cache", "headers": {"Via": r"varnish", "X-Varnish": r"\d+", "Server": r"Varnish"},"cookies": [], "meta_tags": {}, "scripts": [], "body_patterns": [], "implies": []},
    {"name": "Redis", "category": "Cache", "headers": {},"cookies": [], "meta_tags": {}, "scripts": [], "body_patterns": [], "implies": []},
    {"name": "Memcached", "category": "Cache", "headers": {},"cookies": [], "meta_tags": {}, "scripts": [], "body_patterns": [], "implies": []},

    # ── Database (visible via admin panels) ──────────────────────
    {"name": "MySQL", "category": "Database", "headers": {},"cookies": [], "meta_tags": {}, "scripts": [], "body_patterns": [r"phpMyAdmin", r"phpmyadmin"], "implies": []},
    {"name": "MongoDB", "category": "Database", "headers": {},"cookies": [], "meta_tags": {}, "scripts": [], "body_patterns": [r"mongo-express", r"adminMongo"], "implies": []},
    {"name": "Elasticsearch", "category": "Database", "headers": {},"cookies": [], "meta_tags": {}, "scripts": [r"kibana"], "body_patterns": [r"kibana", r"elasticsearch"], "implies": []},
]


class TechFingerprinter(ReconModule):
    """HTTP-based technology fingerprinting via headers, cookies,
    meta tags, scripts, and body patterns."""

    name: str = "techfp"
    description: str = "HTTP-based technology fingerprinting"

    # ─── Header analysis ─────────────────────────────────────────

    async def analyze_headers(
        self, headers: Dict[str, str]
    ) -> List[Tuple[str, Dict[str, Any], float]]:
        """Match response headers against technology signatures.

        Returns list of ``(tech_name, sig_dict, confidence)`` tuples.
        """
        matches: List[Tuple[str, Dict[str, Any], float]] = []
        headers_lower = {k.lower(): v for k, v in headers.items()}

        for sig in TECH_SIGNATURES:
            for hdr_name, pattern in sig.get("headers", {}).items():
                value = headers_lower.get(hdr_name.lower(), "")
                if value and re.search(pattern, value, re.IGNORECASE):
                    matches.append((sig["name"], sig, 0.9))
                    break  # one header match is enough per tech
        return matches

    # ─── Cookie analysis ─────────────────────────────────────────

    async def analyze_cookies(
        self, headers: Dict[str, str]
    ) -> List[Tuple[str, Dict[str, Any], float]]:
        """Match ``Set-Cookie`` headers against known cookie names."""
        matches: List[Tuple[str, Dict[str, Any], float]] = []

        # Collect all Set-Cookie values
        cookie_header = ""
        for key, value in headers.items():
            if key.lower() == "set-cookie":
                cookie_header += value + "; "

        # Also check Cookie-like header patterns in all header values
        all_header_text = " ".join(headers.values())

        for sig in TECH_SIGNATURES:
            for cookie_name in sig.get("cookies", []):
                if cookie_name.lower() in cookie_header.lower() or \
                   cookie_name.lower() in all_header_text.lower():
                    matches.append((sig["name"], sig, 0.8))
                    break
        return matches

    # ─── Body / HTML analysis ────────────────────────────────────

    async def analyze_body(
        self, body: str
    ) -> List[Tuple[str, Dict[str, Any], float]]:
        """Match HTML body against meta tags, script sources, and content patterns."""
        matches: List[Tuple[str, Dict[str, Any], float]] = []
        body_lower = body.lower()

        for sig in TECH_SIGNATURES:
            matched = False

            # Meta tags (highest body confidence)
            for attr, pattern in sig.get("meta_tags", {}).items():
                meta_re = re.compile(
                    rf'<meta[^>]+{attr}\s*=\s*["\']([^"\']*)["\']',
                    re.IGNORECASE,
                )
                for m in meta_re.finditer(body):
                    if re.search(pattern, m.group(1), re.IGNORECASE):
                        matches.append((sig["name"], sig, 0.95))
                        matched = True
                        break
                if matched:
                    break

            if matched:
                continue

            # Script src patterns
            for pattern in sig.get("scripts", []):
                script_re = re.compile(
                    rf'<script[^>]+src\s*=\s*["\']([^"\']*)["\']',
                    re.IGNORECASE,
                )
                for m in script_re.finditer(body):
                    if re.search(pattern, m.group(1), re.IGNORECASE):
                        matches.append((sig["name"], sig, 0.85))
                        matched = True
                        break
                if matched:
                    break

            if matched:
                continue

            # Body content patterns
            for pattern in sig.get("body_patterns", []):
                if re.search(pattern, body, re.IGNORECASE):
                    matches.append((sig["name"], sig, 0.7))
                    break

        return matches

    # ─── Fingerprint a single URL ────────────────────────────────

    async def fingerprint_url(self, url: str) -> List[TechResult]:
        """Fetch *url* and run all detection methods.

        Parameters
        ----------
        url:
            Full URL to fingerprint.

        Returns
        -------
        list[TechResult]
            Detected technologies with confidence scores.
        """
        response = await fetch_url(url, timeout=self.timeout)
        if response.get("error"):
            self.logger.debug("Failed to fetch %s: %s", url, response["error"])
            return []

        headers = response.get("headers", {})
        body = response.get("body", "")

        # Run all analysers concurrently
        header_matches, cookie_matches, body_matches = await asyncio.gather(
            self.analyze_headers(headers),
            self.analyze_cookies(headers),
            self.analyze_body(body),
        )

        # Merge: keep highest confidence per technology
        best: Dict[str, Tuple[Dict[str, Any], float, str]] = {}

        for name, sig, conf in header_matches:
            if name not in best or conf > best[name][1]:
                best[name] = (sig, conf, "header match")
        for name, sig, conf in cookie_matches:
            if name not in best or conf > best[name][1]:
                best[name] = (sig, conf, "cookie match")
        for name, sig, conf in body_matches:
            if name not in best or conf > best[name][1]:
                best[name] = (sig, conf, "body/script/meta match")

        # Resolve implies chain (one level deep to avoid cycles)
        implied: Dict[str, Tuple[Dict[str, Any], float, str]] = {}
        for name, (sig, conf, evidence) in best.items():
            for implied_name in sig.get("implies", []):
                if implied_name not in best and implied_name not in implied:
                    # Find the implied sig
                    for s in TECH_SIGNATURES:
                        if s["name"] == implied_name:
                            implied[implied_name] = (s, 0.5, f"implied by {name}")
                            break
        best.update(implied)

        # Extract version from headers if possible
        results: List[TechResult] = []
        for name, (sig, conf, evidence) in best.items():
            version: Optional[str] = None
            # Try to extract version from Server or X-Powered-By
            for hdr_name in ("Server", "X-Powered-By", "X-Generator"):
                hdr_val = headers.get(hdr_name, "")
                if hdr_val and name.lower() in hdr_val.lower():
                    ver_match = re.search(r"[\d]+(?:\.[\d]+)+", hdr_val)
                    if ver_match:
                        version = ver_match.group(0)
                        break

            results.append(
                TechResult(
                    url=url,
                    name=name,
                    category=sig.get("category", "Unknown"),
                    version=version,
                    confidence=conf,
                    evidence=evidence,
                    implies=sig.get("implies", []),
                )
            )

        return results

    # ─── Module entry point ──────────────────────────────────────

    async def run(self, target: str, context: Dict[str, Any]) -> ModuleResult:
        """Fingerprint the target and discovered subdomains.

        Parameters
        ----------
        target:
            Primary target (domain or URL).
        context:
            Pipeline context. Reads ``context['subdomains']``.
            Sets ``context['technologies']``.

        Returns
        -------
        ModuleResult
        """
        start_time = self.now()
        self.logger.info("Starting technology fingerprinting for %s", target)

        # Build URL list
        urls: List[str] = []
        if target.startswith(("http://", "https://")):
            urls.append(target)
        else:
            urls.append(f"https://{target}")
            urls.append(f"http://{target}")

        # Add subdomains (limit to first 20)
        subdomains: List[str] = context.get("subdomains", [])
        for sub in subdomains[:20]:
            if sub != target:
                urls.append(f"https://{sub}")

        all_results: List[TechResult] = []
        semaphore = asyncio.Semaphore(10)  # limit concurrent fingerprinting

        async def _fp(url: str) -> List[TechResult]:
            async with semaphore:
                return await self.fingerprint_url(url)

        tasks = [asyncio.create_task(_fp(u)) for u in urls]
        for coro in asyncio.as_completed(tasks):
            try:
                results = await coro
                all_results.extend(results)
            except Exception as exc:  # noqa: BLE001
                self.logger.debug("Fingerprint error: %s", exc)

        context["technologies"] = all_results

        # Log summary
        tech_names = {r.name for r in all_results}
        self.logger.info(
            "Fingerprinting complete: %d technologies detected (%s)",
            len(tech_names),
            ", ".join(sorted(tech_names)),
        )

        return self.make_result(all_results, start_time)
