"""
Markdown Reporter — Generates GitHub-flavored Markdown reports.

Suitable for pasting into bug bounty reports, GitHub issues, or
Markdown-based documentation.
"""

import os
from datetime import datetime
from pathlib import Path

from reconx.core.models import ScanReport


class MarkdownReporter:
    """Generate a GFM-compatible Markdown report from a ScanReport."""

    @staticmethod
    def _module_map(report: ScanReport) -> dict:
        """Index ``report.module_results`` (a list) by module name."""
        return {m.module_name: m for m in report.module_results}

    #: Friendly section titles for modules rendered generically.
    _GENERIC_TITLES = {
        "screenshot": "📸 Screenshots",
        "sqli": "💉 SQL Injection",
        "xss": "🔣 Cross-Site Scripting (XSS)",
        "ssrf": "🛰️ Server-Side Request Forgery (SSRF)",
        "csrf": "🎭 Cross-Site Request Forgery (CSRF)",
        "nuclei": "🧬 Nuclei Template Matches",
        "git": "📁 Exposed VCS / Sensitive Files",
        "bucket": "🪣 Cloud Storage Buckets",
        "cms": "📰 CMS Fingerprint",
        "waf": "🧱 Web Application Firewall",
        "cors": "🔀 CORS Misconfiguration",
        "dnsenum": "🌍 DNS Records",
        "whois": "📇 WHOIS",
        "wayback": "🕰️ Archived URLs",
        "favicon": "🎯 Favicon Fingerprint",
        "openredirect": "↪️ Open Redirect",
        "lfi": "📂 Local File Inclusion",
        "cmdinjection": "⌨️ Command Injection",
        "crlf": "↩️ CRLF Injection",
        "hostheader": "🏠 Host Header Injection",
        "apidiscover": "🔌 API / Schema Discovery",
        "paramminer": "🔎 Hidden Parameters",
        "ssltls": "🔐 SSL / TLS Analysis",
        "cookies": "🍪 Cookie Security",
        "clickjacking": "🖱️ Clickjacking",
        "jwt": "🔑 JWT Analysis",
        "smuggling": "📦 HTTP Request Smuggling",
        "secrets": "🤫 Exposed Secrets",
    }

    def _render_generic_section(self, w, module_name: str, rows: list) -> None:
        """Render an arbitrary module's results as a Markdown table.

        Columns are inferred from the union of result keys (scalar values
        only); list/dict values are summarised compactly.
        """
        title = self._GENERIC_TITLES.get(module_name, f"🧩 {module_name}")
        w(f"## {title}\n")

        # Collect a stable, readable set of columns across all rows.
        cols: list[str] = []
        for row in rows:
            if not isinstance(row, dict):
                continue
            for k in row.keys():
                if k not in cols:
                    cols.append(k)
        # Keep the table readable.
        cols = cols[:8]

        if not cols:
            for row in rows:
                w(f"- {row}")
            w("")
            return

        w("| " + " | ".join(cols) + " |")
        w("|" + "|".join(["---"] * len(cols)) + "|")
        for row in rows[:200]:
            cells = []
            for c in cols:
                val = row.get(c, "") if isinstance(row, dict) else ""
                if isinstance(val, (list, tuple)):
                    val = f"{len(val)} item(s)" if val else "—"
                elif isinstance(val, dict):
                    val = f"{len(val)} field(s)" if val else "—"
                elif val is None or val == "":
                    val = "—"
                else:
                    val = str(val).replace("|", "\\|").replace("\n", " ")
                    if len(val) > 80:
                        val = val[:77] + "..."
                cells.append(val)
            w("| " + " | ".join(cells) + " |")
        if len(rows) > 200:
            w(f"\n_...and {len(rows) - 200} more_")
        w("")

    def _extract_results(self, report: ScanReport, module_name: str) -> list:
        """Extract result dicts from a module."""
        mod = self._module_map(report).get(module_name)
        if not mod or not mod.results:
            return []
        out = []
        for r in mod.results:
            if hasattr(r, "model_dump"):
                out.append(r.model_dump())
            elif isinstance(r, dict):
                out.append(r)
            else:
                out.append(r)
        return out

    def generate(self, report: ScanReport, output_dir: str) -> str:
        """Render the Markdown report and write it to *output_dir*.

        Args:
            report: The completed ScanReport instance.
            output_dir: Directory to write the Markdown file into.

        Returns:
            Absolute path to the generated Markdown file.
        """
        os.makedirs(output_dir, exist_ok=True)

        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"reconx_{report.target.domain}_{timestamp}.md"
        filepath = os.path.join(output_dir, filename)

        lines: list[str] = []
        w = lines.append  # shorthand

        total_findings = sum(m.result_count for m in report.module_results)
        duration = f"{report.duration:.2f}s" if report.duration else "N/A"

        # ── Title ──────────────────────────────────────────────────────
        w(f"# 🔍 ReconX Scan Report — `{report.target.domain}`\n")
        w(f"> **Scan ID:** `{report.scan_id}`  ")
        w(f"> **Date:** {report.start_time.strftime('%Y-%m-%d %H:%M:%S') if report.start_time else 'N/A'}  ")
        w(f"> **Duration:** {duration}  ")
        w(f"> **Modules:** {len(report.module_results)} | **Findings:** {total_findings}\n")
        w("---\n")

        # ── Executive Summary ──────────────────────────────────────────
        w("## 📊 Executive Summary\n")
        w("| Module | Status | Findings | Time (s) |")
        w("|--------|--------|----------|----------|")
        for mod in report.module_results:
            name = mod.module_name
            status = "✅ Pass" if mod.success else "❌ Fail"
            time_str = f"{mod.execution_time:.2f}"
            w(f"| {name} | {status} | {mod.result_count} | {time_str} |")
        w(f"| **Total** | | **{total_findings}** | **{duration}** |\n")

        # ── Subdomains ─────────────────────────────────────────────────
        subdomains = self._extract_results(report, "subdomain")
        if subdomains:
            w("## 🌐 Subdomains\n")
            w("| Subdomain | IP | Source | Alive |")
            w("|-----------|-----|--------|-------|")
            for s in subdomains:
                alive = "✅" if s.get("is_alive") else "❌"
                w(f"| `{s['subdomain']}` | {s.get('ip') or '—'} | {s['source']} | {alive} |")
            w("")

        # ── Ports ──────────────────────────────────────────────────────
        ports = self._extract_results(report, "portscan")
        if ports:
            w("## 🔌 Open Ports\n")
            w("| Port | State | Service | Banner | Version |")
            w("|------|-------|---------|--------|---------|")
            for p in ports:
                banner = p.get("banner") or "—"
                if len(banner) > 60:
                    banner = banner[:57] + "..."
                w(
                    f"| {p['port']} | {p['state']} | {p['service']} "
                    f"| `{banner}` | {p.get('version') or '—'} |"
                )
            w("")

        # ── Technologies ───────────────────────────────────────────────
        techs = self._extract_results(report, "techfp")
        if techs:
            w("## 🛠️ Technologies\n")
            w("| Technology | Category | Version | Confidence |")
            w("|------------|----------|---------|------------|")
            for t in techs:
                conf = f"{int(t['confidence'] * 100)}%"
                w(
                    f"| **{t['name']}** | {t['category']} "
                    f"| {t.get('version') or '—'} | {conf} |"
                )
            w("")

        # ── Security Headers ───────────────────────────────────────────
        headers = self._extract_results(report, "headers")
        if headers:
            w("## 🛡️ Security Headers\n")
            for h in headers:
                grade = h.get("grade", "N/A")
                w(f"### Grade: **{grade}** — `{h['url']}`\n")
                if h.get("missing_security_headers"):
                    w("**Missing Headers:**")
                    for mh in h["missing_security_headers"]:
                        w(f"- ⚠️ `{mh}`")
                    w("")
                if h.get("info_leaks"):
                    w("**Information Leaks:**")
                    for il in h["info_leaks"]:
                        w(f"- 🚨 {il}")
                    w("")
                if h.get("recommendations"):
                    w("**Recommendations:**")
                    for rec in h["recommendations"]:
                        w(f"- 💡 {rec}")
                    w("")

        # ── Subdomain Takeover ─────────────────────────────────────────
        takeovers = self._extract_results(report, "subtakeover")
        if takeovers:
            w("## 🚨 Subdomain Takeover\n")
            for t in takeovers:
                icon = "🔴" if t.get("is_vulnerable") else "🟢"
                status = "**VULNERABLE**" if t.get("is_vulnerable") else "Safe"
                w(f"- {icon} `{t['subdomain']}` — {status}")
                if t.get("cname"):
                    w(f"  - CNAME: `{t['cname']}`")
                if t.get("provider"):
                    w(f"  - Provider: {t['provider']}")
                if t.get("evidence"):
                    w(f"  - Evidence: {t['evidence']}")
            w("")

        # ── Directory Brute-Force ──────────────────────────────────────
        dirbrute = self._extract_results(report, "dirbrute")
        if dirbrute:
            w("## 📂 Directory Brute-Force\n")
            w("| URL | Path | Status | Size | Redirect |")
            w("|-----|------|--------|------|----------|")
            for d in dirbrute:
                w(
                    f"| {d['url']} | `{d['path']}` | {d['status_code']} "
                    f"| {d['content_length']} | {d.get('redirect') or '—'} |"
                )
            w("")

        # ── JS Analysis ───────────────────────────────────────────────
        js_results = self._extract_results(report, "jsanalyzer")
        if js_results:
            w("## 📜 JavaScript Analysis\n")
            for js in js_results:
                w(f"### `{js['url']}`\n")
                if js.get("secrets"):
                    w("**🔑 Secrets:**")
                    for secret in js["secrets"]:
                        stype = secret.get("type", "SECRET") if isinstance(secret, dict) else "SECRET"
                        sval = secret.get("value", str(secret)) if isinstance(secret, dict) else str(secret)
                        w(f"- ⚠️ [{stype}] `{sval}`")
                    w("")
                if js.get("endpoints"):
                    w(f"**🔗 Endpoints ({len(js['endpoints'])}):**")
                    for ep in js["endpoints"][:15]:
                        w(f"- `{ep}`")
                    if len(js["endpoints"]) > 15:
                        w(f"- _...and {len(js['endpoints']) - 15} more_")
                    w("")

        # ── Generic sections for all other modules ─────────────────────
        _handled = {
            "subdomain", "portscan", "techfp", "headers",
            "subtakeover", "dirbrute", "jsanalyzer",
        }
        for mod in report.module_results:
            if mod.module_name in _handled:
                continue
            rows = self._extract_results(report, mod.module_name)
            if not rows:
                continue
            self._render_generic_section(w, mod.module_name, rows)

        # ── Errors ─────────────────────────────────────────────────────
        errors = [
            (mod.module_name, mod.error)
            for mod in report.module_results
            if not mod.success and mod.error
        ]
        if errors:
            w("## ⚠️ Module Errors\n")
            for name, err in errors:
                w(f"- **{name}:** {err}")
            w("")

        # ── Footer ─────────────────────────────────────────────────────
        w("---\n")
        w(
            f"*Generated by [ReconX](https://github.com/yourusername/reconx) v1.0.0 "
            f"on {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}*\n"
        )
        w("*This report is for authorized security testing purposes only.*\n")

        with open(filepath, "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines))

        return str(Path(filepath).resolve())
