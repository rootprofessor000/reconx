"""
HTML Reporter — Generates a self-contained, dark-themed HTML report.

Uses Jinja2 with an inline template string so no external template files
are required.
"""

import base64
import os
from datetime import datetime
from pathlib import Path

from jinja2 import Environment

from reconx.core.models import ScanReport

# ---------------------------------------------------------------------------
# Inline Jinja2 HTML template
# ---------------------------------------------------------------------------

_HTML_TEMPLATE = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>ReconX Report — {{ target_domain }}</title>
<style>
/* ── Reset & Base ──────────────────────────────────────────────────────── */
*, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }
:root {
  --bg:       #0a0a0f;
  --card:     #1a1a2e;
  --accent:   #16213e;
  --border:   #2a2a4a;
  --cyan:     #00e5ff;
  --green:    #00e676;
  --orange:   #ff9100;
  --red:      #ff1744;
  --yellow:   #ffd600;
  --text:     #e0e0e0;
  --text-dim: #8888aa;
  --radius:   10px;
}
body {
  font-family: 'Segoe UI', 'Inter', system-ui, -apple-system, sans-serif;
  background: var(--bg);
  color: var(--text);
  line-height: 1.6;
  min-height: 100vh;
}
a { color: var(--cyan); text-decoration: none; }
a:hover { text-decoration: underline; }

/* ── Header ────────────────────────────────────────────────────────────── */
.header {
  background: linear-gradient(135deg, #0f0c29, #302b63, #24243e);
  padding: 2.5rem 2rem;
  text-align: center;
  border-bottom: 2px solid var(--border);
}
.header h1 {
  font-size: 2.8rem;
  background: linear-gradient(90deg, var(--cyan), var(--green));
  -webkit-background-clip: text;
  -webkit-text-fill-color: transparent;
  background-clip: text;
  margin-bottom: .3rem;
}
.header p { color: var(--text-dim); font-size: 1.05rem; }
.target-badge {
  display: inline-block;
  margin-top: .8rem;
  padding: .35rem 1.2rem;
  background: rgba(0,229,255,.12);
  border: 1px solid var(--cyan);
  border-radius: 20px;
  font-weight: 600;
  font-size: 1.1rem;
  color: var(--cyan);
}

/* ── Container ─────────────────────────────────────────────────────────── */
.container { max-width: 1280px; margin: 0 auto; padding: 2rem 1.5rem; }

/* ── Summary Cards ─────────────────────────────────────────────────────── */
.summary-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
  gap: 1.2rem;
  margin-bottom: 2.5rem;
}
.card {
  background: var(--card);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  padding: 1.5rem;
  text-align: center;
  transition: transform .2s, box-shadow .2s;
}
.card:hover {
  transform: translateY(-3px);
  box-shadow: 0 8px 24px rgba(0,229,255,.08);
}
.card .label { color: var(--text-dim); font-size: .85rem; text-transform: uppercase; letter-spacing: .08em; }
.card .value { font-size: 2rem; font-weight: 700; margin-top: .4rem; }
.card .value.cyan   { color: var(--cyan); }
.card .value.green  { color: var(--green); }
.card .value.orange { color: var(--orange); }
.card .value.red    { color: var(--red); }

/* ── Sections ──────────────────────────────────────────────────────────── */
.section {
  background: var(--card);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  margin-bottom: 1.5rem;
  overflow: hidden;
}
.section-header {
  display: flex;
  justify-content: space-between;
  align-items: center;
  padding: 1rem 1.5rem;
  cursor: pointer;
  user-select: none;
  background: var(--accent);
  transition: background .2s;
}
.section-header:hover { background: #1c2e4a; }
.section-header h2 { font-size: 1.15rem; font-weight: 600; display: flex; align-items: center; gap: .5rem; }
.section-header .toggle {
  font-size: 1.3rem;
  transition: transform .3s;
  color: var(--text-dim);
}
.section-header.collapsed .toggle { transform: rotate(-90deg); }
.section-body {
  padding: 1.2rem 1.5rem;
  max-height: 5000px;
  overflow: hidden;
  transition: max-height .4s ease, padding .4s ease;
}
.section-body.hidden {
  max-height: 0;
  padding-top: 0;
  padding-bottom: 0;
}

/* ── Tables ─────────────────────────────────────────────────────────────── */
.data-table { width: 100%; border-collapse: collapse; font-size: .92rem; }
.data-table th {
  background: var(--accent);
  padding: .7rem .8rem;
  text-align: left;
  font-weight: 600;
  color: var(--cyan);
  border-bottom: 2px solid var(--border);
  white-space: nowrap;
}
.data-table td {
  padding: .6rem .8rem;
  border-bottom: 1px solid var(--border);
  vertical-align: top;
  word-break: break-word;
}
.data-table tr:nth-child(even) td { background: rgba(255,255,255,.02); }
.data-table tr:hover td { background: rgba(0,229,255,.04); }

/* ── Badges ─────────────────────────────────────────────────────────────── */
.badge {
  display: inline-block;
  padding: .15rem .6rem;
  border-radius: 4px;
  font-size: .78rem;
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: .04em;
}
.badge-open      { background: rgba(0,230,118,.15); color: var(--green); border: 1px solid var(--green); }
.badge-closed    { background: rgba(136,136,170,.1); color: var(--text-dim); border: 1px solid var(--text-dim); }
.badge-alive     { background: rgba(0,230,118,.15); color: var(--green); border: 1px solid var(--green); }
.badge-dead      { background: rgba(136,136,170,.1); color: var(--text-dim); border: 1px solid var(--text-dim); }
.badge-vuln      { background: rgba(255,23,68,.15); color: var(--red); border: 1px solid var(--red); }
.badge-safe      { background: rgba(0,230,118,.15); color: var(--green); border: 1px solid var(--green); }
.badge-warning   { background: rgba(255,145,0,.15); color: var(--orange); border: 1px solid var(--orange); }
.badge-info      { background: rgba(0,229,255,.12); color: var(--cyan); border: 1px solid var(--cyan); }

/* ── Grade ──────────────────────────────────────────────────────────────── */
.grade {
  display: inline-block;
  width: 44px;
  height: 44px;
  line-height: 44px;
  text-align: center;
  border-radius: 8px;
  font-weight: 800;
  font-size: 1.3rem;
}
.grade-a  { background: rgba(0,230,118,.2); color: var(--green); border: 2px solid var(--green); }
.grade-b  { background: rgba(0,229,255,.15); color: var(--cyan); border: 2px solid var(--cyan); }
.grade-c  { background: rgba(255,214,0,.15); color: var(--yellow); border: 2px solid var(--yellow); }
.grade-d  { background: rgba(255,145,0,.15); color: var(--orange); border: 2px solid var(--orange); }
.grade-f  { background: rgba(255,23,68,.15); color: var(--red); border: 2px solid var(--red); }

/* ── Alert ──────────────────────────────────────────────────────────────── */
.alert {
  display: flex;
  align-items: flex-start;
  gap: .8rem;
  padding: .9rem 1.2rem;
  border-radius: var(--radius);
  margin-bottom: .8rem;
  font-size: .92rem;
}
.alert-danger  { background: rgba(255,23,68,.1); border-left: 4px solid var(--red); }
.alert-warning { background: rgba(255,145,0,.1); border-left: 4px solid var(--orange); }
.alert-info    { background: rgba(0,229,255,.08); border-left: 4px solid var(--cyan); }

/* ── Screenshot thumbnails ─────────────────────────────────────────────── */
.screenshots-grid {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(280px, 1fr));
  gap: 1rem;
}
.screenshot-card {
  background: var(--accent);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  overflow: hidden;
  transition: transform .2s;
}
.screenshot-card:hover { transform: scale(1.02); }
.screenshot-card img { width: 100%; height: 180px; object-fit: cover; }
.screenshot-card .caption { padding: .6rem .8rem; font-size: .85rem; color: var(--text-dim); }
.screenshot-card .caption strong { color: var(--text); }

/* ── Secret/endpoint items ─────────────────────────────────────────────── */
.secret-item {
  background: rgba(255,23,68,.08);
  border: 1px solid rgba(255,23,68,.25);
  border-radius: 6px;
  padding: .6rem .9rem;
  margin-bottom: .5rem;
  font-family: 'Fira Code', 'Consolas', monospace;
  font-size: .85rem;
  word-break: break-all;
}
.endpoint-item {
  padding: .3rem 0;
  font-family: 'Fira Code', 'Consolas', monospace;
  font-size: .85rem;
  color: var(--cyan);
}

/* ── Footer ─────────────────────────────────────────────────────────────── */
.footer {
  text-align: center;
  padding: 2rem;
  color: var(--text-dim);
  font-size: .82rem;
  border-top: 1px solid var(--border);
  margin-top: 2rem;
}

/* ── Print ──────────────────────────────────────────────────────────────── */
@media print {
  body { background: #fff; color: #111; }
  .section-body.hidden { max-height: none; padding: 1rem 1.5rem; }
  .card { border: 1px solid #ccc; }
  .header { background: #f5f5f5; }
}
</style>
</head>
<body>

<!-- Header -->
<div class="header">
  <h1>🔍 ReconX</h1>
  <p>Modular Recon Automation Framework</p>
  <div class="target-badge">{{ target_domain }}</div>
</div>

<div class="container">

<!-- ── Executive Summary ────────────────────────────────────────────── -->
<div class="summary-grid">
  <div class="card">
    <div class="label">Total Findings</div>
    <div class="value cyan">{{ total_findings }}</div>
  </div>
  <div class="card">
    <div class="label">Modules Run</div>
    <div class="value green">{{ modules_run }}</div>
  </div>
  <div class="card">
    <div class="label">Scan Duration</div>
    <div class="value orange">{{ duration }}s</div>
  </div>
  <div class="card">
    <div class="label">Overall Grade</div>
    <div class="value {% if overall_grade.startswith('A') %}green{% elif overall_grade == 'B' %}cyan{% elif overall_grade == 'C' %}orange{% else %}red{% endif %}">{{ overall_grade }}</div>
  </div>
  <div class="card">
    <div class="label">Scan ID</div>
    <div class="value" style="font-size:1rem; word-break:break-all;">{{ scan_id[:12] }}</div>
  </div>
  <div class="card">
    <div class="label">Date</div>
    <div class="value" style="font-size:1rem;">{{ scan_date }}</div>
  </div>
</div>

<!-- ── Subdomains ───────────────────────────────────────────────────── -->
{% if subdomains %}
<div class="section">
  <div class="section-header" onclick="toggleSection(this)">
    <h2>🌐 Subdomains ({{ subdomains|length }})</h2>
    <span class="toggle">▼</span>
  </div>
  <div class="section-body">
    <table class="data-table">
      <thead><tr><th>Subdomain</th><th>IP</th><th>Source</th><th>Status</th></tr></thead>
      <tbody>
      {% for s in subdomains %}
        <tr>
          <td>{{ s.subdomain }}</td>
          <td>{{ s.ip or '—' }}</td>
          <td>{{ s.source }}</td>
          <td><span class="badge {% if s.is_alive %}badge-alive{% else %}badge-dead{% endif %}">{% if s.is_alive %}ALIVE{% else %}DEAD{% endif %}</span></td>
        </tr>
      {% endfor %}
      </tbody>
    </table>
  </div>
</div>
{% endif %}

<!-- ── Ports ────────────────────────────────────────────────────────── -->
{% if ports %}
<div class="section">
  <div class="section-header" onclick="toggleSection(this)">
    <h2>🔌 Open Ports ({{ ports|length }})</h2>
    <span class="toggle">▼</span>
  </div>
  <div class="section-body">
    <table class="data-table">
      <thead><tr><th>Port</th><th>State</th><th>Service</th><th>Banner</th><th>Version</th></tr></thead>
      <tbody>
      {% for p in ports %}
        <tr>
          <td><strong>{{ p.port }}</strong></td>
          <td><span class="badge {% if p.state == 'open' %}badge-open{% else %}badge-closed{% endif %}">{{ p.state|upper }}</span></td>
          <td>{{ p.service }}</td>
          <td style="font-family:monospace;font-size:.82rem;">{{ p.banner or '—' }}</td>
          <td>{{ p.version or '—' }}</td>
        </tr>
      {% endfor %}
      </tbody>
    </table>
  </div>
</div>
{% endif %}

<!-- ── Technologies ─────────────────────────────────────────────────── -->
{% if techs %}
<div class="section">
  <div class="section-header" onclick="toggleSection(this)">
    <h2>🛠️ Technologies ({{ techs|length }})</h2>
    <span class="toggle">▼</span>
  </div>
  <div class="section-body">
    <table class="data-table">
      <thead><tr><th>Technology</th><th>Category</th><th>Version</th><th>Confidence</th><th>Evidence</th></tr></thead>
      <tbody>
      {% for t in techs %}
        <tr>
          <td><strong>{{ t.name }}</strong></td>
          <td>{{ t.category }}</td>
          <td>{{ t.version or '—' }}</td>
          <td>
            <span class="badge {% if t.confidence >= 0.8 %}badge-open{% elif t.confidence >= 0.5 %}badge-warning{% else %}badge-info{% endif %}">
              {{ (t.confidence * 100)|int }}%
            </span>
          </td>
          <td style="font-size:.82rem;">{{ t.evidence }}</td>
        </tr>
      {% endfor %}
      </tbody>
    </table>
  </div>
</div>
{% endif %}

<!-- ── Security Headers ─────────────────────────────────────────────── -->
{% if headers_results %}
<div class="section">
  <div class="section-header" onclick="toggleSection(this)">
    <h2>🛡️ Security Headers ({{ headers_results|length }})</h2>
    <span class="toggle">▼</span>
  </div>
  <div class="section-body">
    {% for h in headers_results %}
    <div style="margin-bottom:1.5rem;">
      <div style="display:flex;align-items:center;gap:1rem;margin-bottom:.8rem;">
        <span class="grade grade-{{ h.grade[0]|lower }}">{{ h.grade }}</span>
        <strong>{{ h.url }}</strong>
      </div>
      {% if h.missing_security_headers %}
      <div class="alert alert-warning">
        <span>⚠️</span>
        <div><strong>Missing Headers:</strong> {{ h.missing_security_headers|join(', ') }}</div>
      </div>
      {% endif %}
      {% if h.info_leaks %}
      <div class="alert alert-danger">
        <span>🚨</span>
        <div><strong>Information Leaks:</strong> {{ h.info_leaks|join(', ') }}</div>
      </div>
      {% endif %}
      {% if h.recommendations %}
      <div class="alert alert-info">
        <span>💡</span>
        <div>
          <strong>Recommendations:</strong>
          <ul style="margin-top:.3rem;padding-left:1.2rem;">
          {% for rec in h.recommendations %}
            <li>{{ rec }}</li>
          {% endfor %}
          </ul>
        </div>
      </div>
      {% endif %}
    </div>
    {% endfor %}
  </div>
</div>
{% endif %}

<!-- ── Subdomain Takeover ───────────────────────────────────────────── -->
{% if takeovers %}
<div class="section">
  <div class="section-header" onclick="toggleSection(this)">
    <h2>🚨 Subdomain Takeover ({{ takeovers|length }})</h2>
    <span class="toggle">▼</span>
  </div>
  <div class="section-body">
    {% for t in takeovers %}
    <div class="alert {% if t.is_vulnerable %}alert-danger{% else %}alert-info{% endif %}">
      <span>{% if t.is_vulnerable %}🔴{% else %}✅{% endif %}</span>
      <div>
        <strong>{{ t.subdomain }}</strong>
        {% if t.cname %} → CNAME: <code>{{ t.cname }}</code>{% endif %}
        {% if t.provider %} ({{ t.provider }}){% endif %}
        <br>
        <span class="badge {% if t.is_vulnerable %}badge-vuln{% else %}badge-safe{% endif %}">
          {% if t.is_vulnerable %}VULNERABLE{% else %}SAFE{% endif %}
        </span>
        <span class="badge badge-info">{{ t.confidence }}</span>
        {% if t.evidence %}<br><span style="font-size:.85rem;color:var(--text-dim);">{{ t.evidence }}</span>{% endif %}
      </div>
    </div>
    {% endfor %}
  </div>
</div>
{% endif %}

<!-- ── Screenshots ──────────────────────────────────────────────────── -->
{% if screenshots %}
<div class="section">
  <div class="section-header" onclick="toggleSection(this)">
    <h2>📸 Screenshots ({{ screenshots|length }})</h2>
    <span class="toggle">▼</span>
  </div>
  <div class="section-body">
    <div class="screenshots-grid">
    {% for s in screenshots %}
      <div class="screenshot-card">
        {% if s.b64 %}
          <img src="data:image/png;base64,{{ s.b64 }}" alt="Screenshot of {{ s.url }}">
        {% else %}
          <div style="height:180px;display:flex;align-items:center;justify-content:center;background:var(--accent);color:var(--text-dim);">No image available</div>
        {% endif %}
        <div class="caption">
          <strong>{{ s.url }}</strong><br>
          Status: {{ s.status_code }} {% if s.title %}| {{ s.title }}{% endif %}
        </div>
      </div>
    {% endfor %}
    </div>
  </div>
</div>
{% endif %}

<!-- ── Directory Brute ──────────────────────────────────────────────── -->
{% if dirbrute %}
<div class="section">
  <div class="section-header" onclick="toggleSection(this)">
    <h2>📂 Directory Brute-Force ({{ dirbrute|length }})</h2>
    <span class="toggle">▼</span>
  </div>
  <div class="section-body">
    <table class="data-table">
      <thead><tr><th>URL</th><th>Path</th><th>Status</th><th>Size</th><th>Redirect</th></tr></thead>
      <tbody>
      {% for d in dirbrute %}
        <tr>
          <td>{{ d.url }}</td>
          <td><code>{{ d.path }}</code></td>
          <td><span class="badge {% if d.status_code < 300 %}badge-open{% elif d.status_code < 400 %}badge-warning{% else %}badge-closed{% endif %}">{{ d.status_code }}</span></td>
          <td>{{ d.content_length }}</td>
          <td>{{ d.redirect or '—' }}</td>
        </tr>
      {% endfor %}
      </tbody>
    </table>
  </div>
</div>
{% endif %}

<!-- ── JS Analysis ──────────────────────────────────────────────────── -->
{% if js_results %}
<div class="section">
  <div class="section-header" onclick="toggleSection(this)">
    <h2>📜 JavaScript Analysis ({{ js_results|length }} files)</h2>
    <span class="toggle">▼</span>
  </div>
  <div class="section-body">
    {% for js in js_results %}
    <div style="margin-bottom:1.5rem;">
      <h3 style="font-size:1rem;margin-bottom:.6rem;color:var(--cyan);">{{ js.url }}</h3>
      {% if js.secrets %}
      <h4 style="font-size:.9rem;color:var(--red);margin-bottom:.4rem;">🔑 Secrets Found ({{ js.secrets|length }})</h4>
      {% for secret in js.secrets %}
        <div class="secret-item">
          <span class="badge badge-vuln" style="margin-right:.5rem;">{{ secret.get('type', 'SECRET') }}</span>
          {{ secret.get('value', secret) }}
        </div>
      {% endfor %}
      {% endif %}
      {% if js.endpoints %}
      <h4 style="font-size:.9rem;color:var(--cyan);margin:.8rem 0 .4rem;">🔗 Endpoints ({{ js.endpoints|length }})</h4>
      {% for ep in js.endpoints[:20] %}
        <div class="endpoint-item">{{ ep }}</div>
      {% endfor %}
      {% if js.endpoints|length > 20 %}
        <div style="color:var(--text-dim);font-size:.85rem;">... and {{ js.endpoints|length - 20 }} more</div>
      {% endif %}
      {% endif %}
    </div>
    {% endfor %}
  </div>
</div>
{% endif %}

<!-- ── Other Modules (generic) ──────────────────────────────────────── -->
{% for gm in generic_modules %}
<div class="section">
  <div class="section-header" onclick="toggleSection(this)">
    <h2>{{ gm.title }} ({{ gm.rows|length }})</h2>
    <span class="toggle">▼</span>
  </div>
  <div class="section-body">
    <table>
      <thead><tr>{% for c in gm.columns %}<th>{{ c }}</th>{% endfor %}</tr></thead>
      <tbody>
      {% for row in gm.rows %}
        <tr>{% for cell in row %}<td>{{ cell }}</td>{% endfor %}</tr>
      {% endfor %}
      </tbody>
    </table>
  </div>
</div>
{% endfor %}

<!-- ── Module Errors ────────────────────────────────────────────────── -->
{% if errors %}
<div class="section">
  <div class="section-header" onclick="toggleSection(this)">
    <h2>⚠️ Module Errors ({{ errors|length }})</h2>
    <span class="toggle">▼</span>
  </div>
  <div class="section-body">
    {% for e in errors %}
    <div class="alert alert-danger">
      <span>❌</span>
      <div><strong>{{ e.module }}:</strong> {{ e.error }}</div>
    </div>
    {% endfor %}
  </div>
</div>
{% endif %}

</div><!-- /.container -->

<!-- Footer -->
<div class="footer">
  Generated by <strong>ReconX v1.0.0</strong> on {{ generated_at }}<br>
  This report is for authorized security testing purposes only.
</div>

<script>
function toggleSection(header) {
  const body = header.nextElementSibling;
  body.classList.toggle('hidden');
  header.classList.toggle('collapsed');
}
</script>
</body>
</html>"""


class HTMLReporter:
    """Generate a self-contained, dark-themed HTML report from a ScanReport."""

    def _encode_screenshot(self, filepath: str) -> str:
        """Read a screenshot file and return its base64-encoded content."""
        try:
            with open(filepath, "rb") as fh:
                return base64.b64encode(fh.read()).decode("ascii")
        except (OSError, IOError):
            return ""

    @staticmethod
    def _module_map(report: ScanReport) -> dict:
        """Index ``report.module_results`` (a list) by module name."""
        return {m.module_name: m for m in report.module_results}

    #: Friendly section titles for modules rendered generically.
    _GENERIC_TITLES = {
        "sqli": "💉 SQL Injection", "xss": "🔣 Cross-Site Scripting",
        "ssrf": "🛰️ SSRF", "csrf": "🎭 CSRF", "nuclei": "🧬 Nuclei Matches",
        "git": "📁 Exposed VCS / Sensitive Files", "bucket": "🪣 Cloud Storage Buckets",
        "cms": "📰 CMS Fingerprint", "waf": "🧱 Web Application Firewall",
        "cors": "🔀 CORS Misconfiguration", "dnsenum": "🌍 DNS Records",
        "whois": "📇 WHOIS", "wayback": "🕰️ Archived URLs", "favicon": "🎯 Favicon",
        "openredirect": "↪️ Open Redirect", "lfi": "📂 Local File Inclusion",
        "cmdinjection": "⌨️ Command Injection", "crlf": "↩️ CRLF Injection",
        "hostheader": "🏠 Host Header Injection", "apidiscover": "🔌 API / Schema Discovery",
        "paramminer": "🔎 Hidden Parameters", "ssltls": "🔐 SSL / TLS",
        "cookies": "🍪 Cookie Security", "clickjacking": "🖱️ Clickjacking",
        "jwt": "🔑 JWT Analysis", "smuggling": "📦 Request Smuggling",
        "secrets": "🤫 Exposed Secrets",
    }

    def _build_generic_section(self, module_name: str, rows_raw: list) -> dict:
        """Turn a module's results into a {title, columns, rows} table spec."""
        title = self._GENERIC_TITLES.get(module_name, f"🧩 {module_name}")
        cols: list = []
        for row in rows_raw:
            if isinstance(row, dict):
                for k in row.keys():
                    if k not in cols:
                        cols.append(k)
        cols = cols[:8]
        rows = []
        for row in rows_raw[:200]:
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
                    val = str(val)
                    if len(val) > 120:
                        val = val[:117] + "..."
                cells.append(val)
            rows.append(cells)
        return {"title": title, "name": module_name, "columns": cols, "rows": rows}

    def _compute_overall_grade(self, report: ScanReport) -> str:
        """Derive an overall security grade from header results."""
        headers_module = self._module_map(report).get("headers")
        if not headers_module or not headers_module.results:
            return "N/A"
        grades = []
        for r in headers_module.results:
            g = getattr(r, "grade", None)
            if isinstance(r, dict):
                g = r.get("grade")
            if g:
                grades.append(g)
        if not grades:
            return "N/A"
        # Simple average: A+=0, A=1, B=2, C=3, D=4, F=5
        grade_map = {"A+": 0, "A": 1, "B": 2, "C": 3, "D": 4, "F": 5}
        reverse_map = {0: "A+", 1: "A", 2: "B", 3: "C", 4: "D", 5: "F"}
        values = [grade_map.get(g.upper(), 5) for g in grades]
        avg = sum(values) / len(values)
        closest = min(reverse_map.keys(), key=lambda k: abs(k - avg))
        return reverse_map[closest]

    def _extract_results(self, report: ScanReport, module_name: str) -> list:
        """Extract result dicts from a module, handling both objects and dicts."""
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
        """Render the HTML report and write it to *output_dir*.

        Args:
            report: The completed ScanReport instance.
            output_dir: Directory to write the HTML file into.

        Returns:
            Absolute path to the generated HTML file.
        """
        os.makedirs(output_dir, exist_ok=True)

        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"reconx_{report.target.domain}_{timestamp}.html"
        filepath = os.path.join(output_dir, filename)

        # Prepare screenshot data with embedded base64
        screenshots = self._extract_results(report, "screenshot")
        for s in screenshots:
            fp = s.get("filepath", "")
            s["b64"] = self._encode_screenshot(fp) if fp else ""

        # Collect module errors
        errors = []
        for mod in report.module_results:
            if not mod.success and mod.error:
                errors.append({"module": mod.module_name, "error": mod.error})

        total_findings = sum(m.result_count for m in report.module_results)

        # Build generic table sections for any module without a bespoke section.
        explicit = {
            "subdomain", "portscan", "techfp", "headers",
            "subtakeover", "screenshot", "dirbrute", "jsanalyzer",
        }
        generic_modules = []
        for mod in report.module_results:
            if mod.module_name in explicit:
                continue
            rows_raw = self._extract_results(report, mod.module_name)
            if not rows_raw:
                continue
            generic_modules.append(
                self._build_generic_section(mod.module_name, rows_raw)
            )

        context = {
            "target_domain": report.target.domain,
            "scan_id": report.scan_id,
            "scan_date": (
                report.start_time.strftime("%Y-%m-%d %H:%M:%S")
                if report.start_time
                else "N/A"
            ),
            "total_findings": total_findings,
            "modules_run": len(report.module_results),
            "duration": f"{report.duration:.2f}" if report.duration else "N/A",
            "overall_grade": self._compute_overall_grade(report),
            "subdomains": self._extract_results(report, "subdomain"),
            "ports": self._extract_results(report, "portscan"),
            "techs": self._extract_results(report, "techfp"),
            "headers_results": self._extract_results(report, "headers"),
            "takeovers": self._extract_results(report, "subtakeover"),
            "screenshots": screenshots,
            "dirbrute": self._extract_results(report, "dirbrute"),
            "js_results": self._extract_results(report, "jsanalyzer"),
            "errors": errors,
            "generic_modules": generic_modules,
            "generated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S UTC"),
        }

        env = Environment(autoescape=True)
        template = env.from_string(_HTML_TEMPLATE)
        html = template.render(**context)

        with open(filepath, "w", encoding="utf-8") as fh:
            fh.write(html)

        return str(Path(filepath).resolve())
