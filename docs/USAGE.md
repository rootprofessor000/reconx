# 📖 ReconX — Usage Guide

Comprehensive guide to using ReconX for authorized security reconnaissance.

---

## Table of Contents

1. [Installation](#installation)
2. [Quick Start](#quick-start)
3. [The `scan` Command](#the-scan-command)
4. [Running Specific Modules](#running-specific-modules)
5. [Using Custom Config Files](#using-custom-config-files)
6. [Output Formats](#output-formats)
7. [Scan History](#scan-history)
8. [Comparing Scans](#comparing-scans)
9. [Listing Modules](#listing-modules)
10. [Advanced Usage](#advanced-usage)
11. [Environment Variables](#environment-variables)
12. [Troubleshooting](#troubleshooting)

---

## Installation

### From PyPI (recommended)

```bash
pip install reconx
```

### From Source

```bash
git clone https://github.com/yourusername/reconx.git
cd reconx
pip install -e '.[dev]'
```

### With Screenshot Support

Screenshots require [Playwright](https://playwright.dev/python/):

```bash
pip install reconx[screenshots]
playwright install chromium
```

---

## Quick Start

Run a full scan against a target (requires authorization):

```bash
reconx scan example.com
```

This will:
1. Run **all 8 modules** (subdomain, portscan, techfp, headers, subtakeover, dirbrute, jsanalyzer, screenshot*)
2. Generate reports in JSON, HTML, and Markdown
3. Save results to the local database
4. Print a summary table to the terminal

> \* Screenshot module is disabled by default; enable it in your config YAML.

---

## The `scan` Command

### Syntax

```bash
reconx scan TARGET [OPTIONS]
```

### Options

| Flag | Short | Default | Description |
|------|-------|---------|-------------|
| `--modules` | `-m` | `all` | Comma-separated list of modules to run |
| `--config` | `-c` | — | Path to a YAML configuration file |
| `--output` | `-o` | `all` | Report format: `json`, `html`, `md`, or `all` |
| `--out-dir` | `-d` | `./results` | Directory for generated reports |
| `--threads` | `-t` | `50` | Maximum concurrent tasks |
| `--timeout` | | `10` | Timeout per request (seconds) |
| `--ports` | `-p` | — | Custom ports (e.g. `80,443,8000-8100`) |
| `--rate-limit` | | `0` | Delay between requests (seconds) |
| `--no-db` | | `false` | Skip saving to the local database |

### Examples

```bash
# Full scan with all defaults
reconx scan target.com

# Scan specific modules only
reconx scan target.com -m subdomain,portscan,headers

# Custom port range
reconx scan target.com -p 80,443,8000-9000

# HTML report only, saved to custom directory
reconx scan target.com -o html -d ./reports/target

# Use a configuration file
reconx scan target.com -c configs/aggressive.yaml

# Rate-limited scan (polite mode)
reconx scan target.com --rate-limit 1.0 --threads 10

# Skip database storage
reconx scan target.com --no-db
```

---

## Running Specific Modules

Use the `-m` flag with comma-separated module names:

```bash
# Only subdomain enumeration
reconx scan target.com -m subdomain

# Subdomain + port scan + headers
reconx scan target.com -m subdomain,portscan,headers

# Everything except screenshots
reconx scan target.com -m subdomain,portscan,techfp,headers,subtakeover,dirbrute,jsanalyzer
```

To see all available modules:

```bash
reconx modules-list
```

---

## Using Custom Config Files

Copy and modify the default config:

```bash
cp configs/default.yaml configs/my_engagement.yaml
# Edit configs/my_engagement.yaml
reconx scan target.com -c configs/my_engagement.yaml
```

Config files let you set per-module options like wordlists, port lists, and thresholds. See `configs/default.yaml` for all available settings.

> **Priority:** CLI flags override config file values.

---

## Output Formats

### JSON (`--output json`)
Machine-readable format with full scan metadata. Ideal for integration with other tools or CI/CD pipelines.

### HTML (`--output html`)
A self-contained, dark-themed HTML report with interactive collapsible sections, summary cards, and embedded screenshots. Great for presentations and client deliverables.

### Markdown (`--output md`)
GitHub-flavored Markdown with tables and badges. Perfect for pasting into bug bounty reports, GitHub issues, or Notion pages.

### All Formats (`--output all`)
Generates all three formats simultaneously (default).

---

## Scan History

View past scans for a domain:

```bash
reconx history example.com
```

This displays a table with scan IDs, dates, module counts, total findings, and duration.

---

## Comparing Scans

Compare two scans to identify new, removed, and unchanged findings:

```bash
reconx compare <scan_id_1> <scan_id_2>
```

This is useful for:
- Tracking remediation progress
- Identifying changes between periodic scans
- Validating that fixes have been applied

---

## Listing Modules

```bash
reconx modules-list
```

Outputs a table of all available modules with their names and descriptions.

---

## Advanced Usage

### Pipe-Friendly Output

Redirect JSON reports for processing:

```bash
reconx scan target.com -o json -d /tmp/scan
cat /tmp/scan/reconx_target.com_*.json | jq '.module_results.subdomain.results[].subdomain'
```

### Integrating with Other Tools

Feed subdomain results into other tools:

```bash
reconx scan target.com -m subdomain -o json -d /tmp
cat /tmp/reconx_target.com_*.json | jq -r '.module_results.subdomain.results[].subdomain' | httpx -silent
```

### Scheduled Scans (cron)

```bash
# Weekly scan every Sunday at 2 AM
0 2 * * 0 /usr/local/bin/reconx scan target.com -d /var/reconx/results/$(date +\%Y\%m\%d)
```

---

## Environment Variables

| Variable | Description |
|----------|-------------|
| `RECONX_CONFIG` | Default config file path |
| `RECONX_OUTPUT_DIR` | Default output directory |
| `RECONX_DB_PATH` | Database file path |
| `NO_COLOR` | Disable colored output |

---

## Troubleshooting

### "Module not found" error
Ensure you're using a valid module name. Run `reconx modules-list` to see all options.

### Scan hangs or times out
- Lower `--threads` to reduce concurrency
- Increase `--timeout` for slow targets
- Add `--rate-limit 0.5` for rate-limited servers

### Permission errors
ReconX writes reports to `./results` by default. Ensure the directory is writable or use `--out-dir` to specify another location.

### Screenshot module not working
Install the screenshots extra: `pip install reconx[screenshots]` and run `playwright install chromium`.

---

*For module-specific documentation, see [MODULES.md](MODULES.md).*
