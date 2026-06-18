"""
ReconX CLI — Professional command-line interface for the ReconX recon framework.

Uses Click for argument parsing and Rich for beautiful terminal output.
"""

import asyncio
import os
import sys
import time
from datetime import datetime
from typing import Optional

import click
from rich.console import Console
from rich.live import Live
from rich.panel import Panel
from rich.progress import (
    BarColumn,
    MofNCompleteColumn,
    Progress,
    SpinnerColumn,
    TextColumn,
    TimeElapsedColumn,
)
from rich.table import Table
from rich.text import Text

from reconx import __version__
from reconx.core.config import ScanConfig, get_default_config, load_config
from reconx.core.database import ReconDB
from reconx.core.logger import print_banner, setup_logger
from reconx.core.models import Target
from reconx.core.notifications import Notifier
from reconx.core.pipeline import ReconPipeline
from reconx.modules import MODULE_REGISTRY
from reconx.reporters.html_reporter import HTMLReporter
from reconx.reporters.json_reporter import JSONReporter
from reconx.reporters.markdown_reporter import MarkdownReporter

console = Console()

DISCLAIMER = (
    "[bold yellow]⚠  LEGAL DISCLAIMER[/bold yellow]\n"
    "ReconX is intended for [bold]authorized security testing only[/bold].\n"
    "Unauthorized access to computer systems is illegal. Always obtain\n"
    "explicit written permission before scanning any target. The developers\n"
    "assume no liability for misuse of this tool."
)


def _parse_ports(ports_str: Optional[str]) -> Optional[list[int]]:
    """Parse a ports string like '80,443,8000-8100' into a list of ints."""
    if not ports_str:
        return None
    ports: list[int] = []
    for part in ports_str.split(","):
        part = part.strip()
        if "-" in part:
            start, end = part.split("-", 1)
            ports.extend(range(int(start), int(end) + 1))
        else:
            ports.append(int(part))
    return sorted(set(ports))


def _validate_target(target: str) -> str:
    """Strip protocol prefixes and trailing slashes to normalize the domain."""
    target = target.strip()
    for prefix in ("https://", "http://"):
        if target.startswith(prefix):
            target = target[len(prefix):]
    target = target.rstrip("/")
    if not target or " " in target:
        raise click.BadParameter(f"Invalid target: '{target}'")
    return target


def _resolve_modules(modules_str: str) -> list[str]:
    """Resolve the --modules flag into a list of module names."""
    if modules_str.lower() == "all":
        return list(MODULE_REGISTRY.keys())
    names = [m.strip() for m in modules_str.split(",") if m.strip()]
    for name in names:
        if name not in MODULE_REGISTRY:
            available = ", ".join(MODULE_REGISTRY.keys())
            raise click.BadParameter(
                f"Unknown module '{name}'. Available: {available}"
            )
    return names


def _generate_reports(
    report, output_format: str, out_dir: str
) -> list[str]:
    """Generate reports in the requested formats and return file paths."""
    reporters = {
        "json": JSONReporter(),
        "html": HTMLReporter(),
        "md": MarkdownReporter(),
    }
    paths: list[str] = []
    if output_format == "all":
        for fmt, reporter in reporters.items():
            path = reporter.generate(report, out_dir)
            paths.append(path)
    else:
        reporter = reporters[output_format]
        path = reporter.generate(report, out_dir)
        paths.append(path)
    return paths


def _print_summary_table(report) -> None:
    """Print a Rich table summarizing scan findings."""
    table = Table(
        title="📊 Scan Summary",
        title_style="bold cyan",
        border_style="bright_blue",
        show_lines=True,
        padding=(0, 1),
    )
    table.add_column("Module", style="bold white", min_width=15)
    table.add_column("Status", justify="center", min_width=10)
    table.add_column("Findings", justify="right", min_width=10)
    table.add_column("Time (s)", justify="right", min_width=10)

    total_findings = 0
    for result in report.module_results:
        status = (
            Text("✅ PASS", style="bold green")
            if result.is_success
            else Text("❌ FAIL", style="bold red")
        )
        count = result.result_count
        total_findings += count
        elapsed = f"{result.duration_seconds:.2f}"
        table.add_row(result.module_name, status, str(count), elapsed)

    table.add_section()
    table.add_row(
        Text("TOTAL", style="bold white"),
        "",
        Text(str(total_findings), style="bold cyan"),
        Text(
            f"{report.duration_seconds:.2f}",
            style="bold cyan",
        ),
    )
    console.print()
    console.print(table)


def _print_config_panel(
    target: str,
    modules: list[str],
    threads: int,
    timeout: int,
    out_dir: str,
    output: str,
) -> None:
    """Print a Rich Panel showing scan configuration."""
    lines = [
        f"[bold cyan]Target:[/bold cyan]     {target}",
        f"[bold cyan]Modules:[/bold cyan]    {', '.join(modules)}",
        f"[bold cyan]Threads:[/bold cyan]    {threads}",
        f"[bold cyan]Timeout:[/bold cyan]    {timeout}s",
        f"[bold cyan]Output:[/bold cyan]     {output}",
        f"[bold cyan]Directory:[/bold cyan]  {out_dir}",
        f"[bold cyan]Started:[/bold cyan]    {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
    ]
    panel = Panel(
        "\n".join(lines),
        title="[bold white]🔍 Scan Configuration[/bold white]",
        border_style="bright_blue",
        padding=(1, 2),
    )
    console.print(panel)


async def _run_scan(
    target_str: str,
    module_names: list[str],
    config: ScanConfig,
    progress: Progress,
) -> object:
    """Execute the async scan pipeline with progress tracking."""
    pipeline = ReconPipeline(config)

    for name in module_names:
        module_cls = MODULE_REGISTRY[name]
        pipeline.register_module(module_cls(config))

    target = target_str

    # Create progress tasks for each module
    task_ids = {}
    for name in module_names:
        task_ids[name] = progress.add_task(
            f"[cyan]{name}[/cyan]", total=1
        )

    # Custom callback to update progress
    original_run = pipeline.run

    async def tracked_run(t):
        report = await original_run(t)
        for name in module_names:
            progress.update(task_ids[name], completed=1)
        return report

    pipeline.run = tracked_run
    report = await pipeline.run(target)
    return report


# ---------------------------------------------------------------------------
# CLI group
# ---------------------------------------------------------------------------


@click.group(invoke_without_command=True)
@click.version_option(version=__version__, prog_name="ReconX")
@click.pass_context
def main(ctx: click.Context) -> None:
    """🔍 ReconX — Modular Recon Automation Framework.

    Chain subdomain enumeration, port scanning, tech fingerprinting,
    vulnerability detection, and more into one powerful pipeline.
    """
    if ctx.invoked_subcommand is None:
        print_banner()
        click.echo(ctx.get_help())


# ---------------------------------------------------------------------------
# scan command
# ---------------------------------------------------------------------------


@main.command()
@click.argument("target")
@click.option(
    "--modules",
    "-m",
    default="all",
    help="Comma-separated modules to run (or 'all').",
)
@click.option(
    "--config",
    "-c",
    "config_path",
    type=click.Path(exists=True),
    default=None,
    help="Path to a YAML config file.",
)
@click.option(
    "--output",
    "-o",
    type=click.Choice(["json", "html", "md", "all"], case_sensitive=False),
    default="all",
    help="Report output format(s).",
)
@click.option(
    "--out-dir",
    "-d",
    default="./results",
    help="Directory for generated reports.",
)
@click.option(
    "--threads",
    "-t",
    type=int,
    default=50,
    help="Max concurrent tasks.",
)
@click.option(
    "--timeout",
    type=int,
    default=10,
    help="Timeout per request in seconds.",
)
@click.option(
    "--ports",
    "-p",
    default=None,
    help="Ports to scan (e.g. 80,443,8000-8100).",
)
@click.option(
    "--rate-limit",
    type=float,
    default=0,
    help="Delay between requests in seconds.",
)
@click.option(
    "--no-db",
    is_flag=True,
    default=False,
    help="Skip saving results to the database.",
)
@click.option(
    "--notify-slack",
    "notify_slack",
    default=None,
    help="Slack incoming-webhook URL to post a scan summary to.",
)
@click.option(
    "--notify-discord",
    "notify_discord",
    default=None,
    help="Discord webhook URL to post a scan summary to.",
)
@click.option(
    "--webhook",
    "webhook",
    default=None,
    help="Generic webhook URL to POST the full JSON summary to.",
)
def scan(
    target: str,
    modules: str,
    config_path: Optional[str],
    output: str,
    out_dir: str,
    threads: int,
    timeout: int,
    ports: Optional[str],
    rate_limit: float,
    no_db: bool,
    notify_slack: Optional[str],
    notify_discord: Optional[str],
    webhook: Optional[str],
) -> None:
    """Run a reconnaissance scan against TARGET.

    TARGET can be a domain (example.com) or URL (https://example.com).

    \b
    Examples:
      reconx scan example.com
      reconx scan example.com -m subdomain,portscan
      reconx scan example.com -c config.yaml -o html -d ./output
    """
    try:
        # Banner + disclaimer
        print_banner()
        console.print()
        console.print(Panel(DISCLAIMER, border_style="yellow", padding=(0, 2)))
        console.print()

        # Validate & normalize target
        target = _validate_target(target)

        # Resolve modules
        module_names = _resolve_modules(modules)

        # Build config
        if config_path:
            config = load_config(config_path)
        else:
            config = get_default_config()

        # Override config with CLI flags
        config.modules = module_names
        config.threads = threads
        config.timeout = timeout
        config.rate_limit = rate_limit
        config.output_dir = out_dir
        config.output_format = output
        if ports:
            config.ports = _parse_ports(ports)

        # Create output directory
        os.makedirs(out_dir, exist_ok=True)

        # Print config panel
        _print_config_panel(target, module_names, threads, timeout, out_dir, output)
        console.print()

        # Set up logger
        logger = setup_logger(
            log_file=os.path.join(out_dir, "reconx.log")
        )

        # Run the pipeline with a progress display
        progress = Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(bar_width=30),
            MofNCompleteColumn(),
            TimeElapsedColumn(),
            console=console,
        )

        with progress:
            report = asyncio.run(
                _run_scan(target, module_names, config, progress)
            )

        # Print summary table
        _print_summary_table(report)
        console.print()

        # Generate reports
        report_paths = _generate_reports(report, output, out_dir)
        console.print(
            Panel(
                "\n".join(
                    [f"[green]📄 {path}[/green]" for path in report_paths]
                ),
                title="[bold white]📁 Generated Reports[/bold white]",
                border_style="green",
                padding=(0, 2),
            )
        )

        # Send notifications (CLI flags override config).
        notif_cfg = dict(getattr(config, "notifications", {}) or {})
        if notify_slack:
            notif_cfg["slack_webhook"] = notify_slack
        if notify_discord:
            notif_cfg["discord_webhook"] = notify_discord
        if webhook:
            notif_cfg["webhook"] = webhook
        notifier = Notifier.from_config(notif_cfg)
        if notifier.enabled:
            sent = notifier.notify_scan_complete(report, report_paths)
            if sent:
                console.print(
                    f"[dim]🔔 Notifications sent to: {', '.join(sent)}[/dim]"
                )

        # Save to database
        if not no_db and config.database_enabled:
            db = ReconDB()
            db.init_db()
            db.save_scan(report)
            console.print(
                "\n[dim]💾 Scan saved to database. "
                f"Use [bold]reconx history {target}[/bold] to view past scans.[/dim]"
            )

        console.print(
            f"\n[bold green]✅ Scan complete![/bold green] "
            f"Found [bold cyan]{report.total_findings}[/bold cyan] "
            f"findings across [bold cyan]{len(module_names)}[/bold cyan] modules.\n"
        )

    except KeyboardInterrupt:
        console.print("\n[bold yellow]⚠  Scan interrupted by user.[/bold yellow]")
        sys.exit(130)
    except click.BadParameter as exc:
        console.print(f"\n[bold red]✖ Error:[/bold red] {exc}")
        sys.exit(1)
    except Exception as exc:
        console.print(f"\n[bold red]✖ Unexpected error:[/bold red] {exc}")
        logger = setup_logger(out_dir)
        logger.exception("Scan failed")
        sys.exit(1)


# ---------------------------------------------------------------------------
# modules-list command
# ---------------------------------------------------------------------------


@main.command("modules-list")
def modules_list() -> None:
    """List all available reconnaissance modules."""
    print_banner()
    console.print()

    table = Table(
        title="📦 Available Modules",
        title_style="bold cyan",
        border_style="bright_blue",
        show_lines=True,
        padding=(0, 1),
    )
    table.add_column("#", style="dim", width=4, justify="right")
    table.add_column("Module", style="bold white", min_width=15)
    table.add_column("Description", style="white", min_width=40)

    for idx, (name, module_cls) in enumerate(MODULE_REGISTRY.items(), 1):
        desc = getattr(module_cls, "description", "No description available")
        table.add_row(str(idx), name, desc)

    console.print(table)
    console.print(f"\n[dim]Total: {len(MODULE_REGISTRY)} modules[/dim]\n")


# ---------------------------------------------------------------------------
# history command
# ---------------------------------------------------------------------------


@main.command()
@click.argument("domain")
def history(domain: str) -> None:
    """Show scan history for DOMAIN from the local database."""
    print_banner()
    console.print()

    db = ReconDB()
    db.init_db()
    scans = db.get_scans(domain)

    if not scans:
        console.print(
            f"[yellow]No scan history found for [bold]{domain}[/bold].[/yellow]\n"
        )
        return

    table = Table(
        title=f"📜 Scan History — {domain}",
        title_style="bold cyan",
        border_style="bright_blue",
        show_lines=True,
        padding=(0, 1),
    )
    table.add_column("Scan ID", style="bold white", min_width=12)
    table.add_column("Date", style="white", min_width=20)
    table.add_column("Modules", justify="right", min_width=10)
    table.add_column("Findings", justify="right", min_width=10)
    table.add_column("Duration (s)", justify="right", min_width=12)

    for scan in scans:
        scan_id = scan.get("scan_id", "N/A")
        date = scan.get("start_time", "N/A")
        if isinstance(date, datetime):
            date = date.strftime("%Y-%m-%d %H:%M:%S")
        modules_count = str(scan.get("modules_count", 0))
        findings = str(scan.get("total_findings", 0))
        duration = scan.get("duration", 0)
        duration_str = f"{duration:.2f}" if isinstance(duration, (int, float)) else str(duration)
        table.add_row(scan_id[:12], str(date), modules_count, findings, duration_str)

    console.print(table)
    console.print()


# ---------------------------------------------------------------------------
# compare command
# ---------------------------------------------------------------------------


@main.command()
@click.argument("scan_id_1")
@click.argument("scan_id_2")
def compare(scan_id_1: str, scan_id_2: str) -> None:
    """Compare two scans and display the differences.

    \b
    Examples:
      reconx compare abc123 def456
    """
    print_banner()
    console.print()

    db = ReconDB()
    db.init_db()
    diff = db.compare_scans(scan_id_1, scan_id_2)

    if not diff:
        console.print("[yellow]Could not compare scans. Check the scan IDs.[/yellow]\n")
        return

    console.print(
        Panel(
            f"[bold cyan]Scan A:[/bold cyan] {scan_id_1}\n"
            f"[bold cyan]Scan B:[/bold cyan] {scan_id_2}",
            title="[bold white]🔄 Scan Comparison[/bold white]",
            border_style="bright_blue",
            padding=(0, 2),
        )
    )
    console.print()

    # New findings
    new_items = diff.get("new", {})
    removed_items = diff.get("removed", {})
    unchanged_items = diff.get("unchanged", {})

    if new_items:
        new_table = Table(
            title="🆕 New Findings (in Scan B only)",
            title_style="bold green",
            border_style="green",
            show_lines=True,
        )
        new_table.add_column("Module", style="bold white")
        new_table.add_column("Count", justify="right", style="green")
        new_table.add_column("Details", style="white")
        for module, items in new_items.items():
            count = len(items) if isinstance(items, list) else items
            details = ""
            if isinstance(items, list):
                details = ", ".join(str(i) for i in items[:5])
                if len(items) > 5:
                    details += f" (+{len(items) - 5} more)"
            new_table.add_row(module, str(count), details)
        console.print(new_table)
        console.print()

    if removed_items:
        rm_table = Table(
            title="🗑️  Removed Findings (in Scan A only)",
            title_style="bold red",
            border_style="red",
            show_lines=True,
        )
        rm_table.add_column("Module", style="bold white")
        rm_table.add_column("Count", justify="right", style="red")
        rm_table.add_column("Details", style="white")
        for module, items in removed_items.items():
            count = len(items) if isinstance(items, list) else items
            details = ""
            if isinstance(items, list):
                details = ", ".join(str(i) for i in items[:5])
                if len(items) > 5:
                    details += f" (+{len(items) - 5} more)"
            rm_table.add_row(module, str(count), details)
        console.print(rm_table)
        console.print()

    if unchanged_items:
        console.print(
            f"[dim]ℹ  {sum(v if isinstance(v, int) else len(v) for v in unchanged_items.values())} "
            f"findings unchanged across {len(unchanged_items)} modules.[/dim]\n"
        )


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    main()
