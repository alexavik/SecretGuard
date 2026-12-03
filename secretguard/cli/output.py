"""Rich terminal rendering, banner, and masked findings tables."""

from __future__ import annotations

from typing import Any, Dict, List

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from secretguard import __app_name__, __tagline__, __version__
from secretguard.core.models import ScanResult, Severity

console = Console()

_SEVERITY_STYLES = {
    Severity.CRITICAL: "bold red",
    Severity.HIGH: "bold dark_orange",
    Severity.MEDIUM: "bold yellow",
    Severity.LOW: "bold cyan",
    Severity.INFORMATIONAL: "dim white",
}


def print_banner(quiet: bool = False) -> None:
    """Display the SecretGuard terminal banner unless quiet mode is enabled."""
    if quiet:
        return
    banner_art = (
        "[bold bright_blue]"
        "  ____                      _    ____                     _ \n"
        " / ___|  ___  ___ _ __ ___ | |_ / ___|_   _  __ _ _ __ __| |\n"
        " \\___ \\ / _ \\/ __| '__/ _ \\| __| |  _| | | |/ _` | '__/ _` |\n"
        "  ___) |  __/ (__| | |  __/| |_| |_| | |_| | (_| | | | (_| |\n"
        " |____/ \\___|\\___|_|  \\___| \\__|\\____|\\__,_|\\__,_|_|  \\__,_|"
        "[/bold bright_blue]\n"
        f"[dim]{__tagline__} · v{__version__}[/dim]"
    )
    console.print(Panel.fit(banner_art, border_style="blue"))


def print_scan_summary(result: ScanResult, verbose: bool = False) -> None:
    """Render scan metrics, severity breakdown, and masked findings table."""
    summary = result.summary
    meta_table = Table.grid(padding=(0, 2))
    meta_table.add_column(style="bold cyan")
    meta_table.add_column()
    meta_table.add_row("Scan ID:", result.scan_id)
    meta_table.add_row("Target:", result.target_path)
    meta_table.add_row("Mode:", result.scan_mode)
    meta_table.add_row("Status:", result.status.value.upper())
    if result.is_git_repo:
        meta_table.add_row(
            "Git Context:",
            f"branch={result.git_branch or 'n/a'} commit={result.git_commit or 'none'}",
        )
    meta_table.add_row(
        "Coverage:",
        f"{summary.total_files_scanned} scanned / {summary.total_files_skipped} skipped / {summary.total_lines_scanned} lines ({summary.duration_ms} ms)",
    )
    console.print(Panel(meta_table, title="[bold]Scan Summary[/bold]", border_style="bright_blue"))

    sev_table = Table(title="Severity Breakdown", show_header=True, header_style="bold magenta")
    sev_table.add_column("Critical", justify="right", style="red")
    sev_table.add_column("High", justify="right", style="dark_orange")
    sev_table.add_column("Medium", justify="right", style="yellow")
    sev_table.add_column("Low", justify="right", style="cyan")
    sev_table.add_column("Info", justify="right", style="dim")
    sev_table.add_column("Total", justify="right", style="bold white")
    sev_table.add_row(
        str(summary.by_severity.get("critical", 0)),
        str(summary.by_severity.get("high", 0)),
        str(summary.by_severity.get("medium", 0)),
        str(summary.by_severity.get("low", 0)),
        str(summary.by_severity.get("informational", 0)),
        str(summary.total_findings),
    )
    console.print(sev_table)

    if not result.findings:
        console.print("[bold green]No exposed secrets detected.[/bold green]")
        return

    findings_table = Table(
        title="Detected Findings (Masked Evidence Only)",
        show_lines=verbose,
        header_style="bold blue",
    )
    findings_table.add_column("Severity", width=11)
    findings_table.add_column("Rule ID", width=12)
    findings_table.add_column("Location")
    findings_table.add_column("Masked Evidence")
    findings_table.add_column("Confidence", width=12)
    if verbose:
        findings_table.add_column("Method", width=9)
        findings_table.add_column("Remediation")

    for finding in result.findings:
        sev_style = _SEVERITY_STYLES.get(finding.severity, "white")
        sev_text = Text(finding.severity.value.upper(), style=sev_style)
        loc = f"{finding.file_path}:{finding.line_number}"
        if finding.commit_hash:
            loc += f" ({finding.commit_hash})"
        conf_str = f"{finding.confidence.value.replace('_', ' ')} ({finding.confidence_score}%)"
        row = [
            sev_text,
            finding.rule_id,
            loc,
            finding.masked_evidence,
            conf_str,
        ]
        if verbose:
            row.extend([finding.detection_method.value, finding.remediation])
        findings_table.add_row(*row)

    console.print(findings_table)


def print_history_table(scans: List[Any]) -> None:
    """Render persisted scan history from SQLite."""
    table = Table(title="Recent SecretGuard Scans", header_style="bold blue")
    table.add_column("Scan ID", style="cyan")
    table.add_column("Mode")
    table.add_column("Target")
    table.add_column("Findings", justify="right")
    table.add_column("Critical", justify="right", style="red")
    table.add_column("High", justify="right", style="dark_orange")
    table.add_column("Status")
    table.add_column("Started At")

    for rec in scans:
        target_str = str(rec.target_path)
        if len(target_str) > 22:
            target_str = "…/" + target_str.replace("\\", "/").split("/")[-1]
        table.add_row(
            rec.scan_id,
            rec.scan_mode,
            target_str,
            str(rec.total_findings),
            str(rec.critical_count),
            str(rec.high_count),
            rec.status,
            rec.started_at.strftime("%Y-%m-%d %H:%M") if rec.started_at else "",
        )
    console.print(table)


def print_rules_table(rules: List[Dict[str, Any]]) -> None:
    """Render built-in and custom detection rules."""
    table = Table(title=f"{__app_name__} Detection Rules ({len(rules)})", header_style="bold blue")
    table.add_column("Rule ID", style="cyan", width=13)
    table.add_column("Name")
    table.add_column("Category")
    table.add_column("Severity", width=10)
    table.add_column("Confidence", width=11)
    table.add_column("Enabled", width=8)

    for r in rules:
        table.add_row(
            str(r["rule_id"]),
            str(r["name"]),
            str(r["category"]),
            str(r["severity"]).upper(),
            str(r["default_confidence"]),
            "Yes" if r["enabled"] else "No",
        )
    console.print(table)
