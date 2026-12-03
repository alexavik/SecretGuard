"""Typer CLI commands for SecretGuard."""

from __future__ import annotations

import json
from pathlib import Path
import sys
from typing import Optional

from rich.progress import Progress, SpinnerColumn, TextColumn
import typer

from secretguard import __app_name__, __version__
from secretguard.config.settings import configure_logging, get_settings
from secretguard.core.platform import detect_platform
from secretguard.core.scanner import SecretScanner
from secretguard.database.connection import get_db_manager
from secretguard.git import (
    get_repo_info,
    install_pre_commit_hook,
    scan_git_history,
    scan_staged_changes,
    scan_tracked_files,
)
from secretguard.intelligence import (
    AINotConfiguredError,
    AIProviderError,
    SecretAIAnalyzer,
)
from secretguard.reports import render_report, write_report
from secretguard.rules.base import get_default_registry
from .options import OutputFormat, ReportFormat
from .output import (
    console,
    print_banner,
    print_history_table,
    print_rules_table,
    print_scan_summary,
)

app = typer.Typer(
    name="secretguard",
    help="SecretGuard — AI-Powered Secret Detection & Repository Security CLI",
    no_args_is_help=True,
)
rules_app = typer.Typer(help="Inspect and update secret detection rules.")
config_app = typer.Typer(help="Inspect SecretGuard configuration safely.")
hook_app = typer.Typer(help="Manage optional Git pre-commit protection.")

app.add_typer(rules_app, name="rules")
app.add_typer(config_app, name="config")
app.add_typer(hook_app, name="hook")


@app.command()
def scan(
    target: Path = typer.Argument(
        Path("."),
        help="File, directory, or Git repository path to scan.",
    ),
    staged: bool = typer.Option(
        False, "--staged", help="Scan only staged Git changes."
    ),
    history: bool = typer.Option(
        False, "--history", help="Scan Git commit history (bounded)."
    ),
    tracked: bool = typer.Option(
        False, "--tracked", help="Scan only Git-tracked files."
    ),
    max_commits: int = typer.Option(
        200, "--max-commits", min=1, max=5000, help="Maximum commits for --history."
    ),
    ai: Optional[bool] = typer.Option(
        None, "--ai/--no-ai", help="Enable or disable optional AI scan summary."
    ),
    format: OutputFormat = typer.Option(
        OutputFormat.TABLE, "--format", "-f", help="Output format: table, json, html, sarif."
    ),
    output: Optional[Path] = typer.Option(
        None, "--output", "-o", help="Write formatted report output to a file."
    ),
    fail_on_findings: bool = typer.Option(
        True,
        "--fail-on-findings/--no-fail-on-findings",
        help="Exit with code 1 when unsuppressed secrets are found (CI-friendly).",
    ),
    save_db: bool = typer.Option(
        True,
        "--save/--no-save",
        help="Persist sanitized scan metadata in local SQLite.",
    ),
    quiet: bool = typer.Option(False, "--quiet", "-q", help="Minimal output."),
    verbose: bool = typer.Option(False, "--verbose", "-v", help="Detailed output."),
) -> None:
    """Scan a directory, file, staged Git diff, or Git history for exposed secrets."""
    settings = get_settings()
    configure_logging(settings.log_level)
    if ai is not None:
        settings.ai_enabled = ai

    is_machine_stdout = format != OutputFormat.TABLE and output is None
    if not is_machine_stdout:
        print_banner(quiet=quiet)

    scanner = SecretScanner(settings=settings)
    resolved = target.expanduser().resolve()
    if not resolved.exists():
        console.print(f"[bold red]Error:[/bold red] Target path not found: {target}")
        raise typer.Exit(code=2)

    try:
        if staged:
            result = scan_staged_changes(resolved, scanner)
        elif history:
            result = scan_git_history(resolved, scanner, max_commits=max_commits)
        elif tracked:
            result = scan_tracked_files(resolved, scanner)
        else:
            if not quiet and not is_machine_stdout:
                with Progress(
                    SpinnerColumn(),
                    TextColumn("[progress.description]{task.description}"),
                    transient=True,
                    console=console,
                ) as progress:
                    task_id = progress.add_task("Scanning workspace...", total=None)

                    def _cb(done: int, total: int, current: str) -> None:
                        progress.update(
                            task_id,
                            description=f"Scanning ({done}/{total}): {current[:48]}",
                        )

                    result = scanner.scan_target(resolved, progress_cb=_cb)
            else:
                result = scanner.scan_target(resolved)

            repo_info = get_repo_info(resolved)
            if repo_info.is_git_repo:
                result.is_git_repo = True
                result.git_branch = repo_info.branch
                result.git_commit = repo_info.head_commit
    except ValueError as exc:
        console.print(f"[bold red]Error:[/bold red] {exc}")
        raise typer.Exit(code=2)

    if save_db:
        db = get_db_manager(settings.db_url)
        db.save_scan_result(result)

    # Optional AI summary (strictly redacted)
    ai_summary_text: Optional[str] = None
    if settings.ai_enabled and result.findings and not is_machine_stdout:
        try:
            analyzer = SecretAIAnalyzer(settings=settings)
            ai_summary = analyzer.summarize_scan(result)
            ai_summary_text = ai_summary.executive_summary
            if save_db:
                db = get_db_manager(settings.db_url)
                db.save_ai_analysis(
                    finding_id=None,
                    scan_id=result.scan_id,
                    analysis_type="scan_summary",
                    provider=settings.ai_provider,
                    model=settings.ai_model,
                    sanitized_prompt_summary=f"Sanitized scan summary for {result.scan_id}",
                    response_payload=ai_summary.dict(),
                )
        except (AINotConfiguredError, AIProviderError) as exc:
            if not quiet:
                console.print(f"[yellow]AI Summary skipped:[/yellow] {exc}")

    if output is not None:
        fmt = format.value if format != OutputFormat.TABLE else "json"
        written = write_report(result, output, fmt)
        if not quiet:
            console.print(f"[green]Report written to:[/green] {written}")

    if format != OutputFormat.TABLE and output is None:
        typer.echo(render_report(result, format.value))
    elif not quiet:
        print_scan_summary(result, verbose=verbose)
        if ai_summary_text:
            console.print(f"\n[bold magenta]AI Executive Summary (Sanitized Data):[/bold magenta] {ai_summary_text}")

    unsuppressed_count = sum(1 for f in result.findings if not f.is_suppressed)
    if fail_on_findings and unsuppressed_count > 0:
        raise typer.Exit(code=1)


@app.command()
def report(
    scan_id: Optional[str] = typer.Argument(
        None, help="Scan ID to export (defaults to most recent scan)."
    ),
    format: ReportFormat = typer.Option(
        ReportFormat.HTML, "--format", "-f", help="Report format: json, html, sarif."
    ),
    output: Optional[Path] = typer.Option(
        None, "--output", "-o", help="Output file path (prints to stdout if omitted)."
    ),
) -> None:
    """Generate a sanitized JSON, HTML, or SARIF report from a stored scan."""
    settings = get_settings()
    db = get_db_manager(settings.db_url)

    target_scan_id = scan_id
    if not target_scan_id:
        scans, _ = db.list_scans(limit=1)
        if not scans:
            console.print("[yellow]No stored scans found. Run `secretguard scan .` first.[/yellow]")
            raise typer.Exit(code=1)
        target_scan_id = scans[0].scan_id

    scan_result = db.get_scan(target_scan_id)
    if scan_result is None:
        console.print(f"[bold red]Scan not found:[/bold red] {target_scan_id}")
        raise typer.Exit(code=1)

    if output is not None:
        written = write_report(scan_result, output, format.value)
        console.print(f"[green]Report generated:[/green] {written}")
    else:
        typer.echo(render_report(scan_result, format.value))


@app.command()
def history(
    limit: int = typer.Option(20, "--limit", "-n", min=1, max=200),
) -> None:
    """Display recent SecretGuard scans stored in local SQLite."""
    settings = get_settings()
    db = get_db_manager(settings.db_url)
    scans, total = db.list_scans(limit=limit)
    if not scans:
        console.print("[yellow]No scans recorded yet. Run `secretguard scan .` to start.[/yellow]")
        return
    print_history_table(scans)
    console.print(f"[dim]Showing {len(scans)} of {total} recorded scans.[/dim]")


@app.command()
def dashboard(
    host: str = typer.Option("127.0.0.1", "--host", help="Bind address (localhost recommended)."),
    port: int = typer.Option(8000, "--port", min=1, max=65535, help="Server port."),
    reload: bool = typer.Option(False, "--reload", help="Enable auto-reload for development."),
) -> None:
    """Launch the SecretGuard FastAPI backend and web dashboard."""
    if host not in {"127.0.0.1", "localhost", "::1"}:
        console.print(
            "[bold yellow]Security Warning:[/bold yellow] Binding beyond localhost! "
            "Configure SECRETGUARD_API_TOKEN and HTTPS reverse proxy before remote exposure."
        )
    import uvicorn

    console.print(f"[bold blue]Starting SecretGuard Dashboard on http://{host}:{port}[/bold blue]")
    uvicorn.run(
        "secretguard.api.app:create_app",
        factory=True,
        host=host,
        port=port,
        reload=reload,
    )


@rules_app.command("list")
def rules_list() -> None:
    """List all built-in and custom detection rules."""
    settings = get_settings()
    registry = get_default_registry(disabled_rules=settings.disabled_rules)
    local_custom = Path.cwd() / ".secretguard-rules.yaml"
    if local_custom.is_file():
        registry.load_yaml_file(local_custom)
    rules = [r.to_metadata_dict() for r in registry.all_rules(include_disabled=True)]
    print_rules_table(rules)


@rules_app.command("update")
def rules_update() -> None:
    """Reload custom YAML rules and synchronize the rule catalog in SQLite."""
    settings = get_settings()
    registry = get_default_registry(disabled_rules=settings.disabled_rules)
    local_custom = Path.cwd() / ".secretguard-rules.yaml"
    loaded_local = registry.load_yaml_file(local_custom) if local_custom.is_file() else 0
    db = get_db_manager(settings.db_url)
    db.init_db()
    total = len(registry.all_rules(include_disabled=True))
    console.print(
        f"[green]Rule catalog synchronized:[/green] {total} total rules ({loaded_local} from .secretguard-rules.yaml)."
    )


@config_app.command("show")
def config_show() -> None:
    """Display active SecretGuard configuration (secrets redacted)."""
    settings = get_settings()
    typer.echo(json.dumps(settings.to_safe_dict(), indent=2))


@hook_app.command("install")
def hook_install(
    repo_path: Path = typer.Argument(Path("."), help="Git repository path."),
    block: bool = typer.Option(
        True, "--block/--warn-only", help="Block commits when staged secrets are detected."
    ),
) -> None:
    """Install a local Git pre-commit hook that scans staged changes."""
    try:
        hook_path = install_pre_commit_hook(repo_path, block_on_findings=block)
        console.print(f"[green]Installed pre-commit hook at:[/green] {hook_path}")
    except ValueError as exc:
        console.print(f"[bold red]Error:[/bold red] {exc}")
        raise typer.Exit(code=1)


@app.command()
def version() -> None:
    """Print SecretGuard version information."""
    typer.echo(f"{__app_name__} v{__version__}")


@app.command()
def doctor() -> None:
    """Run environment and configuration diagnostics."""
    settings = get_settings()
    print_banner(quiet=False)
    checks = []

    plat = detect_platform()
    checks.append(
        (
            "Platform",
            f"{plat.os_family} ({plat.system} / {plat.machine})",
            True,
        )
    )
    checks.append(("Python Version", plat.python_version, True))

    try:
        db = get_db_manager(settings.db_url)
        scans, total = db.list_scans(limit=1)
        checks.append(("SQLite Storage", f"OK ({total} scans stored)", True))
    except Exception as exc:
        checks.append(("SQLite Storage", f"ERROR: {exc}", False))

    repo_info = get_repo_info(Path.cwd())
    checks.append(
        (
            "Git Integration",
            f"OK (in repo: {repo_info.branch})" if repo_info.is_git_repo else "OK (cwd not a git repo)",
            True,
        )
    )

    registry = get_default_registry(disabled_rules=settings.disabled_rules)
    checks.append(("Detection Rules", f"{len(registry.all_rules())} active rules", True))

    ai_status = (
        f"Enabled ({settings.ai_provider} / {settings.ai_model}, key={'set' if settings.ai_api_key else 'missing'})"
        if settings.ai_enabled
        else "Disabled (offline local-first mode)"
    )
    checks.append(("AI Intelligence", ai_status, True))

    frontend_dist = Path(__file__).resolve().parents[2] / "frontend" / "dist" / "index.html"
    checks.append(
        (
            "Dashboard Assets",
            "Built (frontend/dist)" if frontend_dist.is_file() else "Not built yet (run pnpm build in frontend/)",
            frontend_dist.is_file(),
        )
    )

    for label, detail, ok in checks:
        mark = "[green]PASS[/green]" if ok else "[yellow]WARN[/yellow]"
        console.print(f"  {mark}  [bold]{label}:[/bold] {detail}")
