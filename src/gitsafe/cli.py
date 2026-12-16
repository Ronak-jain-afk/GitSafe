"""GitSafe CLI — Typer application with scan, install, init, and audit commands."""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console

from gitsafe import __version__

app = typer.Typer(
    name="gitsafe",
    help="Block secrets before they reach your repository.",
    add_completion=False,
    no_args_is_help=True,
)

console = Console(stderr=True)


def _detect_ci() -> bool:
    """Auto-detect CI environment."""
    return os.environ.get("CI", "").lower() in ("true", "1", "yes")


def _resolve_repo_root() -> Path:
    """Find the git repo root, exit 2 on failure."""
    from gitsafe.git.adapter import GitError, get_repo_root

    try:
        return get_repo_root()
    except GitError as exc:
        console.print(f"[bold red]Error:[/bold red] {exc}")
        raise typer.Exit(code=2) from exc


# ── scan ──────────────────────────────────────────────────────────────────────


@app.command()
def scan(
    config: Optional[str] = typer.Option(None, "--config", "-c", help="Path to .gitsafe.toml"),
    format: Optional[str] = typer.Option(None, "--format", "-f", help="Output format: terminal | json | sarif"),
    output: Optional[str] = typer.Option(None, "--output", "-o", help="Write report to file"),
    fail_on: Optional[str] = typer.Option(None, "--fail-on", help="Severity threshold: low | medium | high | critical"),
    ci: bool = typer.Option(False, "--ci", help="Enable CI mode"),
    from_ref: Optional[str] = typer.Option(None, "--from", help="Base commit (CI mode)"),
    to_ref: Optional[str] = typer.Option(None, "--to", help="Head commit (CI mode)"),
    verbose: bool = typer.Option(False, "--verbose", "-v", help="Verbose output"),
    debug: bool = typer.Option(False, "--debug", help="Debug output with timing"),
    dry_run: bool = typer.Option(False, "--dry-run", help="Show what would be scanned without scanning"),
    untracked: bool = typer.Option(False, "--untracked", "-u", help="Include untracked files in scan"),
) -> None:
    """Scan staged changes (or commit range in CI) for secrets."""
    from gitsafe.config.loader import ConfigError, load_config
    from gitsafe.findings.models import ScanResult
    from gitsafe.git.adapter import (
        GitError,
        get_ci_diff,
        get_staged_diff,
        get_untracked_files,
        read_untracked_file,
    )
    from gitsafe.git.diff_parser import DiffParser
    from gitsafe.git.models import DiffFile, DiffLine, FileSkipped, FileStatus, LineType
    from gitsafe.rules.registry import build_registry
    from gitsafe.scanner.engine import ScanError, scan_items

    repo_root = _resolve_repo_root()

    # --- Load config ---
    try:
        cfg = load_config(repo_root, config)
    except ConfigError as exc:
        console.print(f"[bold red]Config error:[/bold red] {exc}")
        raise typer.Exit(code=2) from exc

    # --- CI auto-detection ---
    ci_mode = ci or _detect_ci()
    if ci_mode and cfg.output.format == "terminal" and format is None:
        cfg.output.format = "json"  # type: ignore[assignment]

    # --- CLI overrides ---
    if format:
        if format not in ("terminal", "json", "sarif"):
            console.print(f"[bold red]Invalid format:[/bold red] {format}")
            raise typer.Exit(code=2)
        cfg.output.format = format  # type: ignore[assignment]
    if fail_on:
        if fail_on not in ("low", "medium", "high", "critical"):
            console.print(f"[bold red]Invalid fail-on level:[/bold red] {fail_on}")
            raise typer.Exit(code=2)
        cfg.scan.fail_on = fail_on  # type: ignore[assignment]

    # --- Build rules ---
    try:
        registry = build_registry(cfg, repo_root)
    except ConfigError as exc:
        console.print(f"[bold red]Rule error:[/bold red] {exc}")
        raise typer.Exit(code=2) from exc

    if verbose or debug:
        console.print(f"[dim]Rules loaded: {len(registry.enabled_rules())}[/dim]")
        console.print(f"[dim]Repo root: {repo_root}[/dim]")
        console.print(f"[dim]CI mode: {ci_mode}[/dim]")

    # --- Get diff items ---
    try:
        if ci_mode and from_ref and to_ref:
            diff_text = get_ci_diff(repo_root, from_ref, to_ref)
        elif ci_mode and from_ref:
            diff_text = get_ci_diff(repo_root, from_ref, "HEAD")
        else:
            diff_text = get_staged_diff(repo_root)
    except GitError as exc:
        console.print(f"[bold red]Git error:[/bold red] {exc}")
        raise typer.Exit(code=2) from exc

    parser = DiffParser(diff_text)
    items = list(parser.parse())

    # --- Add untracked files if requested ---
    if untracked and not ci_mode:
        try:
            untracked_files = get_untracked_files(repo_root)
        except GitError as exc:
            console.print(f"[bold red]Error listing untracked files:[/bold red] {exc}")
            raise typer.Exit(code=2) from exc

        max_bytes = cfg.scan.max_file_size_kb * 1024
        for filepath in untracked_files:
            content, skip_reason = read_untracked_file(repo_root, filepath, max_bytes)
            if skip_reason is not None or content is None:
                items.append(FileSkipped(path=filepath, reason=skip_reason or "unreadable"))
                continue
            items.append(DiffFile(path=filepath, status=FileStatus.ADDED))
            for i, line in enumerate(content.splitlines(), 1):
                items.append(
                    DiffLine(
                        file=filepath,
                        line_no=i,
                        content=line,
                        line_type=LineType.ADDED,
                    )
                )

    if not items:
        empty = ScanResult()
        _render_and_write(empty, cfg, ci_mode=ci_mode, output=output, verbose=verbose, empty_diff=True)
        raise typer.Exit(code=0)

    if dry_run:
        files = [item.path for item in items if isinstance(item, DiffFile)]
        console.print(f"[bold]Dry run — {len(files)} files would be scanned:[/bold]")
        for f in files:
            console.print(f"  {f}")
        raise typer.Exit(code=0)

    # --- Run scan ---
    try:
        result = scan_items(items, cfg, registry, repo_root, ci_mode=ci_mode)
    except ScanError as exc:
        console.print(f"[bold red]Scanner error:[/bold red] {exc}")
        raise typer.Exit(code=2) from exc

    if debug:
        console.print(f"[dim]Scan duration: {result.scan_duration_ms:.0f}ms[/dim]")

    _render_and_write(result, cfg, ci_mode=ci_mode, output=output, verbose=verbose)

    # --- CI annotations (avoid corrupting stdout JSON/SARIF when no --output file) ---
    if ci_mode and result.findings and (output or cfg.output.format == "terminal"):
        _emit_ci_annotations(result, cfg)

    # --- Exit code ---
    if cfg.ci.exit_zero:
        raise typer.Exit(code=0)

    if result.blocked:
        raise typer.Exit(code=1)

    raise typer.Exit(code=0)


def _render_and_write(
    result,
    cfg,
    *,
    ci_mode: bool,
    output: Optional[str],
    verbose: bool,
    empty_diff: bool = False,
) -> None:
    """Render scan result in the configured format and optionally write to a file."""
    from gitsafe.output import json_report, sarif, terminal

    report_text: Optional[str] = None
    if cfg.output.format == "terminal":
        if empty_diff:
            console.print("[dim]No changes to scan.[/dim]")
        else:
            terminal.render(result, cfg, ci_mode=ci_mode, show_summary=cfg.output.show_summary)
    elif cfg.output.format == "json":
        report_text = json_report.render(result, cfg, ci_mode=ci_mode)
        print(report_text)
    elif cfg.output.format == "sarif":
        report_text = sarif.render(result)
        print(report_text)

    if output:
        if report_text is None:
            report_text = json_report.render(result, cfg, ci_mode=ci_mode)
        Path(output).write_text(report_text, encoding="utf-8")
        if verbose:
            console.print(f"[dim]Report written to {output}[/dim]")


def _emit_ci_annotations(result, cfg) -> None:
    """Emit CI-specific annotations (GitHub Actions)."""
    if cfg.ci.annotation_format == "github":
        for f in result.findings:
            level = "error" if f.is_blocking else "warning"
            print(
                f"::{level} file={f.file},line={f.line_no}"
                f"::{f.rule_name} detected [REDACTED]"
            )


# ── install ───────────────────────────────────────────────────────────────────


@app.command()
def install(
    force: bool = typer.Option(False, "--force", help="Overwrite existing pre-commit hook"),
) -> None:
    """Install gitsafe as a git pre-commit hook."""
    from gitsafe.hooks.installer import install_hook

    repo_root = _resolve_repo_root()
    success, msg = install_hook(repo_root, force=force)
    if success:
        console.print(f"[green]✓[/green] {msg}")
    else:
        console.print(f"[red]✗[/red] {msg}")
        raise typer.Exit(code=1)


# ── uninstall ─────────────────────────────────────────────────────────────────


@app.command()
def uninstall() -> None:
    """Remove gitsafe pre-commit hook."""
    from gitsafe.hooks.installer import uninstall_hook

    repo_root = _resolve_repo_root()
    success, msg = uninstall_hook(repo_root)
    if success:
        console.print(f"[green]✓[/green] {msg}")
    else:
        console.print(f"[red]✗[/red] {msg}")
        raise typer.Exit(code=1)


# ── init ──────────────────────────────────────────────────────────────────────


@app.command()
def init() -> None:
    """Generate a starter .gitsafe.toml in the repo root."""
    from gitsafe.config.defaults import DEFAULT_TOML

    repo_root = _resolve_repo_root()
    config_path = repo_root / ".gitsafe.toml"

    if config_path.exists():
        console.print(f"[yellow]⚠[/yellow]  .gitsafe.toml already exists at {config_path}")
        raise typer.Exit(code=1)

    config_path.write_text(DEFAULT_TOML, encoding="utf-8")
    console.print(f"[green]✓[/green] Created {config_path}")


# ── audit ─────────────────────────────────────────────────────────────────────


@app.command()
def audit() -> None:
    """Scan the codebase for all #gitsafe-ignore comments (audit trail)."""
    import subprocess

    repo_root = _resolve_repo_root()

    try:
        result = subprocess.run(
            ["git", "grep", "-n", "-E", r"(#|//|/\*)\s*(gitsafe-ignore|nosec)"],
            cwd=repo_root,
            capture_output=True,
            text=True,
            timeout=30,
        )
    except FileNotFoundError as exc:
        console.print("[bold red]Error:[/bold red] git is not available")
        raise typer.Exit(code=2) from exc

    if result.returncode not in (0, 1):
        console.print(f"[bold red]Git error:[/bold red] {result.stderr.strip()}")
        raise typer.Exit(code=2)

    lines = result.stdout.strip().splitlines()
    if not lines:
        console.print("[green]No gitsafe-ignore comments found in the codebase.[/green]")
        raise typer.Exit(code=0)

    console.print(f"[bold]Found {len(lines)} suppression comment(s):[/bold]")
    console.print()
    for line in lines:
        # Parse: file:line_no:content
        parts = line.split(":", 2)
        if len(parts) == 3:
            file, line_no, content = parts
            # Parse rule scope
            scope_match = re.search(r"gitsafe-ignore\[([^\]]+)\]", content)
            scope = scope_match.group(1) if scope_match else "ALL"
            console.print(
                f"  [cyan]{file}[/cyan]:[green]{line_no}[/green]  "
                f"scope=[yellow]{scope}[/yellow]"
            )
        else:
            console.print(f"  {line}")


# ── version ───────────────────────────────────────────────────────────────────


def _version_callback(value: bool) -> None:
    if value:
        print(f"gitsafe {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: bool = typer.Option(
        False, "--version", "-V", callback=_version_callback,
        is_eager=True, help="Show version and exit",
    ),
) -> None:
    """GitSafe — Block secrets before they reach your repository."""
