"""GitSafe CLI — Typer application with scan, install, init, and audit commands."""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Annotated, List, Optional

import typer
from rich.console import Console
from rich.table import Table

from gitsafe import __version__

app = typer.Typer(
    name="gitsafe",
    help="Block secrets before they reach your repository.",
    add_completion=False,
    no_args_is_help=True,
)
rules_app = typer.Typer(
    name="rules",
    help="Inspect and test detection rules.",
    add_completion=False,
    no_args_is_help=True,
)
app.add_typer(rules_app, name="rules")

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


def _load_cfg_and_registry(repo_root: Path, config_path: Optional[str]):
    """Load configuration and build the rule registry, exiting 2 on error."""
    from gitsafe.config.loader import ConfigError, load_config
    from gitsafe.rules.registry import build_registry

    try:
        cfg = load_config(repo_root, config_path)
    except ConfigError as exc:
        console.print(f"[bold red]Config error:[/bold red] {exc}")
        raise typer.Exit(code=2) from exc

    try:
        registry = build_registry(cfg, repo_root)
    except ConfigError as exc:
        console.print(f"[bold red]Rule error:[/bold red] {exc}")
        raise typer.Exit(code=2) from exc

    return cfg, registry


def _collect_repo_file_items(
    repo_root: Path, filepaths: List[str], max_bytes: int
) -> list:
    """Read repository files into DiffFile / DiffLine / FileSkipped items."""
    from gitsafe.git.adapter import read_repo_file
    from gitsafe.git.models import DiffFile, DiffLine, FileSkipped, FileStatus, LineType

    collected: list = []
    for filepath in filepaths:
        content, skip_reason = read_repo_file(repo_root, filepath, max_bytes)
        if skip_reason is not None or content is None:
            collected.append(
                FileSkipped(path=filepath, reason=skip_reason or "unreadable")
            )
            continue
        collected.append(DiffFile(path=filepath, status=FileStatus.ADDED))
        for i, line in enumerate(content.splitlines(), 1):
            collected.append(
                DiffLine(
                    file=filepath,
                    line_no=i,
                    content=line,
                    line_type=LineType.ADDED,
                )
            )
    return collected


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
    all_files: bool = typer.Option(False, "--all", "-a", help="Scan all tracked files in the repository"),
    paths: Annotated[
        Optional[List[str]],
        typer.Option("--path", "-p", help="Specific file or directory paths to scan"),
    ] = None,
    history: bool = typer.Option(False, "--history", help="Scan git commit history"),
    since: Optional[str] = typer.Option(None, "--since", help="Limit history scan (e.g. '2 weeks ago')"),
    branch: Optional[str] = typer.Option(None, "--branch", help="Branch or ref to scan in history mode"),
    pre_push: bool = typer.Option(False, "--pre-push", help="Scan unpushed local commits (for pre-push hook)"),
    no_baseline: bool = typer.Option(False, "--no-baseline", help="Ignore .gitsafe-baseline.json"),
    verbose: bool = typer.Option(False, "--verbose", "-v", help="Verbose output"),
    debug: bool = typer.Option(False, "--debug", help="Debug output with timing"),
    dry_run: bool = typer.Option(False, "--dry-run", help="Show what would be scanned without scanning"),
    untracked: bool = typer.Option(False, "--untracked", "-u", help="Include untracked files in scan"),
) -> None:
    """Scan staged changes, tracked files, or git history for secrets."""
    from gitsafe.config.loader import ConfigError
    from gitsafe.findings.models import ScanResult
    from gitsafe.git.adapter import (
        GitError,
        get_ci_diff,
        get_history_diff,
        get_pre_push_diff,
        get_staged_diff,
        get_tracked_files,
        get_untracked_files,
    )
    from gitsafe.git.diff_parser import DiffParser
    from gitsafe.git.models import DiffFile
    from gitsafe.scanner.engine import ScanError, scan_items

    if (history or pre_push) and (all_files or from_ref):
        console.print("[bold red]Error:[/bold red] --history/--pre-push cannot be combined with --all or --from.")
        raise typer.Exit(code=2)

    repo_root = _resolve_repo_root()
    cfg, registry = _load_cfg_and_registry(repo_root, config)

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

    if verbose or debug:
        console.print(f"[dim]Rules loaded: {len(registry.enabled_rules())}[/dim]")
        console.print(f"[dim]Repo root: {repo_root}[/dim]")
        console.print(f"[dim]CI mode: {ci_mode}[/dim]")

    # --- Collect scan items ---
    max_bytes = cfg.scan.max_file_size_kb * 1024
    try:
        if pre_push:
            diff_text = get_pre_push_diff(repo_root)
            items = list(DiffParser(diff_text).parse())
        elif history:
            diff_text = get_history_diff(repo_root, since=since, branch=branch, paths=paths)
            items = list(DiffParser(diff_text).parse())
        elif all_files or paths:
            target_files = get_tracked_files(repo_root, paths=paths)
            if untracked:
                seen = set(target_files)
                for uf in get_untracked_files(repo_root, paths=paths):
                    if uf not in seen:
                        target_files.append(uf)
                        seen.add(uf)
            items = _collect_repo_file_items(repo_root, target_files, max_bytes)
        else:
            if ci_mode and from_ref and to_ref:
                diff_text = get_ci_diff(repo_root, from_ref, to_ref)
            elif ci_mode and from_ref:
                diff_text = get_ci_diff(repo_root, from_ref, "HEAD")
            else:
                diff_text = get_staged_diff(repo_root)
            items = list(DiffParser(diff_text).parse())

            if untracked and not ci_mode:
                untracked_files = get_untracked_files(repo_root)
                items.extend(_collect_repo_file_items(repo_root, untracked_files, max_bytes))
    except GitError as exc:
        console.print(f"[bold red]Git error:[/bold red] {exc}")
        raise typer.Exit(code=2) from exc

    if not items:
        empty = ScanResult()
        _render_and_write(empty, cfg, ci_mode=ci_mode, output=output, verbose=verbose, empty_diff=True)
        raise typer.Exit(code=0)

    if dry_run:
        files = list(dict.fromkeys(item.path for item in items if isinstance(item, DiffFile)))
        console.print(f"[bold]Dry run — {len(files)} files would be scanned:[/bold]")
        for f in files:
            console.print(f"  {f}")
        raise typer.Exit(code=0)

    # --- Run scan ---
    try:
        result = scan_items(
            items,
            cfg,
            registry,
            repo_root,
            ci_mode=ci_mode,
            use_baseline=not no_baseline,
        )
    except (ConfigError, ScanError) as exc:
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
    hook: str = typer.Option("pre-commit", "--hook", help="Hook type: pre-commit | pre-push"),
    force: bool = typer.Option(False, "--force", help="Overwrite existing hook"),
) -> None:
    """Install gitsafe as a git hook (pre-commit or pre-push)."""
    from gitsafe.hooks.installer import VALID_HOOKS, install_hook

    if hook not in VALID_HOOKS:
        console.print(f"[bold red]Invalid hook type:[/bold red] {hook}")
        raise typer.Exit(code=2)

    repo_root = _resolve_repo_root()
    success, msg = install_hook(repo_root, hook_type=hook, force=force)
    if success:
        console.print(f"[green]✓[/green] {msg}")
    else:
        console.print(f"[red]✗[/red] {msg}")
        raise typer.Exit(code=1)


# ── uninstall ─────────────────────────────────────────────────────────────────


@app.command()
def uninstall(
    hook: str = typer.Option("pre-commit", "--hook", help="Hook type: pre-commit | pre-push"),
) -> None:
    """Remove gitsafe git hook (pre-commit or pre-push)."""
    from gitsafe.hooks.installer import VALID_HOOKS, uninstall_hook

    if hook not in VALID_HOOKS:
        console.print(f"[bold red]Invalid hook type:[/bold red] {hook}")
        raise typer.Exit(code=2)

    repo_root = _resolve_repo_root()
    success, msg = uninstall_hook(repo_root, hook_type=hook)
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
def audit(
    format: str = typer.Option("terminal", "--format", "-f", help="Output format: terminal | json"),
    fail_on_found: bool = typer.Option(
        False, "--fail-on-found", help="Exit 1 if any suppression comments exist"
    ),
) -> None:
    """Scan the codebase for all #gitsafe-ignore comments (audit trail)."""
    import subprocess

    if format not in ("terminal", "json"):
        console.print(f"[bold red]Invalid format:[/bold red] {format}")
        raise typer.Exit(code=2)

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
    entries: list[dict] = []
    for line in lines:
        parts = line.split(":", 2)
        if len(parts) == 3:
            file_path, line_no, content = parts
            scope_match = re.search(r"gitsafe-ignore\[([^\]]+)\]", content)
            scope = scope_match.group(1) if scope_match else "ALL"
            entries.append(
                {
                    "file": file_path,
                    "line": int(line_no) if line_no.isdigit() else 0,
                    "scope": scope,
                }
            )
        else:
            entries.append({"raw": line, "scope": "ALL"})

    if format == "json":
        by_scope: dict[str, int] = {}
        for e in entries:
            s = e["scope"]
            by_scope[s] = by_scope.get(s, 0) + 1
        print(
            json.dumps(
                {
                    "total": len(entries),
                    "by_scope": by_scope,
                    "suppressions": entries,
                },
                indent=2,
            )
        )
    elif not entries:
        console.print("[green]No gitsafe-ignore comments found in the codebase.[/green]")
    else:
        console.print(f"[bold]Found {len(entries)} suppression comment(s):[/bold]")
        console.print()
        for e in entries:
            if "file" in e:
                console.print(
                    f"  [cyan]{e['file']}[/cyan]:[green]{e['line']}[/green]  "
                    f"scope=[yellow]{e['scope']}[/yellow]"
                )
            else:
                console.print(f"  {e['raw']}")

    if fail_on_found and entries:
        raise typer.Exit(code=1)


# ── baseline ──────────────────────────────────────────────────────────────────


@app.command()
def baseline(
    output: str = typer.Option(".gitsafe-baseline.json", "--output", "-o", help="Baseline output path"),
    staged: bool = typer.Option(False, "--staged", help="Baseline only staged changes instead of all tracked files"),
    untracked: bool = typer.Option(False, "--untracked", "-u", help="Include untracked files"),
    paths: Annotated[
        Optional[List[str]],
        typer.Option("--path", "-p", help="Specific file or directory paths"),
    ] = None,
    config: Optional[str] = typer.Option(None, "--config", "-c", help="Path to .gitsafe.toml"),
) -> None:
    """Generate a hashed baseline file (.gitsafe-baseline.json) for existing findings."""
    from gitsafe.findings.baseline import Baseline
    from gitsafe.git.adapter import (
        GitError,
        get_staged_diff,
        get_tracked_files,
        get_untracked_files,
    )
    from gitsafe.git.diff_parser import DiffParser
    from gitsafe.scanner.engine import ScanError, scan_items

    repo_root = _resolve_repo_root()
    cfg, registry = _load_cfg_and_registry(repo_root, config)
    max_bytes = cfg.scan.max_file_size_kb * 1024

    try:
        if staged:
            items = list(DiffParser(get_staged_diff(repo_root)).parse())
        else:
            target_files = get_tracked_files(repo_root, paths=paths)
            if untracked:
                seen = set(target_files)
                for uf in get_untracked_files(repo_root, paths=paths):
                    if uf not in seen:
                        target_files.append(uf)
                        seen.add(uf)
            items = _collect_repo_file_items(repo_root, target_files, max_bytes)
    except GitError as exc:
        console.print(f"[bold red]Git error:[/bold red] {exc}")
        raise typer.Exit(code=2) from exc

    try:
        result = scan_items(items, cfg, registry, repo_root, use_baseline=False)
    except ScanError as exc:
        console.print(f"[bold red]Scanner error:[/bold red] {exc}")
        raise typer.Exit(code=2) from exc

    out_path = Path(output)
    if not out_path.is_absolute():
        out_path = repo_root / out_path

    bl = Baseline.from_findings(result.findings)
    bl.save(out_path)
    console.print(
        f"[green]✓[/green] Generated {out_path} with {len(bl)} fingerprinted finding(s)."
    )


# ── rules ─────────────────────────────────────────────────────────────────────


@rules_app.command("list")
def rules_list(
    config: Optional[str] = typer.Option(None, "--config", "-c", help="Path to .gitsafe.toml"),
    format: str = typer.Option("terminal", "--format", "-f", help="Output format: terminal | json"),
) -> None:
    """List all built-in and custom detection rules."""
    if format not in ("terminal", "json"):
        console.print(f"[bold red]Invalid format:[/bold red] {format}")
        raise typer.Exit(code=2)

    repo_root = _resolve_repo_root()
    _, registry = _load_cfg_and_registry(repo_root, config)
    all_rules = registry.all_rules

    if format == "json":
        payload = [
            {
                "id": r.id,
                "name": r.name,
                "category": r.category,
                "severity": r.severity,
                "type": "file" if r.is_file_rule else ("entropy" if r.is_entropy_rule else "regex"),
                "source": "custom" if registry.is_custom(r.id) else "builtin",
                "enabled": r.enabled,
            }
            for r in all_rules
        ]
        print(json.dumps(payload, indent=2))
        return

    table = Table(title=f"GitSafe Rules ({len(all_rules)})", border_style="dim")
    table.add_column("ID", style="cyan")
    table.add_column("Severity")
    table.add_column("Category")
    table.add_column("Type")
    table.add_column("Source")
    table.add_column("Enabled", justify="center")

    for r in all_rules:
        rtype = "file" if r.is_file_rule else ("entropy" if r.is_entropy_rule else "regex")
        source = "custom" if registry.is_custom(r.id) else "builtin"
        enabled_str = "[green]yes[/green]" if r.enabled else "[red]no[/red]"
        table.add_row(r.id, r.severity, r.category, rtype, source, enabled_str)

    console.print(table)


@rules_app.command("test")
def rules_test(
    target: str = typer.Argument(..., help="File path or raw text string to test"),
    rule_id: Optional[str] = typer.Option(None, "--rule", "-r", help="Test only a specific rule ID"),
    config: Optional[str] = typer.Option(None, "--config", "-c", help="Path to .gitsafe.toml"),
) -> None:
    """Test enabled rules (or a specific rule) against a file or string."""
    from gitsafe.findings.redactor import redact
    from gitsafe.git.models import DiffFile, DiffLine, FileStatus, LineType
    from gitsafe.rules.registry import RuleRegistry
    from gitsafe.scanner.engine import scan_items

    repo_root = _resolve_repo_root()
    cfg, registry = _load_cfg_and_registry(repo_root, config)

    if rule_id is not None:
        selected = registry.get(rule_id)
        if selected is None:
            console.print(f"[bold red]Unknown rule ID:[/bold red] {rule_id}")
            raise typer.Exit(code=2)
        test_registry = RuleRegistry()
        test_registry.register(selected)
        selected.enabled = True
    else:
        test_registry = registry

    target_path = Path(target)
    if target_path.is_file():
        filepath = target_path.name
        content = target_path.read_text(encoding="utf-8", errors="replace")
        items = [DiffFile(path=filepath, status=FileStatus.ADDED)]
        for i, line in enumerate(content.splitlines(), 1):
            items.append(DiffLine(file=filepath, line_no=i, content=line, line_type=LineType.ADDED))
    else:
        items = [
            DiffLine(file="<input>", line_no=1, content=target, line_type=LineType.ADDED)
        ]

    result = scan_items(items, cfg, test_registry, repo_root, use_baseline=False)
    if not result.findings:
        console.print("[green]No rules matched.[/green]")
        return

    console.print(f"[bold]{len(result.findings)} match(es):[/bold]")
    for f in result.findings:
        masked = redact(f.matched_value, cfg.redaction, ci_mode=False)
        console.print(
            f"  [cyan]{f.rule_id}[/cyan] ({f.severity}) "
            f"{f.file}:{f.line_no} -> {masked}"
        )


# ── doctor ────────────────────────────────────────────────────────────────────


@app.command()
def doctor() -> None:
    """Check GitSafe installation, repository config, hooks, and custom rules."""
    from gitsafe.config.loader import ConfigError, find_config_file, load_config
    from gitsafe.findings.baseline import Baseline
    from gitsafe.git.adapter import GitError, get_git_version, get_repo_root
    from gitsafe.hooks.installer import is_hook_installed
    from gitsafe.rules.registry import RuleRegistry
    from gitsafe.scanner.suppression import GitSafeIgnore

    healthy = True

    try:
        git_ver = get_git_version()
        console.print(f"[green]✓[/green] git: {git_ver}")
    except GitError as exc:
        console.print(f"[red]✗[/red] git: {exc}")
        raise typer.Exit(code=1) from exc

    try:
        repo_root = get_repo_root()
        console.print(f"[green]✓[/green] repo root: {repo_root}")
    except GitError as exc:
        console.print(f"[red]✗[/red] repo root: {exc}")
        raise typer.Exit(code=1) from exc

    installed, hook_path = is_hook_installed(repo_root)
    if installed:
        console.print(f"[green]✓[/green] pre-commit hook: installed at {hook_path}")
    else:
        console.print("[yellow]![/yellow] pre-commit hook: not installed (run 'gitsafe install')")

    cfg_path = find_config_file(repo_root)
    cfg = None
    try:
        cfg = load_config(repo_root)
        if cfg_path:
            console.print(f"[green]✓[/green] config: valid ({cfg_path.name})")
        else:
            console.print("[dim]• config: using defaults (no .gitsafe.toml)[/dim]")
    except ConfigError as exc:
        console.print(f"[red]✗[/red] config: {exc}")
        healthy = False

    ignore_path = repo_root / ".gitsafeignore"
    if ignore_path.is_file():
        gi = GitSafeIgnore.from_file(ignore_path)
        count = len(gi._global_patterns) + sum(len(v) for v in gi._rule_patterns.values())
        console.print(f"[green]✓[/green] .gitsafeignore: {count} pattern(s)")
    else:
        console.print("[dim]• .gitsafeignore: not present[/dim]")

    rules_dir = repo_root / ".gitsafe-rules"
    if rules_dir.is_dir():
        try:
            reg = RuleRegistry()
            loaded = reg.load_custom_rules(rules_dir)
            console.print(f"[green]✓[/green] custom rules: {loaded} rule(s) valid")
        except ConfigError as exc:
            console.print(f"[red]✗[/red] custom rules: {exc}")
            healthy = False
    else:
        console.print("[dim]• custom rules: no .gitsafe-rules/ directory[/dim]")

    baseline_rel = (cfg.ignore.baseline if cfg else ".gitsafe-baseline.json") or ""
    if baseline_rel:
        bl_path = repo_root / baseline_rel
        if bl_path.is_file():
            try:
                bl = Baseline.load(bl_path)
                console.print(f"[green]✓[/green] baseline: {len(bl)} entry(ies) in {baseline_rel}")
            except ConfigError as exc:
                console.print(f"[red]✗[/red] baseline: {exc}")
                healthy = False
        else:
            console.print(f"[dim]• baseline: not present ({baseline_rel})[/dim]")

    if not healthy:
        raise typer.Exit(code=1)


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
