"""Git subprocess wrapper — staged diff, CI diff, untracked files."""

from __future__ import annotations

import subprocess
from pathlib import Path
from typing import Optional, Tuple


class GitError(Exception):
    """Raised when git is unavailable or returns an unexpected error."""


def _run_git(args: list[str], cwd: Path, timeout: int = 30) -> str:
    """Run a git command and return stdout. Raises GitError on failure."""
    try:
        result = subprocess.run(
            ["git", *args],
            cwd=cwd,
            capture_output=True,
            text=True,
            timeout=timeout,
            encoding="utf-8",
            errors="replace",
        )
    except FileNotFoundError as exc:
        raise GitError("git is not installed or not on PATH") from exc
    except subprocess.TimeoutExpired as exc:
        raise GitError(f"git command timed out after {timeout}s: git {' '.join(args)}") from exc

    if result.returncode != 0:
        stderr = result.stderr.strip()
        raise GitError(f"git error: {stderr or f'exit code {result.returncode}'}")
    return result.stdout


def get_repo_root(cwd: Optional[Path] = None) -> Path:
    """Return the root of the current git repository."""
    cwd = cwd or Path.cwd()
    out = _run_git(["rev-parse", "--show-toplevel"], cwd=cwd)
    return Path(out.strip())


def get_staged_diff(repo_root: Path) -> str:
    """Return the unified diff of staged changes (--cached)."""
    return _run_git(
        ["-c", "core.quotePath=false", "diff", "--cached", "--unified=0", "--no-color"],
        cwd=repo_root,
    )


def get_ci_diff(repo_root: Path, base: str, head: str) -> str:
    """Return the unified diff between two commits (CI mode)."""
    return _run_git(
        [
            "-c",
            "core.quotePath=false",
            "diff",
            f"{base}..{head}",
            "--unified=0",
            "--no-color",
            "--",
        ],
        cwd=repo_root,
    )


def get_untracked_files(repo_root: Path) -> list[str]:
    """Return list of untracked file paths."""
    output = _run_git(
        ["-c", "core.quotePath=false", "ls-files", "--others", "--exclude-standard", "-z"],
        cwd=repo_root,
    )
    return [path for path in output.split("\0") if path]


def read_untracked_file(
    repo_root: Path, filepath: str, max_bytes: int
) -> Tuple[Optional[str], Optional[str]]:
    """Safely read an untracked file, skipping oversized, binary, or non-regular files.

    Returns ``(content, skip_reason)``.
    """
    path = repo_root / filepath
    try:
        if not path.is_file():
            return None, "unreadable"
        size = path.stat().st_size
        if max_bytes > 0 and size > max_bytes:
            return None, "oversized"
        raw = path.read_bytes()
    except OSError:
        return None, "unreadable"

    if b"\x00" in raw[:8192]:
        return None, "binary"
    return raw.decode("utf-8", errors="replace"), None
