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


def get_tracked_files(
    repo_root: Path, paths: Optional[list[str]] = None
) -> list[str]:
    """Return list of tracked file paths, optionally filtered by *paths*."""
    args = ["-c", "core.quotePath=false", "ls-files", "-z"]
    if paths:
        args.append("--")
        args.extend(paths)
    output = _run_git(args, cwd=repo_root)
    return [path for path in output.split("\0") if path]


def get_untracked_files(
    repo_root: Path, paths: Optional[list[str]] = None
) -> list[str]:
    """Return list of untracked file paths, optionally filtered by *paths*."""
    args = ["-c", "core.quotePath=false", "ls-files", "--others", "--exclude-standard", "-z"]
    if paths:
        args.append("--")
        args.extend(paths)
    output = _run_git(args, cwd=repo_root)
    return [path for path in output.split("\0") if path]


def get_history_diff(
    repo_root: Path,
    *,
    since: Optional[str] = None,
    branch: Optional[str] = None,
    paths: Optional[list[str]] = None,
) -> str:
    """Return unified diff across git commit history with commit SHA markers."""
    args = [
        "-c",
        "core.quotePath=false",
        "log",
        "-p",
        "--unified=0",
        "--no-color",
        "--format=GITSAFE_COMMIT:%H",
    ]
    if since:
        args.append(f"--since={since}")
    args.append(branch or "HEAD")
    if paths:
        args.append("--")
        args.extend(paths)
    return _run_git(args, cwd=repo_root, timeout=120)


def get_git_version(cwd: Optional[Path] = None) -> str:
    """Return git version string (e.g. 'git version 2.43.0')."""
    return _run_git(["--version"], cwd=cwd or Path.cwd()).strip()


def get_pre_push_diff(repo_root: Path) -> str:
    """Return unified diff for local commits not yet pushed to upstream/remotes."""
    try:
        _run_git(
            ["rev-parse", "--abbrev-ref", "--symbolic-full-name", "@{u}"],
            cwd=repo_root,
        )
        rev_args = ["@{u}..HEAD"]
    except GitError:
        rev_args = ["HEAD", "--not", "--remotes"]

    return _run_git(
        [
            "-c",
            "core.quotePath=false",
            "log",
            "-p",
            "--unified=0",
            "--no-color",
            "--format=GITSAFE_COMMIT:%H",
            *rev_args,
        ],
        cwd=repo_root,
        timeout=120,
    )


def read_repo_file(
    repo_root: Path, filepath: str, max_bytes: int
) -> Tuple[Optional[str], Optional[str]]:
    """Safely read a repository file, skipping oversized, binary, or non-regular files.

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


read_untracked_file = read_repo_file
