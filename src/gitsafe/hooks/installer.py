"""Git hook installer — gitsafe install / uninstall (pre-commit and pre-push)."""

from __future__ import annotations

import subprocess
from pathlib import Path
from typing import Optional, Tuple

VALID_HOOKS = ("pre-commit", "pre-push")
_HOOK_MARKER = "# gitsafe-hook"


def _hook_script(hook_type: str) -> str:
    cmd = "exec gitsafe scan --pre-push" if hook_type == "pre-push" else "exec gitsafe scan"
    return (
        "#!/bin/sh\n"
        f"{_HOOK_MARKER}\n"
        "# Installed by gitsafe — https://github.com/Ronak-jain-afk/gitsafe\n"
        f"# To uninstall: gitsafe uninstall --hook {hook_type}\n\n"
        f"{cmd}\n"
    )


def _hooks_dir(repo_root: Path) -> Optional[Path]:
    """Return the hooks directory (respects core.hooksPath, worktrees, and submodules)."""
    try:
        res = subprocess.run(
            ["git", "rev-parse", "--git-path", "hooks"],
            cwd=repo_root,
            capture_output=True,
            text=True,
            timeout=10,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired):
        git_dir = repo_root / ".git"
        return (git_dir / "hooks") if git_dir.is_dir() else None

    if res.returncode != 0:
        return None
    raw_path = res.stdout.strip()
    if not raw_path:
        return None
    p = Path(raw_path)
    return p if p.is_absolute() else (repo_root / p)


def is_hook_installed(
    repo_root: Path, hook_type: str = "pre-commit"
) -> Tuple[bool, Optional[Path]]:
    """Check whether the gitsafe hook of *hook_type* is installed.

    Returns ``(installed, hook_path)``.
    """
    if hook_type not in VALID_HOOKS:
        return False, None
    hooks_dir = _hooks_dir(repo_root)
    if hooks_dir is None:
        return False, None
    hook_path = hooks_dir / hook_type
    if not hook_path.is_file():
        return False, hook_path
    content = hook_path.read_text(encoding="utf-8", errors="replace")
    return (_HOOK_MARKER in content), hook_path


def install_hook(
    repo_root: Path, *, hook_type: str = "pre-commit", force: bool = False
) -> Tuple[bool, str]:
    """Install gitsafe as a git hook (``pre-commit`` or ``pre-push``).

    Returns (success, message).
    """
    if hook_type not in VALID_HOOKS:
        return False, f"Unsupported hook type: {hook_type} (expected pre-commit or pre-push)"

    hooks_dir = _hooks_dir(repo_root)
    if hooks_dir is None:
        return False, f"Not a git repository: {repo_root}"

    hooks_dir.mkdir(parents=True, exist_ok=True)
    hook_path = hooks_dir / hook_type

    if hook_path.exists():
        content = hook_path.read_text(encoding="utf-8", errors="replace")
        if _HOOK_MARKER in content and not force:
            return True, f"gitsafe {hook_type} hook is already installed."
        if _HOOK_MARKER not in content and not force:
            return (
                False,
                f"A {hook_type} hook already exists at {hook_path}. "
                "Use --force to overwrite, or manually add 'gitsafe scan' to it.",
            )

    hook_path.write_text(_hook_script(hook_type), encoding="utf-8")
    try:
        hook_path.chmod(0o755)
    except OSError:
        pass  # Windows doesn't need chmod

    return True, f"Installed gitsafe {hook_type} hook at {hook_path}"


def uninstall_hook(
    repo_root: Path, *, hook_type: str = "pre-commit"
) -> Tuple[bool, str]:
    """Remove gitsafe git hook (``pre-commit`` or ``pre-push``).

    Returns (success, message).
    """
    if hook_type not in VALID_HOOKS:
        return False, f"Unsupported hook type: {hook_type} (expected pre-commit or pre-push)"

    hooks_dir = _hooks_dir(repo_root)
    if hooks_dir is None:
        return False, f"Not a git repository: {repo_root}"
    hook_path = hooks_dir / hook_type

    if not hook_path.exists():
        return True, f"No {hook_type} hook found — nothing to remove."

    content = hook_path.read_text(encoding="utf-8", errors="replace")
    if _HOOK_MARKER not in content:
        return False, f"{hook_type} hook exists but was not installed by gitsafe."

    hook_path.unlink()
    return True, f"Removed gitsafe {hook_type} hook from {hook_path}"
