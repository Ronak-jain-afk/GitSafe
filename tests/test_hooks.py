"""Tests for git hook installation, removal, and core.hooksPath support."""

from __future__ import annotations

import subprocess
from pathlib import Path

from gitsafe.hooks.installer import install_hook, is_hook_installed, uninstall_hook


class TestHookInstaller:
    def test_install_and_uninstall_pre_commit(self, tmp_git_repo: Path):
        ok, _ = install_hook(tmp_git_repo)
        assert ok is True
        installed, hook_path = is_hook_installed(tmp_git_repo)
        assert installed is True
        assert hook_path is not None and hook_path.name == "pre-commit"
        assert "exec gitsafe scan" in hook_path.read_text()

        ok2, _ = uninstall_hook(tmp_git_repo)
        assert ok2 is True
        installed2, _ = is_hook_installed(tmp_git_repo)
        assert installed2 is False

    def test_install_and_uninstall_pre_push(self, tmp_git_repo: Path):
        ok, _ = install_hook(tmp_git_repo, hook_type="pre-push")
        assert ok is True
        installed, hook_path = is_hook_installed(tmp_git_repo, hook_type="pre-push")
        assert installed is True
        assert hook_path is not None and hook_path.name == "pre-push"
        assert "exec gitsafe scan --pre-push" in hook_path.read_text()

        ok2, _ = uninstall_hook(tmp_git_repo, hook_type="pre-push")
        assert ok2 is True
        installed2, _ = is_hook_installed(tmp_git_repo, hook_type="pre-push")
        assert installed2 is False

    def test_respects_core_hooks_path(self, tmp_git_repo: Path):
        custom_dir = tmp_git_repo / ".githooks"
        custom_dir.mkdir()
        subprocess.run(
            ["git", "config", "core.hooksPath", ".githooks"],
            cwd=tmp_git_repo,
            capture_output=True,
            check=True,
        )
        ok, _ = install_hook(tmp_git_repo, hook_type="pre-commit")
        assert ok is True
        assert (custom_dir / "pre-commit").is_file()
        installed, path = is_hook_installed(tmp_git_repo)
        assert installed is True
        assert path == custom_dir / "pre-commit"

    def test_refuses_foreign_hook_without_force(self, tmp_git_repo: Path):
        hook = tmp_git_repo / ".git" / "hooks" / "pre-push"
        hook.parent.mkdir(parents=True, exist_ok=True)
        hook.write_text("#!/bin/sh\necho foreign\n")

        ok, _ = install_hook(tmp_git_repo, hook_type="pre-push")
        assert ok is False

        ok_rm, _ = uninstall_hook(tmp_git_repo, hook_type="pre-push")
        assert ok_rm is False

        ok_force, _ = install_hook(tmp_git_repo, hook_type="pre-push", force=True)
        assert ok_force is True

    def test_invalid_hook_type_and_non_git_dir(self, tmp_path: Path):
        ok, msg = install_hook(tmp_path, hook_type="post-commit")
        assert ok is False
        assert "Unsupported hook type" in msg

        ok2, msg2 = install_hook(tmp_path)
        assert ok2 is False
        assert "Not a git repository" in msg2
