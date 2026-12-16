"""Tests for the git subprocess adapter and safe file reading."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from gitsafe.git.adapter import (
    GitError,
    get_ci_diff,
    get_git_version,
    get_history_diff,
    get_pre_push_diff,
    get_tracked_files,
    get_untracked_files,
    read_repo_file,
)


class TestGitAdapter:
    def test_non_git_directory_raises_git_error(self, tmp_path: Path):
        with pytest.raises(GitError):
            get_tracked_files(tmp_path)

    def test_bad_ci_ref_raises_git_error(self, tmp_git_repo: Path):
        with pytest.raises(GitError):
            get_ci_diff(tmp_git_repo, "nonexistent_ref_1", "HEAD")

    def test_get_git_version(self, tmp_git_repo: Path):
        ver = get_git_version(tmp_git_repo)
        assert "git version" in ver.lower()

    def test_tracked_and_untracked_files(self, tmp_git_repo: Path):
        (tmp_git_repo / "sub").mkdir()
        (tmp_git_repo / "sub" / "a b.py").write_text("x = 1\n")
        (tmp_git_repo / "new.py").write_text("y = 2\n")
        subprocess.run(
            ["git", "add", "sub/a b.py"],
            cwd=tmp_git_repo,
            capture_output=True,
            check=True,
        )
        subprocess.run(
            ["git", "commit", "-m", "add spaced file"],
            cwd=tmp_git_repo,
            capture_output=True,
            check=True,
        )

        tracked = get_tracked_files(tmp_git_repo)
        assert "sub/a b.py" in tracked
        assert "new.py" not in tracked

        untracked = get_untracked_files(tmp_git_repo)
        assert untracked == ["new.py"]

    def test_history_and_pre_push_diff(self, tmp_git_repo: Path):
        (tmp_git_repo / "a.py").write_text('K = "AKIAIOSFODNN7REAL123"\n')
        subprocess.run(["git", "add", "a.py"], cwd=tmp_git_repo, capture_output=True, check=True)
        subprocess.run(
            ["git", "commit", "-m", "commit a"],
            cwd=tmp_git_repo,
            capture_output=True,
            check=True,
        )
        hist = get_history_diff(tmp_git_repo)
        assert "GITSAFE_COMMIT:" in hist
        assert "AKIAIOSFODNN7REAL123" in hist

        # With no remote configured, pre-push diff still scans unpushed local commits
        pre_push = get_pre_push_diff(tmp_git_repo)
        assert "AKIAIOSFODNN7REAL123" in pre_push

    def test_read_repo_file_guards(self, tmp_git_repo: Path):
        (tmp_git_repo / "ok.txt").write_text("hello")
        (tmp_git_repo / "bin.dat").write_bytes(b"\x89PNG\r\n\x1a\n\x00\x01")
        (tmp_git_repo / "big.txt").write_text("a" * 2048)

        text, reason = read_repo_file(tmp_git_repo, "ok.txt", 1024)
        assert text == "hello" and reason is None

        text_b, reason_b = read_repo_file(tmp_git_repo, "bin.dat", 1024)
        assert text_b is None and reason_b == "binary"

        text_o, reason_o = read_repo_file(tmp_git_repo, "big.txt", 1024)
        assert text_o is None and reason_o == "oversized"

        text_m, reason_m = read_repo_file(tmp_git_repo, "missing.txt", 1024)
        assert text_m is None and reason_m == "unreadable"
