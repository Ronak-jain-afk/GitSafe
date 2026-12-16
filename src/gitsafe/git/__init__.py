"""Git interface layer — adapter, diff parsing, models."""

from gitsafe.git.adapter import (
    GitError,
    get_ci_diff,
    get_git_version,
    get_history_diff,
    get_pre_push_diff,
    get_repo_root,
    get_staged_diff,
    get_tracked_files,
    get_untracked_files,
    read_repo_file,
    read_untracked_file,
)
from gitsafe.git.diff_parser import DiffParser
from gitsafe.git.models import DiffFile, DiffLine, FileSkipped, FileStatus, LineType

__all__ = [
    "DiffFile",
    "DiffLine",
    "DiffParser",
    "FileSkipped",
    "FileStatus",
    "GitError",
    "LineType",
    "get_ci_diff",
    "get_git_version",
    "get_history_diff",
    "get_pre_push_diff",
    "get_repo_root",
    "get_staged_diff",
    "get_tracked_files",
    "get_untracked_files",
    "read_repo_file",
    "read_untracked_file",
]
