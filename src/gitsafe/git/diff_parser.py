"""Unified diff parser.

Yields DiffFile, FileSkipped, and DiffLine (added lines) objects.
Handles BOM, CRLF, binary markers, renames, copies, mode-only changes,
submodule pointers, and hunk header variations.
"""

from __future__ import annotations

import re
from typing import Generator, List, Optional, Tuple

from gitsafe.git.models import DiffFile, DiffLine, FileSkipped, FileStatus, LineType

# --- Regex patterns for diff parsing ---

_DIFF_HEADER_RE = re.compile(r"^diff --git (.+)$")
_QUOTED_PAIR_RE = re.compile(r'^"a/((?:[^"\\]|\\.)*)" "b/((?:[^"\\]|\\.)*)"$')
_UNQUOTED_PAIR_RE = re.compile(r"^a/(.*?) b/(.*)$")
_HUNK_HEADER_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")
_BINARY_RE = re.compile(r"^Binary files .* and .* differ$")
_RENAME_FROM_RE = re.compile(r"^rename from (.+)$")
_RENAME_TO_RE = re.compile(r"^rename to (.+)$")
_COPY_FROM_RE = re.compile(r"^copy from (.+)$")
_COPY_TO_RE = re.compile(r"^copy to (.+)$")
_SUBPROJECT_RE = re.compile(r"^[+-]?Subproject commit [0-9a-f]+$")
_NO_NEWLINE_RE = re.compile(r"^\\ No newline at end of file$")
_FILE_HEADER_OLD = re.compile(r"^--- (?:a/|/dev/null)")
_FILE_HEADER_NEW = re.compile(r"^\+\+\+ (?:b/|/dev/null)")
_SIMILARITY_RE = re.compile(r"^(?:similarity|dissimilarity) index \d+%$")
_OLD_MODE_RE = re.compile(r"^old mode \d+$")
_NEW_MODE_RE = re.compile(r"^new mode \d+$")
_DELETED_FILE_RE = re.compile(r"^deleted file mode \d+$")
_NEW_FILE_RE = re.compile(r"^new file mode \d+$")
_INDEX_RE = re.compile(r"^index [0-9a-f]+\.\.[0-9a-f]+(?:\s+(\d+))?")
_COMMIT_MARKER_RE = re.compile(r"^GITSAFE_COMMIT:([0-9a-fA-F]{7,40})$")


def _strip_bom(line: str) -> str:
    """Remove UTF-8 BOM if present."""
    return line.lstrip("\ufeff")


def _parse_diff_paths(rest: str) -> Optional[Tuple[str, str]]:
    """Extract (old_path, new_path) from the suffix of a ``diff --git`` line."""
    if qm := _QUOTED_PAIR_RE.match(rest):
        return (
            qm.group(1).encode("utf-8").decode("unicode_escape"),
            qm.group(2).encode("utf-8").decode("unicode_escape"),
        )
    if um := _UNQUOTED_PAIR_RE.match(rest):
        return um.group(1), um.group(2)
    return None


class DiffParser:
    """Parse unified diff text and yield DiffLine / DiffFile / FileSkipped objects."""

    def __init__(self, diff_text: str) -> None:
        if not diff_text:
            self._lines: List[str] = []
        else:
            lines = diff_text.split("\n")
            if lines and lines[-1] == "":
                lines.pop()
            self._lines = [line.rstrip("\r") for line in lines]

    def parse(self) -> Generator[DiffLine | FileSkipped | DiffFile, None, None]:
        """Yield DiffFile, FileSkipped, and DiffLine items."""
        idx = 0
        total = len(self._lines)
        current_commit: Optional[str] = None
        current_file: Optional[str] = None
        line_no = 0
        in_hunk = False
        is_submodule = False

        while idx < total:
            raw_line = self._lines[idx]

            if cm := _COMMIT_MARKER_RE.match(raw_line):
                current_commit = cm.group(1)
                current_file = None
                in_hunk = False
                is_submodule = False
                idx += 1
                continue

            # --- diff --git header → new file context ---
            m = _DIFF_HEADER_RE.match(raw_line)
            if m:
                paths = _parse_diff_paths(m.group(1))
                if paths is None:
                    idx += 1
                    continue

                old_file, current_file = paths
                in_hunk = False
                is_rename = False
                is_mode_only = False
                is_deleted = False
                is_new = False
                is_binary = False
                is_submodule = False
                idx += 1

                # Parse sub-headers (index, mode changes, renames/copies, new/deleted file)
                while idx < total:
                    sub = self._lines[idx]
                    if im := _INDEX_RE.match(sub):
                        if im.group(1) == "160000":
                            is_submodule = True
                        idx += 1
                        continue
                    if _SIMILARITY_RE.match(sub):
                        idx += 1
                        continue
                    if _OLD_MODE_RE.match(sub):
                        is_mode_only = True
                        idx += 1
                        continue
                    if _NEW_MODE_RE.match(sub):
                        idx += 1
                        continue
                    if _DELETED_FILE_RE.match(sub):
                        is_deleted = True
                        idx += 1
                        continue
                    if _NEW_FILE_RE.match(sub):
                        is_new = True
                        idx += 1
                        continue
                    if rm := _RENAME_FROM_RE.match(sub):
                        old_file = rm.group(1)
                        is_rename = True
                        idx += 1
                        continue
                    if rt := _RENAME_TO_RE.match(sub):
                        current_file = rt.group(1)
                        is_rename = True
                        idx += 1
                        continue
                    if cf := _COPY_FROM_RE.match(sub):
                        old_file = cf.group(1)
                        idx += 1
                        continue
                    if ct := _COPY_TO_RE.match(sub):
                        current_file = ct.group(1)
                        idx += 1
                        continue
                    if _BINARY_RE.match(sub):
                        is_binary = True
                        idx += 1
                        continue
                    break

                if is_binary:
                    yield FileSkipped(path=current_file, reason="binary")
                    current_file = None
                    continue
                if is_mode_only and not self._has_hunks_ahead(idx, total):
                    yield FileSkipped(path=current_file, reason="mode_only")
                    current_file = None
                    continue

                if is_deleted:
                    status = FileStatus.DELETED
                elif is_rename:
                    status = FileStatus.RENAMED
                elif is_new:
                    status = FileStatus.ADDED
                else:
                    status = FileStatus.MODIFIED

                yield DiffFile(
                    path=current_file,
                    old_path=old_file if is_rename else None,
                    status=status,
                    commit=current_commit,
                )
                continue

            # --- File headers (--- a/ and +++ b/) outside hunks → skip ---
            if not in_hunk and (_FILE_HEADER_OLD.match(raw_line) or _FILE_HEADER_NEW.match(raw_line)):
                idx += 1
                continue

            # --- Hunk header ---
            hm = _HUNK_HEADER_RE.match(raw_line)
            if hm:
                in_hunk = True
                line_no = int(hm.group(1))
                idx += 1
                continue

            # --- Subproject commit lines (submodules only) → skip ---
            if is_submodule and _SUBPROJECT_RE.match(raw_line):
                idx += 1
                continue

            # --- "\ No newline at end of file" → skip ---
            if _NO_NEWLINE_RE.match(raw_line):
                idx += 1
                continue

            # --- Content lines ---
            if current_file is not None and in_hunk:
                if raw_line.startswith("+"):
                    yield DiffLine(
                        file=current_file,
                        line_no=line_no,
                        content=_strip_bom(raw_line[1:]),
                        line_type=LineType.ADDED,
                        commit=current_commit,
                    )
                    line_no += 1
                elif raw_line.startswith(" "):
                    line_no += 1

            idx += 1

    def _has_hunks_ahead(self, idx: int, total: int) -> bool:
        """Check if there are hunk headers ahead for the current file."""
        while idx < total:
            line = self._lines[idx]
            if _DIFF_HEADER_RE.match(line):
                return False
            if _HUNK_HEADER_RE.match(line):
                return True
            idx += 1
        return False
