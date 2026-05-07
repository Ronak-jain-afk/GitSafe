"""Core scan engine — orchestrates the full pipeline.

Exception safety: the scan loop wraps all operations so that matched
secret values never leak into tracebacks or error messages.
"""

from __future__ import annotations

import re
import time
from concurrent.futures import ThreadPoolExecutor
from fnmatch import fnmatch
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Tuple, Union

from gitsafe.config.schema import GitSafeConfig, severity_at_or_above
from gitsafe.findings.aggregator import deduplicate
from gitsafe.findings.models import Finding, RawFinding, ScanResult
from gitsafe.git.diff_parser import DiffParser
from gitsafe.git.models import DiffFile, DiffLine, FileSkipped, LineType
from gitsafe.rules.models import Rule
from gitsafe.rules.registry import RuleRegistry
from gitsafe.scanner.entropy import find_high_entropy
from gitsafe.scanner.suppression import (
    GitSafeIgnore,
    Suppression,
    SuppressionChecker,
)

DiffItem = Union[DiffFile, DiffLine, FileSkipped]


class ScanError(Exception):
    """Raised on internal scanner error (never contains secret values)."""


def _match_global_allowlist(text: str, patterns: List[re.Pattern[str]]) -> bool:
    """Return True if text matches any global allowlist pattern."""
    return any(p.search(text) for p in patterns)


def _match_rule_allowlist(text: str, rule: Rule) -> bool:
    """Return True if text matches the rule's own allowlist."""
    return any(p.search(text) for p in rule.compiled_allowlist)


def scan(
    diff_text: str,
    config: GitSafeConfig,
    registry: RuleRegistry,
    repo_root: Path,
    *,
    ci_mode: bool = False,
) -> ScanResult:
    """Execute the full scan pipeline on *diff_text*. Returns a ScanResult."""
    parser = DiffParser(diff_text)
    return scan_items(parser.parse(), config, registry, repo_root, ci_mode=ci_mode)


def scan_items(
    items: Iterable[DiffItem],
    config: GitSafeConfig,
    registry: RuleRegistry,
    repo_root: Path,
    *,
    ci_mode: bool = False,
) -> ScanResult:
    """Execute the full scan pipeline on an iterable of DiffItems."""
    start = time.perf_counter()

    # --- Pre-compile global allowlist patterns ---
    global_allowlist = [
        re.compile(p, re.IGNORECASE) for p in config.allowlist.patterns
    ]

    # --- Load .gitsafeignore ---
    ignorefile = GitSafeIgnore.from_file(repo_root / ".gitsafeignore")

    # --- Load ignore paths from config ---
    ignore_globs = config.ignore.files + config.ignore.paths

    # --- Content + file rules ---
    content_rules = registry.content_rules()
    file_rules = registry.file_rules()

    # --- Pre-scan for inline suppressions ---
    diff_items = list(items)
    file_lines: Dict[str, List[Tuple[int, str]]] = {}
    for item in diff_items:
        if isinstance(item, DiffLine) and item.line_type == LineType.ADDED:
            file_lines.setdefault(item.file, []).append((item.line_no, item.content))

    suppression_checker = SuppressionChecker()
    for file, lines in file_lines.items():
        suppression_checker.register_lines(file, lines)

    # --- Group items by file ---
    # We maintain order by using the first appearance of a file to group everything related to it.
    file_groups: Dict[str, List[DiffItem]] = {}
    files_order: List[str] = []
    skipped_items: List[FileSkipped] = []

    for item in diff_items:
        if isinstance(item, FileSkipped):
            skipped_items.append(item)
            continue
        
        filepath = item.path if isinstance(item, DiffFile) else item.file
        if filepath not in file_groups:
            files_order.append(filepath)
            file_groups[filepath] = []
        file_groups[filepath].append(item)

    # --- Parallel scan ---
    all_raw_findings: List[RawFinding] = []
    all_suppressions: List[Suppression] = []
    skipped_files: List[str] = [f"{s.path} ({s.reason})" for s in skipped_items]
    scanned_files_count = 0

    def process_file(filepath: str) -> Tuple[List[RawFinding], List[Suppression], Optional[str], bool]:
        """Process all items for a single file. Returns (findings, suppressions, skip_reason, was_scanned)."""
        findings: List[RawFinding] = []
        suppressions: List[Suppression] = []
        skip_reason: Optional[str] = None
        was_scanned = False
        is_ignored = False

        items = file_groups[filepath]
        
        for item in items:
            # --- DiffFile → metadata and file rules ---
            if isinstance(item, DiffFile):
                # Check ignore globs
                if any(fnmatch(filepath, g) for g in ignore_globs):
                    skip_reason = "ignored"
                    is_ignored = True
                    continue

                # Check .gitsafeignore (global)
                if ignorefile.is_ignored(filepath):
                    skip_reason = "gitsafeignore"
                    is_ignored = True
                    continue

                was_scanned = True

                # File-pattern rules
                basename = Path(filepath).name
                for rule in file_rules:
                    assert rule.file_patterns is not None
                    for pat in rule.file_patterns:
                        if fnmatch(basename, pat) or fnmatch(filepath, pat):
                            if _match_rule_allowlist(basename, rule):
                                break
                            findings.append(
                                RawFinding(
                                    rule_id=rule.id,
                                    rule_name=rule.name,
                                    severity=rule.severity,
                                    category=rule.category,
                                    file=filepath,
                                    line_no=0,
                                    matched_value=basename,
                                    description=rule.description,
                                    detection_method="file_pattern",
                                )
                            )
                            break
                continue

            # --- DiffLine (added lines only) ---
            if not isinstance(item, DiffLine) or item.line_type != LineType.ADDED:
                continue
            if is_ignored:
                continue

            was_scanned = True
            line_content = item.content
            line_no = item.line_no

            # --- Regex rules ---
            for rule in content_rules:
                if rule.is_entropy_rule:
                    continue
                cp = rule.compiled_pattern
                if cp is None:
                    continue

                m = cp.search(line_content)
                if m is None:
                    continue

                matched = m.group("secret") if "secret" in m.groupdict() else m.group(0)

                if _match_rule_allowlist(matched, rule) or _match_global_allowlist(matched, global_allowlist):
                    continue

                if ignorefile.is_ignored(filepath, rule.id):
                    continue

                sup = suppression_checker.is_suppressed(filepath, line_no, rule.id)
                if sup is not None:
                    suppressions.append(sup)
                    continue

                findings.append(
                    RawFinding(
                        rule_id=rule.id,
                        rule_name=rule.name,
                        severity=rule.severity,
                        category=rule.category,
                        file=filepath,
                        line_no=line_no,
                        matched_value=matched,
                        description=rule.description,
                        detection_method="regex",
                    )
                )
                if config.scan.early_exit and rule.severity == "critical":
                    break

            # --- Entropy ---
            if config.entropy.enabled:
                hits = find_high_entropy(line_content, config.entropy.min_entropy, config.entropy.min_length)
                for candidate, entropy_val in hits:
                    if _match_global_allowlist(candidate, global_allowlist):
                        continue
                    if ignorefile.is_ignored(filepath, "HIGH_ENTROPY_STRING"):
                        continue
                    sup = suppression_checker.is_suppressed(filepath, line_no, "HIGH_ENTROPY_STRING")
                    if sup is not None:
                        suppressions.append(sup)
                        continue

                    findings.append(
                        RawFinding(
                            rule_id="HIGH_ENTROPY_STRING",
                            rule_name="High-Entropy String",
                            severity="medium",
                            category="sensitive",
                            file=filepath,
                            line_no=line_no,
                            matched_value=candidate,
                            description=f"Shannon entropy {entropy_val:.2f} bits",
                            detection_method="entropy",
                            entropy_value=entropy_val,
                        )
                    )

        return findings, suppressions, skip_reason, was_scanned

    try:
        if len(files_order) > 3:
            with ThreadPoolExecutor() as executor:
                results = list(executor.map(process_file, files_order))
        else:
            results = [process_file(f) for f in files_order]

        for i, (findings, supps, skip, scanned) in enumerate(results):
            all_raw_findings.extend(findings)
            all_suppressions.extend(supps)
            if skip:
                skipped_files.append(f"{files_order[i]} ({skip})")
            if scanned:
                scanned_files_count += 1
            
            # Circuit-breaker (CI)
            if config.ci.max_findings is not None:
                if len(all_raw_findings) >= config.ci.max_findings:
                    break

    except ScanError:
        raise
    except Exception as exc:
        raw_findings_count = len(all_raw_findings)
        all_raw_findings.clear()
        raise ScanError(
            f"Internal scanner error after {raw_findings_count} findings: {exc}. "
            "Secrets have been scrubbed from this error."
        )

    # --- Dedup and severity gate ---
    findings = deduplicate(all_raw_findings, config.scan.fail_on)
    blocked = any(f.is_blocking for f in findings)

    elapsed = (time.perf_counter() - start) * 1000

    return ScanResult(
        findings=findings,
        suppressed=all_suppressions,
        skipped_files=skipped_files,
        scanned_files=scanned_files_count,
        blocked=blocked,
        scan_duration_ms=round(elapsed, 2),
    )
