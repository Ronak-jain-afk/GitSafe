"""Core scan engine — orchestrates the full pipeline.

Exception safety: the scan loop wraps all operations so that matched
secret values never leak into tracebacks or error messages.
"""

from __future__ import annotations

import re
import time
from fnmatch import fnmatch
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Tuple, Union

from gitsafe.config.schema import DEFAULT_IGNORE_GLOBS, GitSafeConfig
from gitsafe.findings.aggregator import deduplicate
from gitsafe.findings.baseline import Baseline
from gitsafe.findings.models import RawFinding, ScanResult
from gitsafe.git.diff_parser import DiffParser
from gitsafe.git.models import DiffFile, DiffLine, FileSkipped, FileStatus, LineType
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


def _matches_ignore_globs(
    filepath: str, basename: str, globs: Iterable[str]
) -> bool:
    """Return True if *filepath* matches any ignore glob (matches basename if no '/')."""
    for pattern in globs:
        if "/" in pattern:
            if fnmatch(filepath, pattern):
                return True
        elif fnmatch(filepath, pattern) or fnmatch(basename, pattern):
            return True
    return False


def _is_baselined(
    baseline: Baseline,
    baseline_name: str,
    rule_id: str,
    filepath: str,
    line_no: int,
    matched_value: str,
    suppressions: List[Suppression],
) -> bool:
    """Record a baseline suppression and return True if matched in *baseline*."""
    if len(baseline) and baseline.contains(rule_id, filepath, matched_value):
        suppressions.append(
            Suppression(
                rule_id=rule_id,
                file=filepath,
                line_no=line_no,
                reason="baseline",
                source=baseline_name,
            )
        )
        return True
    return False


def scan(
    diff_text: str,
    config: GitSafeConfig,
    registry: RuleRegistry,
    repo_root: Path,
    *,
    ci_mode: bool = False,
    use_baseline: bool = True,
) -> ScanResult:
    """Execute the full scan pipeline on *diff_text*. Returns a ScanResult."""
    parser = DiffParser(diff_text)
    return scan_items(
        parser.parse(),
        config,
        registry,
        repo_root,
        ci_mode=ci_mode,
        use_baseline=use_baseline,
    )


def scan_items(
    items: Iterable[DiffItem],
    config: GitSafeConfig,
    registry: RuleRegistry,
    repo_root: Path,
    *,
    ci_mode: bool = False,
    use_baseline: bool = True,
) -> ScanResult:
    """Execute the full scan pipeline on an iterable of DiffItems."""
    start = time.perf_counter()

    global_allowlist = [
        re.compile(p, re.IGNORECASE) for p in config.allowlist.patterns
    ]
    ignorefile = GitSafeIgnore.from_file(repo_root / ".gitsafeignore")
    baseline_name = config.ignore.baseline or ""
    baseline = (
        Baseline.load(repo_root / baseline_name)
        if (use_baseline and baseline_name)
        else Baseline()
    )
    ignore_globs: List[str] = list(config.ignore.files)
    if config.ignore.use_default_ignores:
        ignore_globs.extend(DEFAULT_IGNORE_GLOBS)
    max_diff_bytes = config.scan.max_file_size_kb * 1024
    max_line_len = config.scan.max_line_length

    regex_rules = [
        r
        for r in registry.content_rules()
        if not r.is_entropy_rule and r.compiled_pattern is not None
    ]
    entropy_rule = registry.get("HIGH_ENTROPY_STRING")
    run_entropy = config.entropy.enabled and (
        entropy_rule is None or entropy_rule.enabled
    )

    # Group items by (commit, filepath) while preserving encounter order.
    file_groups: Dict[Tuple[Optional[str], str], List[DiffItem]] = {}
    skipped_files: List[str] = []

    for item in items:
        if isinstance(item, FileSkipped):
            skipped_files.append(f"{item.path} ({item.reason})")
            continue
        filepath = item.path if isinstance(item, DiffFile) else item.file
        file_groups.setdefault((item.commit, filepath), []).append(item)

    all_raw_findings: List[RawFinding] = []
    all_suppressions: List[Suppression] = []
    scanned_files_count = 0
    max_findings = config.ci.max_findings
    circuit_broken = False
    suppression_checker = SuppressionChecker()

    try:
        for (commit_sha, filepath), file_items in file_groups.items():
            basename = Path(filepath).name
            if _matches_ignore_globs(filepath, basename, ignore_globs):
                skipped_files.append(f"{filepath} (ignored)")
                continue
            if ignorefile.is_ignored(filepath):
                skipped_files.append(f"{filepath} (gitsafeignore)")
                continue

            file_metas = [i for i in file_items if isinstance(i, DiffFile)]
            is_deleted = bool(file_metas) and all(
                m.status == FileStatus.DELETED for m in file_metas
            )
            added_lines: List[Tuple[int, str]] = [
                (i.line_no, i.content)
                for i in file_items
                if isinstance(i, DiffLine) and i.line_type == LineType.ADDED
            ]

            if max_diff_bytes > 0 and added_lines:
                total_bytes = sum(
                    len(content.encode("utf-8")) for _, content in added_lines
                )
                if total_bytes > max_diff_bytes:
                    skipped_files.append(f"{filepath} (oversized)")
                    continue

            if not is_deleted or added_lines:
                scanned_files_count += 1

            # --- File-pattern rules (skip deleted files) ---
            if file_metas and not is_deleted:
                for rule in registry.match_file_patterns(filepath):
                    if _match_rule_allowlist(basename, rule):
                        continue
                    if ignorefile.is_ignored(filepath, rule.id):
                        all_suppressions.append(
                            Suppression(
                                rule_id=rule.id,
                                file=filepath,
                                line_no=0,
                                reason="gitsafeignore",
                                source=".gitsafeignore",
                            )
                        )
                        continue
                    if _is_baselined(
                        baseline,
                        baseline_name,
                        rule.id,
                        filepath,
                        0,
                        basename,
                        all_suppressions,
                    ):
                        continue
                    all_raw_findings.append(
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
                            commit=commit_sha,
                        )
                    )
                    if max_findings is not None and len(all_raw_findings) >= max_findings:
                        circuit_broken = True
                        break

            if circuit_broken or not added_lines:
                if circuit_broken:
                    break
                continue

            # --- Line-content rules ---
            suppression_checker.register_lines(filepath, added_lines)
            active_regex_rules = [
                r for r in regex_rules if not ignorefile.is_ignored(filepath, r.id)
            ]
            entropy_ignored = ignorefile.is_ignored(filepath, "HIGH_ENTROPY_STRING")

            scanned_any_line = False
            for line_no, line_content in added_lines:
                if max_line_len > 0 and len(line_content) > max_line_len:
                    continue
                scanned_any_line = True
                for rule in active_regex_rules:
                    cp = rule.compiled_pattern
                    assert cp is not None
                    hit_critical = False
                    for m in cp.finditer(line_content):
                        matched = (
                            m.group("secret")
                            if "secret" in m.groupdict()
                            else m.group(0)
                        )
                        allowlist_subject = (
                            m.group(0) if rule.allowlist_target == "match" else matched
                        )
                        if _match_rule_allowlist(
                            allowlist_subject, rule
                        ) or _match_global_allowlist(matched, global_allowlist):
                            continue

                        sup = suppression_checker.is_suppressed(
                            filepath, line_no, rule.id
                        )
                        if sup is not None:
                            all_suppressions.append(sup)
                            continue

                        if _is_baselined(
                            baseline,
                            baseline_name,
                            rule.id,
                            filepath,
                            line_no,
                            matched,
                            all_suppressions,
                        ):
                            continue

                        all_raw_findings.append(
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
                                commit=commit_sha,
                            )
                        )
                        if rule.severity == "critical":
                            hit_critical = True
                        if max_findings is not None and len(all_raw_findings) >= max_findings:
                            circuit_broken = True
                            break

                    if circuit_broken or (config.scan.early_exit and hit_critical):
                        break

                if circuit_broken:
                    break

                # --- Entropy ---
                if run_entropy and not entropy_ignored:
                    hits = find_high_entropy(
                        line_content,
                        config.entropy.min_entropy,
                        config.entropy.min_length,
                        hex_min_entropy=config.entropy.hex_min_entropy,
                        filter_false_positives=config.entropy.filter_false_positives,
                        require_keyword=config.entropy.require_keyword,
                    )
                    for candidate, entropy_val in hits:
                        if _match_global_allowlist(candidate, global_allowlist):
                            continue
                        sup = suppression_checker.is_suppressed(
                            filepath, line_no, "HIGH_ENTROPY_STRING"
                        )
                        if sup is not None:
                            all_suppressions.append(sup)
                            continue

                        if _is_baselined(
                            baseline,
                            baseline_name,
                            "HIGH_ENTROPY_STRING",
                            filepath,
                            line_no,
                            candidate,
                            all_suppressions,
                        ):
                            continue

                        all_raw_findings.append(
                            RawFinding(
                                rule_id="HIGH_ENTROPY_STRING",
                                rule_name=entropy_rule.name if entropy_rule else "High-Entropy String",
                                severity=entropy_rule.severity if entropy_rule else "medium",
                                category=entropy_rule.category if entropy_rule else "sensitive",
                                file=filepath,
                                line_no=line_no,
                                matched_value=candidate,
                                description=f"Shannon entropy {entropy_val:.2f} bits",
                                detection_method="entropy",
                                entropy_value=entropy_val,
                                commit=commit_sha,
                            )
                        )
                        if max_findings is not None and len(all_raw_findings) >= max_findings:
                            circuit_broken = True
                            break

                if circuit_broken:
                    break

            if not scanned_any_line and not circuit_broken:
                skipped_files.append(f"{filepath} (line_too_long)")

            if circuit_broken:
                break

    except ScanError:
        raise
    except Exception as exc:
        raw_findings_count = len(all_raw_findings)
        all_raw_findings.clear()
        raise ScanError(
            f"Internal scanner error after {raw_findings_count} findings: {exc}. "
            "Secrets have been scrubbed from this error."
        ) from exc

    findings = deduplicate(all_raw_findings, config.scan.fail_on)
    blocked = circuit_broken or any(f.is_blocking for f in findings)
    elapsed = (time.perf_counter() - start) * 1000

    return ScanResult(
        findings=findings,
        suppressed=all_suppressions,
        skipped_files=skipped_files,
        scanned_files=scanned_files_count,
        blocked=blocked,
        scan_duration_ms=round(elapsed, 2),
    )
