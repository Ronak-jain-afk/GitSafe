"""Tests for the Rich terminal reporter."""

from __future__ import annotations

from gitsafe.config.schema import GitSafeConfig
from gitsafe.findings.models import Finding, ScanResult
from gitsafe.output import terminal


class TestTerminalReporter:
    def test_clean_render(self, capsys):
        terminal.render(ScanResult(scanned_files=2), GitSafeConfig())
        captured = capsys.readouterr()
        assert "No secrets detected" in captured.err
        assert "Files scanned:" in captured.err

    def test_findings_blocking_and_commit_column(self, capsys):
        finding = Finding(
            id="FINDING-001",
            rule_id="AWS_ACCESS_KEY",
            rule_name="AWS Access Key ID",
            severity="critical",
            category="key",
            file="app.py",
            line_no=7,
            matched_value="AKIAIOSFODNN7REAL123",
            description="AWS key",
            detection_methods=["regex"],
            commit="1234567890abcdef",
            is_blocking=True,
        )
        res = ScanResult(findings=[finding], scanned_files=1, blocked=True)
        terminal.render(res, GitSafeConfig(), ci_mode=True)
        captured = capsys.readouterr()
        assert "BLOCKED" in captured.err
        assert "1234567" in captured.err
        assert "[REDACTED]" in captured.err
        assert "AKIAIOSFODNN7REAL123" not in captured.err

    def test_findings_below_threshold_allowed(self, capsys):
        finding = Finding(
            id="FINDING-001",
            rule_id="STRIPE_PUBLISHABLE_KEY",
            rule_name="Stripe Publishable Key",
            severity="low",
            category="key",
            file="web.js",
            line_no=3,
            matched_value="pk_live_123456789012345678901234",
            description="Stripe pk",
            detection_methods=["regex"],
            is_blocking=False,
        )
        res = ScanResult(findings=[finding], scanned_files=1, blocked=False)
        terminal.render(res, GitSafeConfig(), show_summary=False)
        captured = capsys.readouterr()
        assert "below fail threshold" in captured.err
        assert "Files scanned:" not in captured.err
