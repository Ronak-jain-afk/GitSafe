"""Tests for output reporters and the redactor."""

import json

from gitsafe.config.schema import GitSafeConfig, RedactionConfig
from gitsafe.findings.models import Finding, ScanResult
from gitsafe.findings.redactor import redact
from gitsafe.output import json_report, sarif


def _make_result(findings=None) -> ScanResult:
    """Build a ScanResult with sample data."""
    if findings is None:
        findings = [
            Finding(
                id="FINDING-001",
                rule_id="AWS_ACCESS_KEY",
                rule_name="AWS Access Key ID",
                severity="critical",
                category="key",
                file="config/deploy.py",
                line_no=42,
                matched_value="AKIAIOSFODNN7REAL123",
                description="Detects AWS access key IDs.",
                detection_methods=["regex"],
            ),
        ]
    return ScanResult(
        findings=findings,
        suppressed=[],
        skipped_files=[],
        scanned_files=5,
        blocked=True,
        scan_duration_ms=15.3,
    )


class TestRedactor:
    def test_default_partial_reveal(self):
        cfg = RedactionConfig()
        assert redact("AKIAIOSFODNN7REAL123", cfg) == "AKIA...23"

    def test_custom_reveal(self):
        cfg = RedactionConfig(reveal_start=8, reveal_end=4)
        assert redact("AKIAIOSFODNN7REAL123", cfg) == "AKIAIOSF...L123"

    def test_full_redaction(self):
        cfg = RedactionConfig(full_redaction=True)
        assert redact("AKIAIOSFODNN7REAL123", cfg) == "[REDACTED]"

    def test_short_string(self):
        cfg = RedactionConfig(reveal_start=4, reveal_end=2)
        assert redact("abc", cfg) == "[REDACTED]"

    def test_ci_mode_default(self):
        cfg = RedactionConfig()
        assert redact("AKIAIOSFODNN7REAL123", cfg, ci_mode=True) == "[REDACTED]"


class TestJsonReport:
    def test_valid_json(self):
        result = _make_result()
        config = GitSafeConfig()
        output = json_report.render(result, config, ci_mode=True)
        data = json.loads(output)
        assert data["version"] == "1.0"
        assert data["total_findings"] == 1
        assert data["blocked"] is True

    def test_ci_mode_redaction(self):
        result = _make_result()
        config = GitSafeConfig()
        output = json_report.render(result, config, ci_mode=True)
        data = json.loads(output)
        assert data["findings"][0]["value"] == "[REDACTED]"

    def test_local_mode_partial(self):
        result = _make_result()
        config = GitSafeConfig()
        output = json_report.render(result, config, ci_mode=False)
        data = json.loads(output)
        assert data["findings"][0]["value"] != "[REDACTED]"
        assert "..." in data["findings"][0]["value"]

    def test_empty_result(self):
        result = ScanResult()
        config = GitSafeConfig()
        output = json_report.render(result, config)
        data = json.loads(output)
        assert data["total_findings"] == 0
        assert data["blocked"] is False


class TestSarifReport:
    def test_valid_sarif_structure(self):
        result = _make_result()
        output = sarif.render(result)
        data = json.loads(output)
        assert data["version"] == "2.1.0"
        assert len(data["runs"]) == 1
        assert len(data["runs"][0]["results"]) == 1

    def test_sarif_always_redacted(self):
        result = _make_result()
        output = sarif.render(result)
        data = json.loads(output)
        r = data["runs"][0]["results"][0]
        assert "[REDACTED]" in r["message"]["text"]
        snippet = r["locations"][0]["physicalLocation"]["region"]["snippet"]["text"]
        assert snippet == "[REDACTED]"

    def test_sarif_severity_mapping(self):
        result = _make_result()
        output = sarif.render(result)
        data = json.loads(output)
        assert data["runs"][0]["results"][0]["level"] == "error"  # critical → error

    def test_sarif_empty_result(self):
        result = ScanResult()
        output = sarif.render(result)
        data = json.loads(output)
        assert len(data["runs"][0]["results"]) == 0

    def test_sarif_fingerprints_and_rule_metadata(self):
        result = _make_result()
        output = sarif.render(result)
        data = json.loads(output)
        run = data["runs"][0]
        rule = run["tool"]["driver"]["rules"][0]
        res = run["results"][0]

        assert rule["helpUri"].startswith("https://github.com/Ronak-jain-afk/gitsafe")
        assert "secret" in rule["properties"]["tags"]
        fp = res["partialFingerprints"]["primaryLocationLineHash"]
        assert len(fp) == 64
        assert "AKIAIOSFODNN7REAL123" not in output
