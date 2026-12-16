"""Tests for the CLI commands."""

import json
import subprocess
from pathlib import Path

from typer.testing import CliRunner

from gitsafe.cli import app

runner = CliRunner()


class TestVersion:
    def test_version_flag(self):
        result = runner.invoke(app, ["--version"])
        assert result.exit_code == 0
        assert "gitsafe" in result.output


class TestInit:
    def test_creates_config(self, tmp_git_repo: Path, monkeypatch):
        monkeypatch.chdir(tmp_git_repo)
        result = runner.invoke(app, ["init"])
        assert result.exit_code == 0
        assert (tmp_git_repo / ".gitsafe.toml").exists()

    def test_refuses_overwrite(self, tmp_git_repo: Path, monkeypatch):
        monkeypatch.chdir(tmp_git_repo)
        (tmp_git_repo / ".gitsafe.toml").write_text("existing")
        result = runner.invoke(app, ["init"])
        assert result.exit_code == 1


class TestInstallUninstall:
    def test_install_creates_hook(self, tmp_git_repo: Path, monkeypatch):
        monkeypatch.chdir(tmp_git_repo)
        result = runner.invoke(app, ["install"])
        assert result.exit_code == 0
        hook = tmp_git_repo / ".git" / "hooks" / "pre-commit"
        assert hook.exists()
        assert "gitsafe" in hook.read_text()

    def test_uninstall_removes_hook(self, tmp_git_repo: Path, monkeypatch):
        monkeypatch.chdir(tmp_git_repo)
        runner.invoke(app, ["install"])
        result = runner.invoke(app, ["uninstall"])
        assert result.exit_code == 0
        hook = tmp_git_repo / ".git" / "hooks" / "pre-commit"
        assert not hook.exists()

    def test_install_refuses_existing(self, tmp_git_repo: Path, monkeypatch):
        monkeypatch.chdir(tmp_git_repo)
        hooks_dir = tmp_git_repo / ".git" / "hooks"
        hooks_dir.mkdir(parents=True, exist_ok=True)
        (hooks_dir / "pre-commit").write_text("#!/bin/sh\necho existing\n")
        result = runner.invoke(app, ["install"])
        assert result.exit_code == 1

    def test_install_force(self, tmp_git_repo: Path, monkeypatch):
        monkeypatch.chdir(tmp_git_repo)
        hooks_dir = tmp_git_repo / ".git" / "hooks"
        hooks_dir.mkdir(parents=True, exist_ok=True)
        (hooks_dir / "pre-commit").write_text("#!/bin/sh\necho existing\n")
        result = runner.invoke(app, ["install", "--force"])
        assert result.exit_code == 0


class TestScan:
    def test_no_staged_changes(self, tmp_git_repo: Path, monkeypatch):
        monkeypatch.chdir(tmp_git_repo)
        result = runner.invoke(app, ["scan"])
        assert result.exit_code == 0

    def test_no_staged_changes_json_format(self, tmp_git_repo: Path, monkeypatch, tmp_path: Path):
        monkeypatch.chdir(tmp_git_repo)
        out_file = tmp_path / "report.json"
        result = runner.invoke(app, ["scan", "--format", "json", "--output", str(out_file)])
        assert result.exit_code == 0
        data = json.loads(result.output)
        assert data["total_findings"] == 0
        assert out_file.exists()

    def test_no_staged_changes_sarif_output(self, tmp_git_repo: Path, monkeypatch, tmp_path: Path):
        monkeypatch.chdir(tmp_git_repo)
        out_file = tmp_path / "results.sarif"
        result = runner.invoke(app, ["scan", "--format", "sarif", "--output", str(out_file)])
        assert result.exit_code == 0
        assert out_file.exists()
        data = json.loads(out_file.read_text())
        assert data["version"] == "2.1.0"

    def test_ci_exit_zero_overrides_blocking(self, tmp_git_repo: Path, monkeypatch):
        monkeypatch.chdir(tmp_git_repo)
        monkeypatch.setenv("CI_GITSAFE_EXIT_ZERO", "1")
        (tmp_git_repo / "leak.py").write_text('API_KEY = "AKIAIOSFODNN7REAL123"\n')
        subprocess.run(["git", "add", "leak.py"], cwd=tmp_git_repo, capture_output=True)
        result = runner.invoke(app, ["scan"])
        assert result.exit_code == 0

    def test_ci_json_stdout_not_corrupted_by_annotations(self, tmp_git_repo: Path, monkeypatch):
        monkeypatch.chdir(tmp_git_repo)
        (tmp_git_repo / ".gitsafe.toml").write_text('[ci]\nannotation_format = "github"\n')
        (tmp_git_repo / "leak.py").write_text('API_KEY = "AKIAIOSFODNN7REAL123"\n')
        subprocess.run(["git", "add", "leak.py"], cwd=tmp_git_repo, capture_output=True)
        result = runner.invoke(app, ["scan", "--ci", "--format", "json"])
        assert result.exit_code == 1
        data = json.loads(result.output)
        assert data["blocked"] is True

    def test_clean_staged_file(self, tmp_git_repo: Path, monkeypatch):
        monkeypatch.chdir(tmp_git_repo)
        (tmp_git_repo / "clean.py").write_text("x = 1\n")
        subprocess.run(["git", "add", "clean.py"], cwd=tmp_git_repo, capture_output=True)
        result = runner.invoke(app, ["scan"])
        assert result.exit_code == 0

    def test_secret_blocks_commit(self, tmp_git_repo: Path, monkeypatch):
        monkeypatch.chdir(tmp_git_repo)
        (tmp_git_repo / "leak.py").write_text(
            'API_KEY = "AKIAIOSFODNN7REAL123"\n'
        )
        subprocess.run(["git", "add", "leak.py"], cwd=tmp_git_repo, capture_output=True)
        result = runner.invoke(app, ["scan"])
        assert result.exit_code == 1

    def test_dry_run(self, tmp_git_repo: Path, monkeypatch):
        monkeypatch.chdir(tmp_git_repo)
        (tmp_git_repo / "file.py").write_text("x = 1\n")
        subprocess.run(["git", "add", "file.py"], cwd=tmp_git_repo, capture_output=True)
        result = runner.invoke(app, ["scan", "--dry-run"])
        assert result.exit_code == 0
        assert "Dry run" in result.output

    def test_json_format(self, tmp_git_repo: Path, monkeypatch):
        monkeypatch.chdir(tmp_git_repo)
        (tmp_git_repo / "leak.py").write_text(
            'API_KEY = "AKIAIOSFODNN7REAL123"\n'
        )
        subprocess.run(["git", "add", "leak.py"], cwd=tmp_git_repo, capture_output=True)
        result = runner.invoke(app, ["scan", "--format", "json"])
        assert result.exit_code == 1
        import json
        data = json.loads(result.output)
        assert data["blocked"] is True

    def test_untracked_files(self, tmp_git_repo: Path, monkeypatch):
        monkeypatch.chdir(tmp_git_repo)
        (tmp_git_repo / "untracked.py").write_text(
            'AWS_KEY = "AKIAIOSFODNN7REAL123"\n'
        )
        # Not added to git
        result = runner.invoke(app, ["scan", "--untracked"])
        assert result.exit_code == 1
        assert "untracked.py" in result.output

    def test_scan_all_and_path(self, tmp_git_repo: Path, monkeypatch):
        monkeypatch.chdir(tmp_git_repo)
        (tmp_git_repo / "src").mkdir()
        (tmp_git_repo / "src" / "secret.py").write_text('K = "AKIAIOSFODNN7REAL123"\n')
        (tmp_git_repo / "docs.md").write_text("clean\n")
        subprocess.run(["git", "add", "."], cwd=tmp_git_repo, capture_output=True, check=True)
        subprocess.run(
            ["git", "commit", "-m", "add files"],
            cwd=tmp_git_repo, capture_output=True, check=True,
        )

        # No staged changes, but --all scans tracked files
        res_all = runner.invoke(app, ["scan", "--all"])
        assert res_all.exit_code == 1
        assert "secret.py" in res_all.output

        # --path docs.md scans only docs.md
        res_docs = runner.invoke(app, ["scan", "--path", "docs.md"])
        assert res_docs.exit_code == 0

    def test_scan_history_finds_deleted_secret(self, tmp_git_repo: Path, monkeypatch):
        monkeypatch.chdir(tmp_git_repo)
        secret_file = tmp_git_repo / "old_secret.py"
        secret_file.write_text('AWS_KEY = "AKIAIOSFODNN7REAL123"\n')
        subprocess.run(["git", "add", "old_secret.py"], cwd=tmp_git_repo, capture_output=True, check=True)
        subprocess.run(
            ["git", "commit", "-m", "leak secret"],
            cwd=tmp_git_repo, capture_output=True, check=True,
        )
        secret_file.write_text("AWS_KEY = None\n")
        subprocess.run(["git", "add", "old_secret.py"], cwd=tmp_git_repo, capture_output=True, check=True)
        subprocess.run(
            ["git", "commit", "-m", "remove secret"],
            cwd=tmp_git_repo, capture_output=True, check=True,
        )

        res = runner.invoke(app, ["scan", "--history", "--format", "json"])
        assert res.exit_code == 1
        data = json.loads(res.output)
        assert data["total_findings"] >= 1
        assert data["findings"][0]["commit"]


class TestBaselineCLI:
    def test_baseline_generate_and_scan(self, tmp_git_repo: Path, monkeypatch):
        monkeypatch.chdir(tmp_git_repo)
        (tmp_git_repo / "legacy.py").write_text('AWS_KEY = "AKIAIOSFODNN7REAL123"\n')
        subprocess.run(["git", "add", "legacy.py"], cwd=tmp_git_repo, capture_output=True, check=True)
        subprocess.run(
            ["git", "commit", "-m", "legacy"],
            cwd=tmp_git_repo, capture_output=True, check=True,
        )

        bl_res = runner.invoke(app, ["baseline"])
        assert bl_res.exit_code == 0
        assert (tmp_git_repo / ".gitsafe-baseline.json").exists()

        # Baseline suppresses legacy finding during --all scan
        scan_res = runner.invoke(app, ["scan", "--all"])
        assert scan_res.exit_code == 0

        # --no-baseline bypasses baseline
        raw_res = runner.invoke(app, ["scan", "--all", "--no-baseline"])
        assert raw_res.exit_code == 1


class TestRulesAndDoctorCLI:
    def test_rules_list_json(self, tmp_git_repo: Path, monkeypatch):
        monkeypatch.chdir(tmp_git_repo)
        res = runner.invoke(app, ["rules", "list", "--format", "json"])
        assert res.exit_code == 0
        items = json.loads(res.output)
        assert len(items) == 37
        assert any(r["id"] == "AWS_ACCESS_KEY" and r["source"] == "builtin" for r in items)

    def test_rules_test_string_and_unknown_rule(self, tmp_git_repo: Path, monkeypatch):
        monkeypatch.chdir(tmp_git_repo)
        res = runner.invoke(app, ["rules", "test", 'key = "AKIAIOSFODNN7REAL123"'])
        assert res.exit_code == 0
        assert "AWS_ACCESS_KEY" in res.output

        bad = runner.invoke(app, ["rules", "test", "hello", "--rule", "NO_SUCH_RULE"])
        assert bad.exit_code == 2

    def test_doctor_healthy_and_broken_config(self, tmp_git_repo: Path, monkeypatch):
        monkeypatch.chdir(tmp_git_repo)
        ok = runner.invoke(app, ["doctor"])
        assert ok.exit_code == 0

        (tmp_git_repo / ".gitsafe.toml").write_text("bad = [toml")
        broken = runner.invoke(app, ["doctor"])
        assert broken.exit_code == 1


class TestPrePushAndAuditCLI:
    def test_install_uninstall_pre_push_hook(self, tmp_git_repo: Path, monkeypatch):
        monkeypatch.chdir(tmp_git_repo)
        res = runner.invoke(app, ["install", "--hook", "pre-push"])
        assert res.exit_code == 0
        hook = tmp_git_repo / ".git" / "hooks" / "pre-push"
        assert hook.is_file()
        assert "--pre-push" in hook.read_text()

        rm = runner.invoke(app, ["uninstall", "--hook", "pre-push"])
        assert rm.exit_code == 0
        assert not hook.exists()

    def test_scan_pre_push_detects_unpushed_commit(self, tmp_git_repo: Path, monkeypatch):
        monkeypatch.chdir(tmp_git_repo)
        (tmp_git_repo / "leak.py").write_text('AWS_KEY = "AKIAIOSFODNN7REAL123"\n')
        subprocess.run(["git", "add", "leak.py"], cwd=tmp_git_repo, capture_output=True, check=True)
        subprocess.run(
            ["git", "commit", "-m", "unpushed secret"],
            cwd=tmp_git_repo,
            capture_output=True,
            check=True,
        )
        res = runner.invoke(app, ["scan", "--pre-push"])
        assert res.exit_code == 1

    def test_audit_json_and_fail_on_found(self, tmp_git_repo: Path, monkeypatch):
        monkeypatch.chdir(tmp_git_repo)
        (tmp_git_repo / "cfg.py").write_text('k = "x"  #gitsafe-ignore[AWS_ACCESS_KEY]\n')
        subprocess.run(["git", "add", "cfg.py"], cwd=tmp_git_repo, capture_output=True, check=True)
        subprocess.run(
            ["git", "commit", "-m", "suppressed"],
            cwd=tmp_git_repo,
            capture_output=True,
            check=True,
        )

        res_json = runner.invoke(app, ["audit", "--format", "json"])
        assert res_json.exit_code == 0
        data = json.loads(res_json.output)
        assert data["total"] == 1
        assert data["by_scope"]["AWS_ACCESS_KEY"] == 1

        res_fail = runner.invoke(app, ["audit", "--fail-on-found"])
        assert res_fail.exit_code == 1


class TestExitCodes:
    def test_exit_0_clean(self, tmp_git_repo: Path, monkeypatch):
        monkeypatch.chdir(tmp_git_repo)
        result = runner.invoke(app, ["scan"])
        assert result.exit_code == 0

    def test_exit_2_bad_format(self, tmp_git_repo: Path, monkeypatch):
        monkeypatch.chdir(tmp_git_repo)
        (tmp_git_repo / "f.py").write_text("x=1\n")
        subprocess.run(["git", "add", "f.py"], cwd=tmp_git_repo, capture_output=True)
        result = runner.invoke(app, ["scan", "--format", "invalid"])
        assert result.exit_code == 2
