"""Test that run_gitleaks_scan handles bad JSON in the report gracefully.

Fails on old code: when the report file contains invalid JSON (non-empty,
not "null"), json.loads() raises JSONDecodeError and crashes the scan.
"""
import subprocess
from pathlib import Path

import gitleaks


def test_bad_json_report_returns_empty_list(tmp_path, monkeypatch):
    tmp_git_dir = tmp_path / "gitdir"
    tmp_git_dir.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=tmp_git_dir, check=True)
    subprocess.run(["git", "config", "user.email", "a@b.c"], cwd=tmp_git_dir, check=True)
    subprocess.run(["git", "config", "user.name", "t"], cwd=tmp_git_dir, check=True)

    def fake_subprocess_run(cmd, *args, **kwargs):
        for i, a in enumerate(cmd):
            if a == "--report-path" and i + 1 < len(cmd):
                Path(cmd[i + 1]).write_text("not valid json", encoding="utf-8")
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    monkeypatch.setattr(gitleaks, "_gitleaks_executable", lambda: "/usr/bin/gitleaks")
    monkeypatch.setattr("subprocess.run", fake_subprocess_run)

    assert gitleaks.run_gitleaks_scan(str(tmp_git_dir)) == []
