"""Regression check for card 1709: gitleaks returns null (not []) when no
secrets are found, so json.loads() yields None and run_gitleaks_scan crashes
with TypeError: 'NoneType' object is not iterable.

Stub _gitleaks_executable() and subprocess.run() so the report file contains
"null" (4 bytes), then assert run_gitleaks_scan returns [].

This test does not need the real gitleaks binary; it exercises only the
payload handling in backend/gitleaks.py. Fails without the `if not payload`
guard, passes with it.
"""

import subprocess
from pathlib import Path

import gitleaks


def test_null_report_returns_empty_list(tmp_path, monkeypatch):
    tmp_git_dir = tmp_path / "gitdir"
    tmp_git_dir.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=tmp_git_dir, check=True)
    subprocess.run(["git", "config", "user.email", "a@b.c"], cwd=tmp_git_dir, check=True)
    subprocess.run(["git", "config", "user.name", "t"], cwd=tmp_git_dir, check=True)

    def fake_subprocess_run(cmd, *args, **kwargs):
        for i, a in enumerate(cmd):
            if a == "--report-path" and i + 1 < len(cmd):
                Path(cmd[i + 1]).write_text("null", encoding="utf-8")
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    monkeypatch.setattr(gitleaks, "_gitleaks_executable", lambda: "/usr/bin/gitleaks")
    monkeypatch.setattr("subprocess.run", fake_subprocess_run)

    assert gitleaks.run_gitleaks_scan(str(tmp_git_dir)) == []
