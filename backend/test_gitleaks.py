"""Standalone regression check for gitleaks.py. Run directly:
python test_gitleaks.py
No pytest dependency -- kept as a plain assert script, same as
test_resolve_repo_dir.py. When pytest collects this module, the test_
functions below exercise gitleaks.py without needing the gitleaks binary
or any network call (secrets are made-up, in two pieces "figd_" + token).

Uses a real temp git repo with a planted fake secret so the direct run is a
live check against the actual gitleaks binary, not a mock.
"""

import json
import secrets
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import gitleaks
from gitleaks import run_gitleaks_scan

# Generated fresh each run, never a fixed literal -- a hardcoded token-shaped
# string here would get blocked by GitHub push protection as a suspected real
# secret (this repro'd for real: the first version of this fixture reused a
# known-leaked token from another repo's history and got rejected on push).
FAKE_TOKEN = f"figd_{secrets.token_hex(20)}"


def _fake_gitleaks_run(payload, seen):
    def run(cmd, *args, **kwargs):
        seen.append((cmd, kwargs))
        for i, arg in enumerate(cmd):
            if arg == "--report-path" and i + 1 < len(cmd):
                Path(cmd[i + 1]).write_text(json.dumps(payload), encoding="utf-8")
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    return run


def test_missing_gitleaks_raises_runtime_error(tmp_path, monkeypatch):
    monkeypatch.setattr(gitleaks, "_gitleaks_executable", lambda: None)
    with tempfile.TemporaryDirectory() as td:
        try:
            run_gitleaks_scan(td)
        except RuntimeError as exc:
            assert "gitleaks is not installed" in str(exc), str(exc)
            return
    raise AssertionError("expected RuntimeError when gitleaks is not installed")


def test_non_git_directory_is_scanned_with_gitleaks_dir(tmp_path, monkeypatch):
    seen = []
    monkeypatch.setattr(gitleaks, "_gitleaks_executable", lambda: "/usr/bin/gitleaks")
    monkeypatch.setattr("subprocess.run", _fake_gitleaks_run([], seen))
    try:
        assert run_gitleaks_scan(str(tmp_path)) == []
    finally:
        monkeypatch.undo()
    assert seen, "subprocess.run should have been called"
    cmd, kwargs = seen[0]
    assert cmd[1] == "dir", cmd
    assert "--log-opts" not in cmd, cmd
    assert kwargs.get("stdin") is subprocess.DEVNULL, kwargs


def test_git_folder_uses_gitleaks_git_with_commit_range(tmp_path, monkeypatch):
    (tmp_path / ".git").mkdir()
    seen = []
    monkeypatch.setattr(gitleaks, "_gitleaks_executable", lambda: "/usr/bin/gitleaks")
    monkeypatch.setattr(
        "subprocess.run",
        _fake_gitleaks_run(
            [
                {
                    "RuleID": "generic-api-key",
                    "File": "settings.py",
                    "StartLine": 2,
                    "EndLine": 2,
                    "Description": "API key",
                    "Secret": "REDACTED",
                    "Match": "REDACTED",
                    "Commit": "abcdef1234567890",
                    "Author": "A",
                    "Date": "2026-01-01",
                }
            ],
            seen,
        ),
    )
    try:
        findings = run_gitleaks_scan(str(tmp_path), commit_range="main..HEAD")
    finally:
        monkeypatch.undo()
    cmd, kwargs = seen[0]
    assert cmd[1] == "git", cmd
    assert "--log-opts" in cmd, cmd
    assert cmd[cmd.index("--log-opts") + 1] == "main..HEAD", cmd
    assert kwargs.get("stdin") is subprocess.DEVNULL, kwargs
    assert len(findings) == 1
    assert findings[0]["commit"] == "abcdef1234567890"
    assert "history" in findings[0]["explanation"]


def test_gitleaks_live(tmp_path):
    """Live run against the real gitleaks binary, skipped when it is missing."""
    if shutil.which("gitleaks") is None:
        import pytest

        pytest.skip("gitleaks not on PATH")

    repo = tmp_path
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.email", "test@test.com"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "test"], cwd=repo, check=True)

    secret_file = repo / "secret.py"
    secret_file.write_text(f'FIGMA_TOKEN = "{FAKE_TOKEN}"\n', encoding="utf-8")
    subprocess.run(["git", "add", "secret.py"], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "test commit with fake secret"], cwd=repo, check=True)

    findings = run_gitleaks_scan(str(repo))
    assert len(findings) == 1, f"expected 1 finding, got {len(findings)}"

    f = findings[0]
    assert f["finding_type"] == "secret_leak"
    assert f["rule_id"].startswith("gitleaks.")
    assert f["path"] == str((repo / "secret.py").resolve())
    assert f["severity"] == "HIGH"
    assert f["cwe"] == "CWE-798"
    # --redact must have actually redacted -- the raw token string must never
    # appear anywhere in the finding.
    assert FAKE_TOKEN not in str(f), "raw secret leaked into the finding!"
    assert "REDACTED" in f["matched_code"]
    assert f["explanation"] and f["exploitability"] and f["suggested_fix"]

    for required in ("rule_id", "path", "matched_code"):
        assert required in f


if __name__ == "__main__":
    test_gitleaks_live(Path(tempfile.mkdtemp()))
    print("test_gitleaks: all checks passed")
