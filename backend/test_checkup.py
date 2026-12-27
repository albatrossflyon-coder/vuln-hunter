"""Tests for checkup.py, the one-command customer checkup.

No network and no real scanner: every test replaces run_full_scan with a fake.
"""

import json
import os
import sys
from datetime import date

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__)))

import checkup
from compare_reports import compare_findings
from report import finding_key


def _finding(rule_id="sql-injection", code="cursor.execute(q)", scanner="semgrep", line=1, **extra):
    finding = {
        "rule_id": rule_id,
        "file": "app.py",
        "path": "app.py",
        "line": line,
        "start_line": line,
        "severity": "HIGH",
        "scanner": scanner,
        "message": f"{rule_id} problem",
        "matched_code": code,
        "snippet": code,
        "suggested_fix": f"Fix {rule_id}.",
    }
    finding.update(extra)
    return finding


@pytest.fixture
def project(tmp_path):
    folder = tmp_path / "project"
    folder.mkdir()
    (folder / "app.py").write_text("print('hello')\n", encoding="utf-8")
    return folder


def _read(path):
    return path.read_text(encoding="utf-8")


def test_first_run_writes_report_and_findings_json(project, tmp_path, monkeypatch):
    findings = [
        _finding("sql-injection", "cursor.execute(q)"),
        _finding("xss", "innerHTML = userInput", scanner="semgrep", line=7),
    ]
    monkeypatch.setattr(checkup, "run_full_scan", lambda path: findings)
    customer = tmp_path / "customer"

    summary = checkup.run_checkup(str(project), str(customer))

    run_dir = summary["run_dir"]
    assert (run_dir / "report.html").is_file()
    assert (run_dir / "findings.json").is_file()
    assert not (run_dir / "changes.html").exists()

    payload = json.loads(_read(run_dir / "findings.json"))
    assert payload["date"] == date.today().isoformat()
    assert payload["scanners_ran"] == ["semgrep", "gitleaks", "pip-audit", "trivy", "package-names", "mcp-config"]
    assert len(payload["findings"]) == 2


def test_second_run_writes_changes_page_with_three_numbers(project, tmp_path, monkeypatch, capsys):
    fixed = _finding("sql-injection", "cursor.execute(q)")
    same_before = _finding("xss", 'password = "hunter2"', line=3)
    same_after = _finding("xss", 'password = "hunter2"', line=19)
    new = _finding("command-injection", "os.system(cmd)")

    monkeypatch.setattr(checkup, "run_full_scan", lambda path: [fixed, same_before])
    customer = tmp_path / "customer"
    first = checkup.run_checkup(str(project), str(customer))
    first_json = _read(first["run_dir"] / "findings.json")

    monkeypatch.setattr(checkup, "run_full_scan", lambda path: [same_after, new])
    assert checkup.main([str(project), "--out", str(customer)]) == 0
    output = capsys.readouterr().out

    assert first["run_dir"].name == date.today().isoformat()
    second_dir = customer / f"{date.today().isoformat()}-2"
    assert second_dir.is_dir()
    assert _read(first["run_dir"] / "findings.json") == first_json

    assert "Findings: 2" in output
    assert f"Report: {second_dir / 'report.html'}" in output
    assert "Changes: 1 fixed, 1 still open, 1 new" in output

    changes = _read(second_dir / "changes.html")
    assert 'class="fixed">1</td>' in changes
    assert 'class="open">1</td>' in changes
    assert 'class="new">1</td>' in changes


def test_failed_scanner_is_not_checked_again(project, tmp_path, monkeypatch, capsys):
    old_secret = _finding("github-pat", "ghp_oldvalue", scanner="gitleaks")
    failed = {
        "rule_id": "scanner-failed.gitleaks",
        "path": str(project),
        "file": str(project),
        "start_line": 1,
        "end_line": 1,
        "severity": "HIGH",
        "message": "gitleaks did not finish, so this scan is NOT complete.",
        "matched_code": "gitleaks",
        "snippet": "gitleaks",
    }

    monkeypatch.setattr(checkup, "run_full_scan", lambda path: [old_secret])
    customer = tmp_path / "customer"
    checkup.run_checkup(str(project), str(customer))

    monkeypatch.setattr(checkup, "run_full_scan", lambda path: [failed])
    assert checkup.main([str(project), "--out", str(customer)]) == 0
    output = capsys.readouterr().out

    second_dir = customer / f"{date.today().isoformat()}-2"
    payload = json.loads(_read(second_dir / "findings.json"))
    assert "gitleaks" not in payload["scanners_ran"]
    assert "semgrep" in payload["scanners_ran"]

    changes = _read(second_dir / "changes.html")
    assert "not checked again: gitleaks" in changes
    assert 'class="fixed">0</td>' in changes
    assert "Changes: 0 fixed, 0 still open, 1 new" in output


def test_a_secret_in_a_finding_is_not_written_to_any_file(project, tmp_path, monkeypatch):
    fake_key = "ghp_" + "A1b2C3d4E5f6"
    secret_finding = _finding(
        "hardcoded-secret",
        f'api_key = "{fake_key}"',
        message=f"the key {fake_key} was committed",
        suggested_fix=f"remove {fake_key}",
        extra={"nested": {"token": fake_key}},
    )

    monkeypatch.setattr(checkup, "run_full_scan", lambda path: [secret_finding])
    customer = tmp_path / "customer"
    first = checkup.run_checkup(str(project), str(customer))

    monkeypatch.setattr(checkup, "run_full_scan", lambda path: [secret_finding])
    second = checkup.run_checkup(str(project), str(customer))

    written = [
        first["run_dir"] / "report.html",
        first["run_dir"] / "findings.json",
        second["run_dir"] / "report.html",
        second["run_dir"] / "findings.json",
        second["run_dir"] / "changes.html",
    ]
    for path in written:
        assert fake_key not in _read(path), f"secret leaked into {path}"


def test_masking_keeps_finding_key_for_matching():
    before = _finding("hardcoded-secret", 'api_key = "sk-live-abcdef"', line=2)
    after = _finding("hardcoded-secret", 'api_key = "sk-live-abcdef"', line=44)

    masked_before = checkup.mask_findings([before])[0]
    masked_after = checkup.mask_findings([after])[0]

    assert finding_key(masked_before) == finding_key(masked_after)
    result = compare_findings([masked_before], [masked_after], ["semgrep"])
    assert result["counts"] == {"fixed": 0, "still_open": 1, "new": 0}


def test_bad_folders_stop_with_a_clear_message(tmp_path, monkeypatch, capsys):
    def _must_not_scan(path):
        raise AssertionError("the scanner must not run for a bad folder")

    monkeypatch.setattr(checkup, "run_full_scan", _must_not_scan)

    missing = tmp_path / "missing"
    out = tmp_path / "out"
    assert checkup.main([str(missing), "--out", str(out)]) == 2
    err = capsys.readouterr().err.lower()
    assert "project" in err and "not" in err
    assert not out.exists()

    project = tmp_path / "project"
    project.mkdir()
    inside = project / "customer"
    assert checkup.main([str(project), "--out", str(inside)]) == 2
    err = capsys.readouterr().err.lower()
    assert "inside the project" in err
    assert not inside.exists()

    out_file = tmp_path / "out-file"
    out_file.write_text("not a folder", encoding="utf-8")
    assert checkup.main([str(project), "--out", str(out_file)]) == 2
    err = capsys.readouterr().err.lower()
    assert "not a folder" in err


@pytest.mark.parametrize("failed", [True, False])
def test_the_terminal_says_when_a_scanner_did_not_finish(project, tmp_path, monkeypatch, capsys, failed):
    findings = [_finding("scanner-failed.semgrep")] if failed else []
    monkeypatch.setattr(checkup, "run_full_scan", lambda path: findings)
    assert checkup.main([str(project), "--out", str(tmp_path / "customer")]) == 0
    assert ("NOT COMPLETE, did not finish: semgrep" in capsys.readouterr().out) is failed
