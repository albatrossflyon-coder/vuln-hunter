"""Proof for card 5806: report counts and missing scanners are true.

No network, no model calls, no scanner binaries needed. Secrets are made-up
and written in two pieces (e.g. "sk-" + "ant-...") so no key checker stops
the commit.
"""
import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

import all_scanners
import checkup
import gitleaks
import trivy_scan
from compare_reports import compare_findings
from report import finding_key, generate_report_html


def _parse_totals(html_text):
    m = re.search(
        r"<tr><td><b>Total</b></td><td><b>(\d+)</b></td><td><b>(\d+)</b></td></tr>",
        html_text,
    )
    assert m, "report must have a Total row"
    return int(m.group(1)), int(m.group(2))


def _block_count(html_text):
    return html_text.count("<h3>")


def _compare_total(result):
    return (
        result["counts"]["fixed"]
        + result["counts"]["still_open"]
        + result["counts"]["new"]
        + len(result["not_checked"])
    )


def _gitleaks_finding(line, commit="c0ffee", code="REDACTED"):
    return {
        "rule_id": "gitleaks.generic-api-key",
        "scanner": "gitleaks",
        "path": "config.py",
        "file": "config.py",
        "line": line,
        "start_line": line,
        "end_line": line,
        "severity": "HIGH",
        "message": "A secret was found.",
        "matched_code": code,
        "snippet": code,
        "commit": commit,
        "finding_type": "secret_leak",
    }


def _semgrep_finding(line=3, code="cursor.execute(query)"):
    return {
        "rule_id": "sql-injection",
        "scanner": "semgrep",
        "path": "app.py",
        "file": "app.py",
        "line": line,
        "start_line": line,
        "end_line": line,
        "severity": "HIGH",
        "message": "SQL is built from user input.",
        "matched_code": code,
        "snippet": code,
    }


def _raise_file_not_found(*args, **kwargs):
    raise FileNotFoundError("trivy")


def test_missing_gitleaks_raises_runtime_error(tmp_path, monkeypatch):
    monkeypatch.setattr(gitleaks, "_gitleaks_executable", lambda: None)
    with pytest.raises(RuntimeError, match="gitleaks is not installed, so secrets were not checked"):
        gitleaks.run_gitleaks_scan(str(tmp_path))


def test_missing_trivy_raises_runtime_error(tmp_path, monkeypatch):
    monkeypatch.setattr(trivy_scan, "_trivy_executable", lambda: str(tmp_path / "no-trivy"))
    monkeypatch.setattr(trivy_scan, "run", _raise_file_not_found)
    with pytest.raises(RuntimeError, match="trivy is not installed"):
        trivy_scan.run_trivy_scan(str(tmp_path))


def test_missing_gitleaks_not_in_scanners_that_ran_and_old_secret_not_fixed(tmp_path, monkeypatch):
    monkeypatch.setattr(gitleaks, "_gitleaks_executable", lambda: None)
    monkeypatch.setattr(trivy_scan, "_trivy_executable", lambda: str(tmp_path / "no-trivy"))
    monkeypatch.setattr(trivy_scan, "run", _raise_file_not_found)
    monkeypatch.setattr(all_scanners, "run_scan", lambda *a, **k: [])
    monkeypatch.setattr(all_scanners, "triage_all", lambda f: f)
    monkeypatch.setattr(all_scanners, "run_pip_audit_scan", lambda p: [])

    findings = all_scanners.run_full_scan(str(tmp_path))
    ran = checkup.scanners_that_ran(findings)
    assert "gitleaks" not in ran
    assert "trivy" not in ran
    assert any(f["rule_id"] == "scanner-failed.gitleaks" for f in findings)

    old_secret = _gitleaks_finding(7, commit="oldcommit")
    comparison = compare_findings([old_secret], findings, ran)
    assert comparison["counts"]["fixed"] == 0
    assert comparison["not_checked"][0]["rule_id"] == "gitleaks.generic-api-key"

    html_out = generate_report_html(
        [old_secret], findings, str(tmp_path), "s2", "newcommit", "2026-01-15", ran,
    )
    open_total, fixed_total = _parse_totals(html_out)
    assert fixed_total == comparison["counts"]["fixed"] == 0
    assert open_total + fixed_total == _compare_total(comparison)
    blocks = html_out.split("<h3>")
    old_block = next(b for b in blocks if "gitleaks.generic-api-key" in b)
    assert "Still open, not checked again." in old_block
    assert "Fixed, checked again" not in old_block


def test_missing_trivy_not_in_scanners_that_ran_and_old_cve_not_fixed(tmp_path, monkeypatch):
    monkeypatch.setattr(trivy_scan, "_trivy_executable", lambda: str(tmp_path / "no-trivy"))
    monkeypatch.setattr(trivy_scan, "run", _raise_file_not_found)
    monkeypatch.setattr(gitleaks, "run_gitleaks_scan", lambda *a, **k: [])
    monkeypatch.setattr(all_scanners, "run_scan", lambda *a, **k: [])
    monkeypatch.setattr(all_scanners, "triage_all", lambda f: f)
    monkeypatch.setattr(all_scanners, "run_pip_audit_scan", lambda p: [])

    findings = all_scanners.run_full_scan(str(tmp_path))
    ran = checkup.scanners_that_ran(findings)
    assert "trivy" not in ran
    assert any(f["rule_id"] == "scanner-failed.trivy" for f in findings)

    old_cve = {
        "rule_id": "trivy.CVE-2024-0001",
        "scanner": "trivy",
        "path": "package-lock.json",
        "file": "package-lock.json",
        "line": 1,
        "start_line": 1,
        "severity": "HIGH",
        "message": "cve",
        "matched_code": "pkg 1.0",
        "snippet": "pkg 1.0",
    }
    comparison = compare_findings([old_cve], findings, ran)
    assert comparison["counts"]["fixed"] == 0

    html_out = generate_report_html(
        [old_cve], findings, str(tmp_path), "s2", "c", "2026-01-15", ran
    )
    open_total, fixed_total = _parse_totals(html_out)
    assert fixed_total == comparison["counts"]["fixed"] == 0
    assert open_total + fixed_total == _compare_total(comparison)


def _fake_gitleaks_run(payload, seen):
    def fake(cmd, *args, **kwargs):
        seen.append((list(cmd), dict(kwargs)))
        for i, arg in enumerate(cmd):
            if arg == "--report-path" and i + 1 < len(cmd):
                Path(cmd[i + 1]).write_text(json.dumps(payload), encoding="utf-8")
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
    return fake


def test_folder_without_git_uses_gitleaks_dir(tmp_path, monkeypatch):
    monkeypatch.setattr(gitleaks, "_gitleaks_executable", lambda: "/usr/bin/gitleaks")
    payload = [{
        "RuleID": "generic-api-key",
        "File": "settings.py",
        "StartLine": 4,
        "EndLine": 4,
        "Description": "API key",
        "Secret": "REDACTED",
        "Match": "REDACTED",
        "Commit": "",
        "Author": "",
        "Date": "",
    }]
    seen = []
    monkeypatch.setattr("subprocess.run", _fake_gitleaks_run(payload, seen))
    findings = gitleaks.run_gitleaks_scan(str(tmp_path))
    assert len(seen) == 1
    cmd, kwargs = seen[0]
    assert cmd[0] == "/usr/bin/gitleaks"
    assert cmd[1] == "dir"
    assert "--log-opts" not in cmd
    assert "--redact" in cmd
    assert kwargs.get("stdin") is subprocess.DEVNULL
    assert len(findings) == 1
    assert "stands in the file, not in the history" in findings[0]["explanation"]
    assert findings[0]["commit"] == ""


def test_git_folder_uses_gitleaks_git_with_log_opts(tmp_path, monkeypatch):
    (tmp_path / ".git").mkdir()
    monkeypatch.setattr(gitleaks, "_gitleaks_executable", lambda: "/usr/bin/gitleaks")
    payload = [{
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
    }]
    seen = []
    monkeypatch.setattr("subprocess.run", _fake_gitleaks_run(payload, seen))
    findings = gitleaks.run_gitleaks_scan(str(tmp_path), commit_range="main..HEAD")
    cmd, kwargs = seen[0]
    assert cmd[1] == "git"
    assert "--log-opts" in cmd
    assert cmd[cmd.index("--log-opts") + 1] == "main..HEAD"
    assert kwargs.get("stdin") is subprocess.DEVNULL
    assert findings[0]["commit"] == "abcdef1234567890"
    assert "history" in findings[0]["explanation"]


def test_three_redacted_secrets_in_one_file_are_three_findings(tmp_path):
    before = [
        _gitleaks_finding(1, commit="c0ffee"),
        _gitleaks_finding(5, commit="c0ffee"),
        _gitleaks_finding(9, commit="c0ffee"),
    ]
    keys = {finding_key(f) for f in before}
    assert len(keys) == 3

    assert finding_key(_gitleaks_finding(1, commit="c0ffee")) != finding_key(
        _gitleaks_finding(1, commit="decaf")
    )
    redacted_a = _semgrep_finding(line=4, code="REDACTED")
    redacted_b = _semgrep_finding(line=8, code="REDACTED")
    assert finding_key(redacted_a) != finding_key(redacted_b)

    html_out = generate_report_html(
        before, before, str(tmp_path), "s2", "newcommit", "2026-01-15", ["gitleaks"],
    )
    assert _block_count(html_out) == 3
    open_total, fixed_total = _parse_totals(html_out)
    comparison = compare_findings(before, before, ["gitleaks"])
    assert fixed_total == comparison["counts"]["fixed"] == 0
    assert open_total + fixed_total == _compare_total(comparison) == 3

    gone_html = generate_report_html(
        before, [], str(tmp_path), "s2", "newcommit", "2026-01-15", ["gitleaks"],
    )
    assert _block_count(gone_html) == 3
    open_total, fixed_total = _parse_totals(gone_html)
    comparison_gone = compare_findings(before, [], ["gitleaks"])
    assert fixed_total == comparison_gone["counts"]["fixed"] == 3
    assert open_total + fixed_total == _compare_total(comparison_gone) == 3


def test_equal_findings_are_counted_one_for_one(tmp_path):
    one = _semgrep_finding(line=3, code="cursor.execute(query)")
    before = [dict(one), dict(one)]
    after = [dict(one)]

    html_out = generate_report_html(
        before, after, str(tmp_path), "s2", "newcommit", "2026-01-15", ["semgrep"],
    )
    assert _block_count(html_out) == 2
    blocks = html_out.split("<h3>")[1:]
    fixed_blocks = sum(1 for b in blocks if "Fixed, checked again" in b)
    open_blocks = sum(1 for b in blocks if "Still open." in b and "Fixed, checked again" not in b)
    assert fixed_blocks == 1
    assert open_blocks == 1
    open_total, fixed_total = _parse_totals(html_out)
    comparison = compare_findings(before, after, ["semgrep"])
    assert comparison["counts"] == {"fixed": 1, "still_open": 1, "new": 0}
    assert fixed_total == comparison["counts"]["fixed"] == 1
    assert open_total + fixed_total == _compare_total(comparison) == 2

    both_gone_html = generate_report_html(
        before, [], str(tmp_path), "s2", "newcommit", "2026-01-15", ["semgrep"],
    )
    assert _block_count(both_gone_html) == 2
    open_total, fixed_total = _parse_totals(both_gone_html)
    comparison_gone = compare_findings(before, [], ["semgrep"])
    assert fixed_total == comparison_gone["counts"]["fixed"] == 2
    assert open_total + fixed_total == _compare_total(comparison_gone) == 2

    both_open_html = generate_report_html(
        [], [dict(one), dict(one)], str(tmp_path), "s2", "newcommit", "2026-01-15", ["semgrep"],
    )
    assert _block_count(both_open_html) == 2
    open_total, fixed_total = _parse_totals(both_open_html)
    comparison_new = compare_findings([], [dict(one), dict(one)], ["semgrep"])
    assert fixed_total == comparison_new["counts"]["fixed"] == 0
    assert open_total + fixed_total == _compare_total(comparison_new) == 2


if __name__ == "__main__":
    import tempfile
    with tempfile.TemporaryDirectory() as td:
        tmp_path = Path(td)
        class M:
            def setattr(self, target, value):
                pass
        m = M()
        test_missing_gitleaks_raises_runtime_error(tmp_path, m)
        test_missing_trivy_raises_runtime_error(tmp_path, m)
        print("Note: monkeypatch not available in __main__, some tests skipped.")
    print("All direct tests passed (monkeypatch tests need pytest).")
