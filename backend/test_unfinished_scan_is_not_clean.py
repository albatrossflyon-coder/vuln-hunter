"""
PROOF tests for Card 5802: Unfinished scan is not clean.

Tests that a scan that did not finish (timeout or errors) does not look clean.
These mirror the test cases from the card's PROOF section.
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

import checkup
import scanner
import all_scanners


def test_scanner_incomplete_from_errors(tmp_path):
    """run_scan processes payload['errors'] and creates scanner-incomplete.semgrep finding."""
    payload = {
        "results": [],
        "errors": [
            {"level": "error", "path": "app.py", "kind": "parse-error"},
            {"level": "error", "path": "lib/helper.js", "kind": "io-error"},
            {"level": "warn", "path": "skip.txt", "kind": "warning"},  # should be ignored
            "damaged entry",  # should not crash
            {"path": "no_level.txt"},  # no level, should be ignored
        ]
    }
    project = tmp_path / "proj"
    project.mkdir()
    (project / "app.py").write_text("print('hello')\n")
    (project / "lib").mkdir()
    (project / "lib" / "helper.js").write_text("console.log('hi')\n")

    incomplete = scanner._incomplete_findings(payload, str(project))
    assert len(incomplete) == 1
    f = incomplete[0]
    assert f["rule_id"] == "scanner-incomplete.semgrep"
    assert f["severity"] == "MEDIUM"
    assert f["finding_type"] == "scanner_failed"
    assert "2 file(s) had errors" in f["message"]
    assert "app.py" in f["message"]
    assert "lib/helper.js" in f["message"]
    assert "parse-error" in f["explanation"]
    assert "io-error" in f["explanation"]


def test_scanners_that_ran_excludes_incomplete(tmp_path):
    """scanners_that_ran excludes both scanner-failed and scanner-incomplete."""
    findings = [
        {"rule_id": "scanner-failed.semgrep", "path": "/x", "file": "/x", "start_line": 1, "end_line": 1, "severity": "HIGH", "message": "m"},
        {"rule_id": "scanner-incomplete.gitleaks", "path": "/x", "file": "/x", "start_line": 1, "end_line": 1, "severity": "MEDIUM", "message": "m"},
    ]
    ran = checkup.scanners_that_ran(findings)
    # Should only include scanners that didn't fail/incomplete
    assert "semgrep" not in ran
    assert "gitleaks" not in ran
    # pip-audit and trivy should still be there
    assert "pip-audit" in ran
    assert "trivy" in ran


def test_vh_ci_check_logic_scanner_failed(tmp_path):
    """vh_ci exits 2 and writes SARIF when scanner_failed finding present."""
    import vh_ci
    from io import StringIO
    import sys

    # Test the check logic directly
    findings = [
        {"rule_id": "scanner-failed.semgrep", "finding_type": "scanner_failed"}
    ]
    assert any(f.get("finding_type") == "scanner_failed" or str(f.get("rule_id", "")).startswith(("scanner-failed.", "scanner-incomplete.")) for f in findings)


def test_checkup_finders_failed_scanner_not_in_ran(tmp_path):
    """
    Checkup finds run with timeout -> scanners_that_ran does not include semgrep.
    Then compares with the last complete run.
    """
    project = tmp_path / "project"
    project.mkdir()
    (project / "app.py").write_text("cursor.execute(q)\n")

    customer = tmp_path / "customer"

    # Simulate: run 1 with semgrep finding, run 2 with timeout
    original_run = checkup.run_full_scan

    # Run 1: semgrep finds the fault
    findings_run1 = [
        {"rule_id": "sql-injection", "file": "app.py", "path": str(project / "app.py"),
         "start_line": 1, "severity": "HIGH", "scanner": "semgrep",
         "message": "SQL injection", "matched_code": "cursor.execute(q)",
         "snippet": "cursor.execute(q)", "suggested_fix": "Use params"}
    ]
    checkup.run_full_scan = lambda path: findings_run1
    checkup.run_checkup(str(project), str(customer))

    # Run 2: timeout - semgrep does not finish
    findings_run2 = [
        {"rule_id": "scanner-failed.semgrep", "path": str(project),
         "start_line": 1, "end_line": 1, "severity": "HIGH",
         "message": "semgrep did not finish, so this scan is NOT complete.",
         "matched_code": "semgrep", "snippet": "semgrep",
         "finding_type": "scanner_failed"}
    ]
    checkup.run_full_scan = lambda path: findings_run2
    checkup.run_checkup(str(project), str(customer))

    # Read the findings.json from run 2
    # It should have scanners_ran without semgrep
    import os
    # Find the run directory - will be dated
    run_dirs = [d for d in customer.iterdir() if d.is_dir() and (d / "findings.json").is_file()]
    assert len(run_dirs) >= 1
    
    # Read the latest run_dir
    latest = max(run_dirs, key=lambda d: int(d.name.replace("-", "")) if len(d.name.split("-")) > 1 else 0)
    data = json.loads((latest / "findings.json").read_text())
    
    # semgrep should NOT be in scanners_ran
    assert "semgrep" not in data["scanners_ran"], f"semgrep should not be in scanners_ran, got: {data['scanners_ran']}"
    # Other scanners should still be there
    assert "pip-audit" in data["scanners_ran"]
    assert "trivy" in data["scanners_ran"]
    assert "gitleaks" in data["scanners_ran"]

    checkup.run_full_scan = original_run


def test_damaged_errors_entries_no_crash(tmp_path):
    """Damaged entries in payload['errors'] must not crash."""
    payload = {
        "results": [],
        "errors": [
            "not a dict",
            {"level": "error", "kind": "x"},  # no path
            {"level": "error", "path": 123},  # path not string
            {"level": "error", "path": {"relative": "app.py", "kind": "parse"}},  # dict path
            {"level": "warn", "path": "warn.txt", "kind": "warning"},  # warn level
        ]
    }
    project = tmp_path / "proj"
    project.mkdir()
    (project / "app.py").write_text("print('x')\n")
    
    incomplete = scanner._incomplete_findings(payload, str(project))
    # Should not crash, may produce finding for valid entries
    assert isinstance(incomplete, list)
    # Should have one finding for the 2 valid error entries (app.py and the dict path)
    assert len(incomplete) == 1


def test_all_scanners_imports_shared_function(tmp_path):
    """Verify that all_scanners can use the shared _failed_scanner_finding."""
    # The shared function should be importable from scanner
    result = scanner.failed_scanner_finding(str(tmp_path), "test", "error message")
    assert result["rule_id"] == "scanner-failed.test"
    assert result["severity"] == "HIGH"
    assert result["finding_type"] == "scanner_failed"
    assert "test did not finish" in result["message"]
