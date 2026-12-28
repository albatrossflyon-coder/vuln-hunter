"""Card 2209: _run_all() in backend/all_scanners.py decides a lot and no test names it.

Covers every branch of _run_all() with steps shaped like the real
(name, scan) tuples its callers run_full_scan / run_diff_scan pass:
normal results, an empty list of steps, a broken step, a mixed run,
all steps failing, and the after progress callback.
"""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

import all_scanners


def _finding(rule_id, severity="HIGH"):
    """Shape of a finding returned by the real scanners / triage_all."""
    return {
        "rule_id": rule_id,
        "path": "samples/demo-shop/after/app.py",
        "start_line": 1,
        "end_line": 1,
        "message": "test finding",
        "severity": severity,
        "cwe": None,
        "owasp": None,
        "snippet": "x = input()",
        "matched_code": "x = input()",
        "explanation": "explanation",
        "exploitability": "unknown",
        "suggested_fix": "fix it",
        "finding_type": "rule_confirmed",
    }


def test__run_all_normal_case(tmp_path):
    """Every step succeeds: findings are concatenated in step order."""
    steps = [
        ("semgrep", lambda: [_finding("semgrep.sql-injection")]),
        ("gitleaks", lambda: [_finding("gitleaks.generic-api-key")]),
        ("pip-audit", lambda: []),
    ]
    findings = all_scanners._run_all(str(tmp_path), steps)
    assert [f["rule_id"] for f in findings] == [
        "semgrep.sql-injection",
        "gitleaks.generic-api-key",
    ]


def test__run_all_empty_steps(tmp_path):
    """No steps is a valid empty input: no findings, no RuntimeError."""
    assert all_scanners._run_all(str(tmp_path), []) == []


def test__run_all_broken_step_becomes_high_finding(tmp_path):
    """A step that raises becomes a HIGH scanner-failed finding, not a crash."""
    def _broken():
        raise RuntimeError("pip-audit: conflicting dependencies")

    steps = [
        ("pip-audit", _broken),
        ("trivy", lambda: [_finding("trivy.cve")]),
    ]
    findings = all_scanners._run_all(str(tmp_path), steps)
    assert [f["rule_id"] for f in findings] == [
        "scanner-failed.pip-audit",
        "trivy.cve",
    ]
    failed = findings[0]
    assert failed["severity"] == "HIGH"
    assert failed["finding_type"] == "scanner_failed"
    assert "conflicting dependencies" in failed["explanation"]
    assert failed["path"] == str(tmp_path.resolve())


def test__run_all_all_steps_fail_raises(tmp_path):
    """Every step failing raises RuntimeError naming each failed scanner."""
    def _broken():
        raise ValueError("boom")

    steps = [("semgrep", _broken), ("gitleaks", _broken)]
    with pytest.raises(RuntimeError, match="every scanner failed") as excinfo:
        all_scanners._run_all(str(tmp_path), steps)
    assert "semgrep: boom" in str(excinfo.value)
    assert "gitleaks: boom" in str(excinfo.value)


def test__run_all_after_callback_called_for_each_step(tmp_path):
    """after(name, step) is called after each step, including failed ones."""
    calls = []

    def _broken():
        raise ValueError("bad")

    steps = [
        ("semgrep", lambda: [_finding("semgrep.ok")]),
        ("gitleaks", _broken),
        ("trivy", lambda: []),
    ]
    findings = all_scanners._run_all(str(tmp_path), steps, after=lambda n, s: calls.append((n, s)))
    assert calls == [("semgrep", 1), ("gitleaks", 2), ("trivy", 3)]
    assert [f["rule_id"] for f in findings] == ["semgrep.ok", "scanner-failed.gitleaks"]


def test__run_all_no_after_callback(tmp_path):
    """after is optional: the default None must not break the run."""
    steps = [("gitleaks", lambda: [_finding("leak")])]
    assert [f["rule_id"] for f in all_scanners._run_all(str(tmp_path), steps)] == ["leak"]


if __name__ == "__main__":
    import tempfile
    with tempfile.TemporaryDirectory() as td:
        test__run_all_normal_case(td)
        test__run_all_empty_steps(td)
        test__run_all_broken_step_becomes_high_finding(td)
        test__run_all_all_steps_fail_raises(td)
        test__run_all_after_callback_called_for_each_step(td)
        test__run_all_no_after_callback(td)
    print("All _run_all tests passed.")
