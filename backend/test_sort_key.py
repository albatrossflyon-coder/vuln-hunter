"""Focused tests for report._sort_key (card 2660).

Only the sort key contract is covered here: findings are ordered by
canonical severity, then rule id, file path and line. No network, no model
calls and no files outside this test module are needed.
"""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__)))

from report import _sort_key


def _finding(**overrides):
    """A finding shaped like the dictionaries saved by the scan pipeline."""
    finding = {
        "rule_id": "sql-injection",
        "file": "app.py",
        "path": "app.py",
        "line": 12,
        "start_line": 12,
        "severity": "HIGH",
        "scanner": "semgrep",
        "message": "User input reaches a database query",
        "matched_code": "cursor.execute(query)",
        "snippet": "cursor.execute(query)",
        "suggested_fix": "Use a parameterized query.",
    }
    finding.update(overrides)
    return finding


def test_normal_finding_is_ordered_by_severity_then_rule_file_and_line():
    critical = _finding(rule_id="hardcoded-secret", severity="CRITICAL", file="config.py", line=10)
    high_sql = _finding(rule_id="sql-injection", severity="ERROR", file="app.py", line=8)
    high_xss = _finding(rule_id="xss", severity="HIGH", file="app.py", line=2)
    medium = _finding(rule_id="unsafe-eval", severity="WARNING", file="view.js", line=4)
    informational = _finding(rule_id="note", severity=None, file="a.py", line=1)
    unknown = _finding(rule_id="odd-rule", severity="SOMETHING_NEW", file="z.py", line=1)

    assert _sort_key(high_xss) == (1, "xss", "app.py", "2")

    ordered = sorted(
        [informational, unknown, medium, high_sql, critical, high_xss],
        key=_sort_key,
    )
    assert [f["rule_id"] for f in ordered] == [
        "hardcoded-secret",
        "sql-injection",
        "xss",
        "unsafe-eval",
        "note",
        "odd-rule",
    ]


def test_empty_and_missing_fields_use_stable_defaults():
    assert _sort_key({}) == (4, "", "", "")


def test_each_fallback_branch_changes_the_key():
    # Severity aliases are canonicalized, unknown values sort last, and a
    # missing severity is informational.
    assert _sort_key(_finding(severity="ERROR"))[0] == 1
    assert _sort_key(_finding(severity="warning"))[0] == 2
    assert _sort_key(_finding(severity="SOMETHING_NEW"))[0] == 99
    assert _sort_key(_finding(severity=None))[0] == 4

    # file wins over path, path is the fallback, and both missing is empty.
    assert _sort_key(_finding(file="app.py", path="ignored.py"))[2] == "app.py"
    assert _sort_key(_finding(file="", path="view.js"))[2] == "view.js"
    assert _sort_key(_finding(file=None, path=None))[2] == ""

    # line wins over start_line, including a falsy zero, then start_line.
    assert _sort_key(_finding(line=3, start_line=9))[3] == "3"
    assert _sort_key(_finding(line=0, start_line=9))[3] == "9"
    assert _sort_key(_finding(line=None, start_line=9))[3] == "9"
    assert _sort_key(_finding(line=None, start_line=None))[3] == ""


def test_broken_finding_with_null_fields_does_not_leak_none_strings():
    broken = _finding(
        severity="NOT_A_SEVERITY",
        rule_id=None,
        file=None,
        path=None,
        line=None,
        start_line=None,
    )

    assert _sort_key(broken) == (99, "", "", "")


def test_sort_key_treats_null_rule_id_like_missing_or_empty():
    """A finding saved with rule_id=None must get the same sort key as
    the same finding with rule_id missing or "", never the literal string
    representation of None."""
    base = {
        "file": "a.py",
        "path": "a.py",
        "line": 1,
        "start_line": 1,
        "severity": "HIGH",
        "scanner": "semgrep",
        "message": "test",
        "matched_code": "x",
        "snippet": "x",
        "suggested_fix": "fix",
    }
    null_rule = dict(base, rule_id=None)
    missing_rule = dict(base)
    empty_rule = dict(base, rule_id="")

    assert _sort_key(null_rule) == _sort_key(missing_rule)
    assert _sort_key(null_rule) == _sort_key(empty_rule)

    # A real rule id still separates findings.
    assert _sort_key(dict(base, rule_id="r")) != _sort_key(null_rule)
