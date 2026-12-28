"""Focused tests for checkup._load_saved.

_load_saved is the gate between a previous run's findings.json and the
comparison page. These tests use the same saved object shape run_checkup
writes: date, scanners_ran and findings.
"""

import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(__file__))

import checkup


def _finding(rule_id="sql-injection"):
    return {
        "rule_id": rule_id,
        "file": "app.py",
        "path": "app.py",
        "line": 1,
        "start_line": 1,
        "severity": "HIGH",
        "scanner": "semgrep",
        "message": f"{rule_id} problem",
        "matched_code": "cursor.execute(q)",
        "snippet": "cursor.execute(q)",
        "suggested_fix": f"Fix {rule_id}.",
    }


def _saved(findings):
    return {
        "date": "2026-12-25",
        "scanners_ran": ["semgrep", "gitleaks", "pip-audit", "trivy"],
        "findings": findings,
    }


def _write_saved(tmp_path, findings):
    path = tmp_path / "findings.json"
    path.write_text(json.dumps(_saved(findings)), encoding="utf-8")
    return path


def test_load_saved_returns_a_real_saved_checkup(tmp_path):
    payload = _saved([_finding(), _finding("xss")])
    path = tmp_path / "findings.json"
    path.write_text(json.dumps(payload), encoding="utf-8")

    assert checkup._load_saved(path) == payload


def test_load_saved_accepts_an_empty_findings_list(tmp_path):
    payload = _saved([])
    path = _write_saved(tmp_path, [])

    loaded = checkup._load_saved(path)

    assert loaded == payload
    assert loaded["findings"] == []


def test_load_saved_rejects_a_missing_file(tmp_path):
    path = tmp_path / "findings.json"

    with pytest.raises(ValueError) as raised:
        checkup._load_saved(path)

    message = str(raised.value)
    assert "cannot read" in message
    assert str(path) in message


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("", "is not valid JSON"),
        ('{"findings": [', "is not valid JSON"),
        ("[]", "must hold a saved checkup object"),
        ('{"date": "2026-12-25"}', "does not hold a findings list"),
        ('{"findings": {}}', "does not hold a findings list"),
    ],
)
def test_load_saved_rejects_broken_input(tmp_path, text, expected):
    path = tmp_path / "findings.json"
    path.write_text(text, encoding="utf-8")

    with pytest.raises(ValueError) as raised:
        checkup._load_saved(path)

    message = str(raised.value)
    assert expected in message
    assert str(path) in message


def test_load_saved_rejects_findings_that_are_not_objects(tmp_path):
    path = tmp_path / "findings.json"
    path.write_text(json.dumps(_saved(["not a finding object"])), encoding="utf-8")

    with pytest.raises(ValueError) as raised:
        checkup._load_saved(path)

    message = str(raised.value)
    assert "findings list of objects" in message
    assert str(path) in message
