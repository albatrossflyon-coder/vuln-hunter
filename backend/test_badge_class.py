"""Focused tests for compare_reports._badge_class (card 2697).

The only caller is _finding_block(), which passes report._severity(finding).
These tests use stand-in finding dictionaries only.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(__file__))

from compare_reports import _badge_class, generate_compare_html
from report import _severity


def _finding(severity):
    return {
        "rule_id": "sql-injection",
        "file": "app.py",
        "line": 3,
        "severity": severity,
        "scanner": "semgrep",
        "message": "untrusted input reaches the query",
        "matched_code": "cursor.execute(query)",
    }


def test_known_severity_uses_its_own_badge_class():
    for raw, expected in (
        ("CRITICAL", "critical"),
        ("HIGH", "high"),
        ("MEDIUM", "medium"),
        ("LOW", "low"),
        ("INFO", "info"),
    ):
        assert _badge_class(_severity({"severity": raw})) == expected


def test_empty_or_missing_severity_falls_back_to_info():
    assert _badge_class(None) == "info"
    assert _badge_class("") == "info"


def test_unrecognized_severity_falls_back_to_info():
    assert _badge_class("not-a-severity") == "info"


def test_badge_class_normalizes_case():
    assert _badge_class("HIGH") == "high"
    assert _badge_class("High") == "high"


def test_finding_with_padded_severity_gets_its_real_badge():
    page = generate_compare_html([_finding(" HIGH ")], [], scanners_ran=["semgrep"])
    assert 'class="badge b-high"' in page
