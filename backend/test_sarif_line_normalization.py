"""Regression test: a finding without a line number must not crash SARIF export (card 1710)."""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__)))

from sarif import to_sarif


def test_missing_line_numbers_default_to_one():
    doc = to_sarif([{
        "rule_id": "r1",
        "path": "a.py",
        "start_line": None,
        "end_line": None,
        "message": "m",
    }])
    region = doc["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["region"]
    assert region == {"startLine": 1, "endLine": 1}


def test_absent_line_numbers_default_to_one():
    doc = to_sarif([{
        "rule_id": "r1",
        "path": "a.py",
        "message": "m",
    }])
    region = doc["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["region"]
    assert region == {"startLine": 1, "endLine": 1}


def test_real_line_numbers_are_kept():
    doc = to_sarif([{
        "rule_id": "r1",
        "path": "a.py",
        "start_line": 7,
        "end_line": 9,
        "message": "m",
    }])
    region = doc["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["region"]
    assert region == {"startLine": 7, "endLine": 9}


def test_non_numeric_line_numbers_default_to_one():
    """A finding with non-numeric start_line/end_line must not crash SARIF export (card 3807)."""
    doc = to_sarif([{
        "rule_id": "r1",
        "path": "a.py",
        "start_line": "abc",
        "end_line": "def",
        "message": "m",
    }])
    region = doc["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["region"]
    assert region == {"startLine": 1, "endLine": 1}
