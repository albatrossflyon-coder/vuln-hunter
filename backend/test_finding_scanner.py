"""Tests for report._finding_scanner (card 2188).

The findings below use the saved field shape the scan pipeline produces.
No scanner, network, service or live folder is needed.
"""

import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(__file__))

from report import _KNOWN_SCANNERS, _finding_scanner


def _finding(**overrides):
    finding = {
        "rule_id": "python.lang.security.audit.eval-detected",
        "path": "/repo/app.py",
        "start_line": 12,
        "end_line": 12,
        "message": "eval() on user input",
        "severity": "ERROR",
        "snippet": "eval(user_input)",
        "matched_code": "eval(user_input)",
    }
    finding.update(overrides)
    return finding


def test_explicit_scanner_wins_and_is_normalised():
    finding = _finding(scanner="  Gitleaks  ", rule_id="trivy.CVE-2026-1")
    assert _finding_scanner(finding) == "gitleaks"


@pytest.mark.parametrize("scanner", _KNOWN_SCANNERS)
def test_each_known_scanner_is_recognised_exactly_and_by_prefix(scanner):
    assert _finding_scanner(_finding(rule_id=scanner)) == scanner
    assert _finding_scanner(_finding(rule_id=f"{scanner}.example-rule")) == scanner


def test_unprefixed_semgrep_rule_id_is_the_fallback():
    finding = _finding(rule_id="python.lang.security.audit.eval-detected")
    assert _finding_scanner(finding) == "semgrep"


@pytest.mark.parametrize(
    "finding",
    [
        _finding(rule_id=""),
        _finding(scanner="", rule_id=""),
        _finding(scanner=None, rule_id=None),
        _finding(scanner="   "),
    ],
)
def test_empty_or_missing_fields_fall_back_to_semgrep(finding):
    assert _finding_scanner(finding) == "semgrep"


def test_broken_field_types_still_return_a_scanner_name():
    assert _finding_scanner(_finding(scanner=None, rule_id=42)) == "semgrep"


def test_scanner_failed_rule_id_names_the_scanner_that_did_not_finish():
    assert _finding_scanner(_finding(rule_id="scanner-failed.gitleaks")) == "gitleaks"
    assert _finding_scanner(_finding(rule_id="scanner-failed.pip-audit")) == "pip-audit"
