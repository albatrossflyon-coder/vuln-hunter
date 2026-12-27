"""Direct tests for checkup.scanners_that_ran(), the scanner-failure filter."""

import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(__file__))

import all_scanners
import checkup


ALL_SCANNERS = ["semgrep", "gitleaks", "pip-audit", "trivy", "package-names", "mcp-config"]


def _finding(rule_id, **extra):
    """A finding shaped like the ones all_scanners hands to the caller."""
    finding = {
        "rule_id": rule_id,
        "path": "/stand-in/project/app.py",
        "start_line": 1,
        "end_line": 1,
        "severity": "HIGH",
        "message": "stand-in finding",
        "snippet": "stand-in",
        "matched_code": "stand-in",
    }
    finding.update(extra)
    return finding


def test_no_findings_means_every_scanner_ran():
    assert checkup.scanners_that_ran([]) == ALL_SCANNERS
    assert all_scanners.FULL_SCAN_SCANNERS == ALL_SCANNERS


def test_normal_findings_leave_every_scanner():
    findings = [
        _finding("sql-injection"),
        _finding("github-pat", severity="HIGH"),
        _finding("CVE-2026-1234", scanner="trivy"),
    ]
    assert checkup.scanners_that_ran(findings) == ALL_SCANNERS


@pytest.mark.parametrize(
    "rule_id",
    [
        "scanner-failed.gitleaks",
        "SCANNER-FAILED.Gitleaks",
        "scanner-failed.  gitleaks  ",
    ],
)
def test_a_failed_scanner_is_left_out(rule_id):
    assert checkup.scanners_that_ran([_finding(rule_id)]) == [
        "semgrep",
        "pip-audit",
        "trivy",
        "package-names",
        "mcp-config",
    ]


def test_every_failed_scanner_leaves_an_empty_list():
    findings = [_finding(f"scanner-failed.{name}") for name in ALL_SCANNERS]
    assert checkup.scanners_that_ran(findings) == []


def test_broken_findings_are_ignored_but_later_failures_are_not():
    findings = [
        None,
        "not a finding",
        42,
        {},
        {"rule_id": None},
        {"rule_id": ""},
        _finding("not-scanner-failed.gitleaks"),
        _finding("scanner-failedx.gitleaks"),
        _finding(123),
        _finding("scanner-failed.gitleaks"),
    ]
    assert checkup.scanners_that_ran(findings) == ["semgrep", "pip-audit", "trivy", "package-names", "mcp-config"]


def test_a_failure_without_a_scanner_name_is_ignored():
    findings = [_finding("scanner-failed."), _finding("scanner-failed")]
    assert checkup.scanners_that_ran(findings) == ALL_SCANNERS


def test_findings_can_be_any_iterable():
    findings = (_finding(rule_id) for rule_id in ["scanner-failed.trivy"])
    assert checkup.scanners_that_ran(findings) == ["semgrep", "gitleaks", "pip-audit", "package-names", "mcp-config"]


def test_a_failure_for_an_unknown_scanner_removes_nothing():
    assert checkup.scanners_that_ran([_finding("scanner-failed.unknown")]) == ALL_SCANNERS
