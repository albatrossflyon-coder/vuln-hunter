"""Tests for telemetry.scanner_for_rule_id()."""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))
import telemetry  # noqa: E402


@pytest.mark.parametrize(
    ("rule_id", "expected"),
    [
        ("gitleaks.generic-api-key", "gitleaks"),
        ("pip-audit.CVE-2021-44228", "pip-audit"),
        ("trivy.CVE-2022-22965", "trivy"),
        ("python.lang.security.audit.dangerous-subprocess-use", "semgrep"),
        ("semgrep.timeout", "semgrep"),
        ("", "semgrep"),
    ],
)
def test_scanner_for_rule_id_uses_real_rule_id_prefixes(rule_id, expected):
    assert telemetry.scanner_for_rule_id(rule_id) == expected


def test_scanner_for_rule_id_handles_missing_rule_id_from_finding():
    finding = {"path": "app.py", "start_line": 7}

    assert telemetry.scanner_for_rule_id(finding.get("rule_id", "")) == "semgrep"


def test_scanner_for_rule_id_handles_null_rule_id_from_finding():
    finding = {"rule_id": None, "path": "app.py", "start_line": 7}

    assert telemetry.scanner_for_rule_id(finding.get("rule_id", "")) == "semgrep"


@pytest.mark.parametrize("name", ["gitleaks", "pip-audit", "trivy", "semgrep"])
def test_failed_scanner_counts_under_its_own_name(name):
    assert telemetry.scanner_for_rule_id(f"scanner-failed.{name}") == name
