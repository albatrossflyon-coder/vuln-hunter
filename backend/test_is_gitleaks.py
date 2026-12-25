"""Tests for report._is_gitleaks() (card 2434).

_is_gitleaks decides whether a saved finding came from gitleaks. Its true
branches are scanner == "gitleaks", rule_id == "gitleaks" and rule_id starting
with "gitleaks.". Real gitleaks findings are saved with rule_id
"gitleaks.<rule>" (see gitleaks._to_finding), so that prefix is the normal
path; a scanner tag is the other path callers send.

Runs only against report.py with stand-in finding dicts. No network, no
services, no real folders.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from report import _is_gitleaks


def _finding(**fields):
    """A finding shaped like the saved scan data the callers pass in."""
    finding = {
        "rule_id": "hardcoded-secret",
        "path": "config.py",
        "start_line": 10,
        "severity": "HIGH",
        "message": "a secret is in the source",
        "snippet": "api_key = 'abc123'",
        "matched_code": "abc123",
    }
    finding.update(fields)
    return finding


def test_real_gitleaks_finding_is_true():
    # The normal case: gitleaks._to_finding saves rule_id "gitleaks.<rule>".
    assert _is_gitleaks(_finding(rule_id="gitleaks.github-pat")) is True


def test_scanner_tag_is_true():
    assert _is_gitleaks(_finding(scanner="gitleaks")) is True


def test_scanner_tag_is_case_insensitive():
    assert _is_gitleaks(_finding(scanner="Gitleaks")) is True


def test_exact_gitleaks_rule_id_is_true():
    assert _is_gitleaks(_finding(rule_id="gitleaks")) is True


def test_gitleaks_rule_id_prefix_is_case_insensitive():
    assert _is_gitleaks(_finding(rule_id="Gitleaks.AWS-Key")) is True


def test_other_scanner_and_rule_is_false():
    assert _is_gitleaks(_finding(scanner="semgrep", rule_id="python.eval")) is False


def test_empty_finding_is_false():
    assert _is_gitleaks({}) is False


def test_missing_scanner_and_rule_id_is_false():
    finding = _finding()
    del finding["rule_id"]
    assert _is_gitleaks(finding) is False


def test_none_scanner_and_rule_id_is_false():
    assert _is_gitleaks(_finding(scanner=None, rule_id=None)) is False


def test_rule_id_prefix_needs_the_dot():
    # "gitleaksx" is a different rule, not a gitleaks rule.
    assert _is_gitleaks(_finding(scanner="semgrep", rule_id="gitleaksx")) is False


def test_broken_field_types_do_not_crash():
    # A hand-edited or half-written finding can carry the wrong JSON types.
    assert _is_gitleaks(_finding(scanner=["gitleaks"], rule_id=123)) is False


def test_surrounding_whitespace_is_ignored():
    # _finding_scanner already strips scanner. The two helpers must agree on
    # the same finding, or report.py treats it as gitleaks in one place and
    # not in another.
    assert _is_gitleaks(_finding(scanner=" Gitleaks ")) is True
    assert _is_gitleaks(_finding(rule_id=" gitleaks.github-pat ")) is True
