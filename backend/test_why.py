"""Tests for _why() in report.py (card 2652).

_why() decides the plain-words reason shown for every finding in the
customer report. These tests use finding dicts shaped like the rows the
scan pipeline saves, and only exercise _why() itself: no network, no live
folders, no scanners.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(__file__))

from report import _why


_REASON = {
    "CRITICAL": "This can be exploited directly and would let an attacker take over or fully compromise the application.",
    "HIGH": "This could be exploitable and may expose data or let an attacker run code.",
    "MEDIUM": "This weakens the application's defences and could be exploited under the right conditions.",
    "LOW": "This is a minor weakness that is hard to exploit but is still worth fixing.",
    "INFO": "This is informational; it does not directly expose the application on its own.",
}
_UNKNOWN = "Severity could not be determined."


def _finding(**overrides):
    """One finding shaped like the dicts the scan pipeline saves."""
    finding = {
        "rule_id": "gitleaks.github-pat",
        "path": "shop/config.py",
        "start_line": 12,
        "end_line": 12,
        "message": "GitHub token committed to source",
        "severity": "HIGH",
        "cwe": "CWE-798",
        "owasp": None,
        "snippet": "token = '...'",
        "matched_code": "token = '...'",
        "explanation": "The token is in git history and stays retrievable after deletion.",
        "exploitability": "high",
        "suggested_fix": "Rotate the token and purge it from history.",
        "finding_type": "rule_confirmed",
    }
    finding.update(overrides)
    return finding


def _bare(**overrides):
    """A finding with no extra reason text, so the severity reason stands alone."""
    return _finding(explanation="", ai_reasoning=None, **overrides)


def test_normal_finding_keeps_reason_for_each_severity():
    for severity, reason in _REASON.items():
        assert _why(_bare(severity=severity)) == reason


def test_scanner_severities_are_mapped_to_the_same_reasons():
    assert _why(_bare(severity="ERROR")) == _REASON["HIGH"]
    assert _why(_bare(severity="WARNING")) == _REASON["MEDIUM"]
    assert _why(_bare(severity="high")) == _REASON["HIGH"]


def test_empty_or_missing_input_gets_the_default_reason():
    assert _why({}) == _REASON["INFO"]
    assert _why({"severity": None}) == _REASON["INFO"]
    assert _why({"severity": ""}) == _REASON["INFO"]


def test_unknown_severity_says_it_could_not_be_determined():
    assert _why(_bare(severity="REVIEW")) == _UNKNOWN
    assert _why(_bare(severity="not-a-severity")) == _UNKNOWN


def test_explanation_is_appended_to_the_reason():
    out = _why(_finding(explanation="  The key is live.  "))
    assert out == _REASON["HIGH"] + " The key is live."


def test_ai_reasoning_is_used_when_explanation_is_missing():
    f = _finding(explanation=None, ai_reasoning="The model saw a real exploit path.")
    assert _why(f) == _REASON["HIGH"] + " The model saw a real exploit path."


def test_explanation_wins_when_both_are_present():
    f = _finding(explanation="The rule reason.", ai_reasoning="The model reason.")
    assert _why(f) == _REASON["HIGH"] + " The rule reason."


def test_blank_explanation_does_not_hide_ai_reasoning():
    f = _finding(explanation="   ", ai_reasoning="The model reason.")
    assert _why(f) == _REASON["HIGH"] + " The model reason."


def test_broken_explanation_value_is_not_shown_as_python():
    assert _why(_finding(explanation={"nested": "not text"}, ai_reasoning="")) == _REASON["HIGH"]
    assert _why(_finding(explanation=None, ai_reasoning=123)) == _REASON["HIGH"]


def test_blank_ai_reasoning_leaves_no_trailing_space():
    out = _why(_finding(explanation=None, ai_reasoning="   "))
    assert out == _REASON["HIGH"]
    assert not out.endswith(" ")


def test_no_extra_text_returns_only_the_reason():
    out = _why(_bare())
    assert out == _REASON["HIGH"]
    assert not out.endswith(" ")
