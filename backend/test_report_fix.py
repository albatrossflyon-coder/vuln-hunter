"""Tests for _fix() in report.py (card 2664).

_fix() picks the suggested fix out of whichever field the scan saved it in,
trying suggested_fix, then explanation, then ai_reasoning. The finding dicts
below have the shape triage/run_full_scan save and report.py and
compare_reports.py read. No network, no model calls, no files.
"""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__)))

from report import _fix


def _finding(**fields):
    """A finding shaped like the ones the two callers pass to _fix()."""
    finding = {
        "rule_id": "python.lang.security.audit.eval-detected.eval-detected",
        "file": "shop/checkout.py",
        "path": "shop/checkout.py",
        "line": 42,
        "start_line": 42,
        "severity": "HIGH",
        "message": "eval() on user input",
        "matched_code": "total = eval(request.args['total'])",
        "snippet": "total = eval(request.args['total'])",
        "exploitability": "high",
        "finding_type": "rule_confirmed",
        "scanner": "semgrep",
    }
    finding.update(fields)
    return finding


def test_fix_reads_suggested_fix_and_strips_whitespace():
    f = _finding(suggested_fix="  Use ast.literal_eval instead of eval().\n")
    assert _fix(f) == "Use ast.literal_eval instead of eval()."


def test_fix_prefers_suggested_fix_over_the_other_fields():
    f = _finding(
        suggested_fix="Use ast.literal_eval.",
        explanation="User text reaches eval.",
        ai_reasoning="eval runs arbitrary code.",
    )
    assert _fix(f) == "Use ast.literal_eval."


def test_fix_falls_back_to_explanation_when_suggested_fix_is_empty():
    f = _finding(
        suggested_fix="",
        explanation=" Bind the value as a query parameter. ",
        ai_reasoning="The value is concatenated into SQL.",
    )
    assert _fix(f) == "Bind the value as a query parameter."


def test_fix_falls_back_to_ai_reasoning_when_the_other_fields_are_missing():
    f = _finding(ai_reasoning=" Replace the shell call with an argument list. ")
    assert _fix(f) == "Replace the shell call with an argument list."


def test_fix_empty_or_missing_fields_give_empty_string():
    assert _fix({}) == ""
    assert _fix(_finding()) == ""
    assert _fix(_finding(suggested_fix=None, explanation=None, ai_reasoning=None)) == ""
    assert _fix(_finding(suggested_fix="", explanation="   ", ai_reasoning="\n")) == ""


def test_fix_whitespace_only_suggested_fix_does_not_hide_a_real_explanation():
    f = _finding(suggested_fix="  \n ", explanation="Bind the value as a query parameter.")
    assert _fix(f) == "Bind the value as a query parameter."


def test_fix_broken_values_are_stringified_not_crashing():
    assert _fix(_finding(suggested_fix=["a", "b"])) == "['a', 'b']"
    assert _fix(_finding(suggested_fix=0, explanation="Use a parameter.")) == "Use a parameter."
