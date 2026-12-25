"""Tests for _finding_block() in compare_reports.py (card 2166).

_one_ block is the piece that turns one saved finding into the HTML shown on
the customer page. These tests pass findings in the shape run_full_scan saves
(the same shape _section hands over) and check each branch that changes the
answer. No network, no scanner, no real folder: only strings in, string out.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(__file__))

from compare_reports import _finding_block


def _finding(**extra):
    """One saved finding, shaped like the JSON run_full_scan writes."""
    finding = {
        "rule_id": "sql-injection",
        "file": "app.py",
        "line": 3,
        "start_line": 3,
        "severity": "HIGH",
        "scanner": "semgrep",
        "message": "User text reaches the database query.",
        "matched_code": "cursor.execute(q)",
        "snippet": "cursor.execute(q)",
        "suggested_fix": "Use a parameterised query.",
    }
    finding.update(extra)
    return finding


def test_normal_finding_shows_every_part():
    block = _finding_block(_finding(), "/home/me/shop")

    assert "<h3>A visitor can change the database question " in block
    assert 'class="badge b-high"' in block
    assert "HIGH</span>" in block
    assert "What is wrong:" in block and "User text reaches the database query." in block
    assert 'Where:</b> <span class="loc">app.py:3</span>' in block
    assert "The fix:</b> Use a parameterised query." in block
    assert "<pre>cursor.execute(q)</pre>" in block
    assert "Rule for your developer: sql-injection" in block


def test_empty_finding_still_makes_a_block():
    block = _finding_block({}, "")

    assert isinstance(block, str) and block
    assert "Something to look at" in block
    assert 'class="badge b-info"' in block
    assert "Rule for your developer: unknown-rule" in block
    # Nothing to say about the problem, the fix or the code: those parts are left out.
    assert "What is wrong:" not in block
    assert "The fix:" not in block
    assert "<pre>" not in block


def test_missing_rule_id_falls_back_for_title_and_rule_line():
    block = _finding_block({"file": "a.py", "line": 1}, "")

    assert "Something to look at" in block
    assert "Rule for your developer: unknown-rule" in block


def test_unknown_severity_uses_the_info_badge():
    block = _finding_block(_finding(severity="WEIRD"), "")

    assert 'class="badge b-info"' in block


def test_error_severity_is_shown_as_high():
    block = _finding_block(_finding(severity="ERROR"), "")

    assert 'class="badge b-high"' in block
    assert "HIGH</span>" in block


def test_path_field_is_used_when_file_is_missing():
    block = _finding_block(_finding(file=None, path="src/app.py"), "")

    assert 'class="loc">src/app.py:3</span>' in block


def test_repo_path_is_removed_from_the_location():
    block = _finding_block(_finding(file="/home/me/shop/src/app.py"), "/home/me/shop")

    assert 'class="loc">src/app.py:3</span>' in block


def test_no_repo_path_keeps_the_full_path():
    block = _finding_block(_finding(file="/home/me/shop/src/app.py"), "")

    assert 'class="loc">/home/me/shop/src/app.py:3</span>' in block


def test_start_line_is_used_when_line_is_missing():
    finding = _finding()
    del finding["line"]
    block = _finding_block(finding, "")

    assert 'class="loc">app.py:3</span>' in block


def test_start_line_is_used_when_line_is_null():
    block = _finding_block(_finding(line=None, start_line=9), "")

    assert 'class="loc">app.py:9</span>' in block


def test_start_line_is_used_when_line_is_empty():
    block = _finding_block(_finding(line="", start_line=9), "")

    assert 'class="loc">app.py:9</span>' in block


def test_no_line_at_all_shows_only_the_path():
    block = _finding_block(_finding(line=None, start_line=None), "")

    assert 'class="loc">app.py</span>' in block


def test_gitleaks_snippet_is_hidden():
    block = _finding_block(
        _finding(scanner="gitleaks", rule_id="github-pat", snippet="ghp_realsecretvalue"),
        "",
    )

    assert "<pre>" not in block
    assert "ghp_realsecretvalue" not in block


def test_gitleaks_rule_prefix_also_hides_the_matched_code():
    block = _finding_block(
        _finding(rule_id="gitleaks.aws-access-token", scanner=None, matched_code="AKIAEXAMPLE123"),
        "",
    )

    assert "<pre>" not in block
    assert "AKIAEXAMPLE123" not in block


def test_matched_code_is_shown_when_snippet_is_empty():
    block = _finding_block(_finding(snippet="", matched_code="eval(user_input)"), "")

    assert "<pre>eval(user_input)</pre>" in block


def test_code_and_message_are_escaped_and_secrets_masked():
    block = _finding_block(
        _finding(
            message="<b>boom</b>",
            snippet="<script>alert(1)</script>",
        ),
        "",
    )

    assert "<b>boom</b>" not in block
    assert "&lt;b&gt;boom&lt;/b&gt;" in block
    assert "<script>" not in block
    assert "&lt;script&gt;" in block

    secret = _finding_block(_finding(snippet="ghp_realsecretvalue"), "")
    assert "ghp_realsecretvalue" not in secret


def test_broken_field_types_do_not_crash():
    block = _finding_block(
        _finding(line=[1, 2], message={"why": "bad"}, severity=None, file=7),
        "",
    )

    assert isinstance(block, str) and block
    assert "Where:" in block
