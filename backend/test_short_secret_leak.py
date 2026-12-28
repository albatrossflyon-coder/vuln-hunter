"""Test for the 2-char secret leak in mask_secrets (card 3797 / GG-203947-1).

_SECRET_RE in mask_secrets uses [^\'\"]{3,} which requires at least 3 non-quote
chars after the keyword separator. A 2-char value for pwd/secret/token
therefore leaks straight through the report. This is reachable via _clean
for any finding whose message/snippet contains a keyword assignment with a
2-char value -- including semgrep findings from source code like
::  pwd = "12"
::  secret = 'ab'

Fix: change {3,} to {1,} in _SECRET_RE so 1-char+ values are masked, so no
secret reaches the customer report regardless of length.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from report import mask_secrets, generate_report_html


def test_two_char_secret_value_masked():
    """pwd/secret/token with 2-char values used to leak because {3,} was
    the minimum value length; 2 chars fell through.  The fix lowers the
    minimum to {1,} so any non-empty value is caught."""
    cases = [
        ('pwd = "12"', '12'),
        ('pwd="12"', '12'),
        ("secret = 'ab'", 'ab'),
        ('token: "xy"', 'xy'),
        ('password="ab"', 'ab'),
        ('password = "ab"', 'ab'),
        ('pwd: "1"', '1'),
        ('api_key = "12"', '12'),
    ]
    for text, secret in cases:
        masked = mask_secrets(text)
        assert secret not in masked, \
            f"mask_secrets({text!r}) leaked secret {secret!r}: {masked!r}"
        assert "****" in masked, \
            f"mask_secrets({text!r}) should have masked value, got {masked!r}"


def test_short_secret_via_generate_report_html():
    """A real finding whose message contains a 2-char keyword-value
    assignment now has the value masked in the HTML."""
    before = [
        {
            "rule_id": "flawed-auth",
            "file": "auth.py",
            "path": "auth.py",
            "line": 10,
            "start_line": 10,
            "severity": "HIGH",
            "message": 'A hardcoded flag pwd = "ab" in the source',
            "snippet": 'pwd = "ab"',
            "matched_code": 'pwd = "ab"',
            "suggested_fix": "Never commit short secrets.",
            "ai_reasoning": "Short codes are easy to brute force.",
        },
    ]
    html_out = generate_report_html(
        before_findings=before,
        after_findings=[],
        repo_path="/repo",
        after_scan_id="after-1",
        after_commit="abc123def",
        after_date="2026-01-15",
        scanners_ran=["semgrep"],
        not_checked=["trivy", "pip-audit", "gitleaks"],
    )

    # The raw 2-char secret must not appear anywhere (full or partial) in HTML
    assert '"ab"' not in html_out, \
        "the raw secret 'ab' must not appear in the report HTML"
    assert "'ab'" not in html_out, \
        "the raw secret 'ab' must not appear in the report HTML (single-quoted)"
    assert "Fixed, checked again on 2026-01-15 at commit abc123def" in html_out


if __name__ == "__main__":
    test_two_char_secret_value_masked()
    test_short_secret_via_generate_report_html()
    print("Short secret leak tests passed.")
