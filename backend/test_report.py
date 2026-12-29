"""Tests for the HTML customer report (card 1552).

Runs only its own checks against report.py; no network, no model calls, no
other repo files needed.
"""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__)))

from report import (
    generate_report_html,
    mask_secrets,
    finding_key as _finding_key,
)


def test_one_fixed_one_still_open():
    """A before scan + after scan: one finding gone (Fixed), one still there (Still open)."""
    before = [
        {
            "rule_id": "hardcoded-secret",
            "file": "config.py",
            "path": "config.py",
            "line": 10,
            "start_line": 10,
            "severity": "CRITICAL",
            "message": "API key committed to source",
            "matched_code": "api_key = \"sk-live-123\"",
            "suggested_fix": "Remove the key and load it from the environment.",
            "ai_reasoning": "The key is stored in plain text and was pushed to git.",
        },
        {
            "rule_id": "unsafe-eval",
            "file": "app.py",
            "path": "app.py",
            "line": 42,
            "start_line": 42,
            "severity": "MEDIUM",
            "message": "eval() on user input",
            "matched_code": "eval(request.args['q'])",
            "suggested_fix": "Use a safe expression parser instead of eval().",
            "ai_reasoning": "eval() executes arbitrary Python, which is a code-injection risk.",
        },
    ]
    after = [
        # unsafe-eval still present in the after scan -> Still open
        {
            "rule_id": "unsafe-eval",
            "file": "app.py",
            "path": "app.py",
            "line": 43,  # moved a line; same finding by key
            "start_line": 43,
            "severity": "MEDIUM",
            "message": "eval() on user input",
            "matched_code": "eval(request.args['q'])",
            "suggested_fix": "Use a safe expression parser instead of eval().",
            "ai_reasoning": "eval() executes arbitrary Python, which is a code-injection risk.",
        }
        # hardcoded-secret is NOT in the after scan -> Fixed
    ]

    html_out = generate_report_html(
        before_findings=before,
        after_findings=after,
        repo_path="/repo",
        after_scan_id="after-1",
        after_commit="abc123def",
        after_date="2026-01-15",
        scanners_ran=["semgrep"],
        not_checked=["trivy", "pip-audit", "gitleaks"],
    )

    assert "Fixed, checked again on 2026-01-15 at commit abc123def" in html_out, \
        "the fixed finding must show a fixed proof state with date and commit"
    assert "Still open" in html_out, \
        "the open finding must show a still-open proof state"

    # Each finding is its own <h3> block. Confirm the fixed one is fixed and
    # the open one is open, and that neither is mislabelled.
    blocks = html_out.split("<h3>")
    fixed_block = next(b for b in blocks if "hardcoded-secret" in b)
    open_block = next(b for b in blocks if "unsafe-eval" in b)
    assert "Fixed, checked again on 2026-01-15 at commit abc123def" in fixed_block, \
        "hardcoded-secret must be the fixed one"
    assert "Still open" not in fixed_block, \
        "the fixed finding must not also say Still open"
    assert "Still open" in open_block, \
        "unsafe-eval must be the open one"
    assert "Fixed, checked again" not in open_block, \
        "the open finding must not claim to be fixed"

    # Counts: after scan has 1 MEDIUM open; before scan had CRITICAL + MEDIUM
    # Summary reflects the union of all findings shown
    assert "CRITICAL" in html_out
    assert "MEDIUM" in html_out


def test_counts_split_open_and_fixed_and_no_private_paths():
    root = "C:/Users/someone/work/shop"
    a = {"rule_id": "sql", "severity": "ERROR", "file": "C:\\Users\\someone\\work\\shop\\app.py", "line": 8, "snippet": "x"}
    b = {"rule_id": "shell", "severity": "ERROR", "file": root + "/run.py", "line": 12, "snippet": "y"}
    out = generate_report_html([a, b], [b], root, "s2", "abc", "2026-01-15", ["semgrep"])
    assert "HIGH</span></td><td>1</td><td>1</td>" in out
    assert "<b>Total</b></td><td><b>1</b></td><td><b>1</b></td>" in out
    assert "someone" not in out and "app.py:8" in out and "run.py:12" in out


def test_planted_key_never_shows_in_full():
    """A real-looking API key embedded in the source code must never appear in
    full in the HTML output."""
    key_value = "sk-live-4f8a2c9e1b0d"
    before = [
        {
            "rule_id": "hardcoded-secret",
            "file": "config.py",
            "path": "config.py",
            "line": 10,
            "start_line": 10,
            "severity": "CRITICAL",
            "message": "API key committed to source",
            "matched_code": f"api_key = \"{key_value}\"",
            "suggested_fix": "Remove the key and load it from the environment.",
            "ai_reasoning": "A real production key was committed.",
        },
    ]
    after = []

    html_out = generate_report_html(
        before_findings=before,
        after_findings=after,
        repo_path="/repo",
        after_scan_id="after-1",
        after_commit="abc123",
        after_date="2026-01-15",
        scanners_ran=["semgrep"],
    )

    assert key_value not in html_out, \
        f"the full key {key_value} must not appear in the HTML report"
    assert "****" in html_out, \
        "the key should be masked with **** instead of shown in full"


def test_script_tags_escaped():
    """A <script> tag planted in the customer's code must be escaped in the
    output so it cannot execute when the report is opened in a browser."""
    malicious_code = "<script>document.cookie</script>"
    before = [
        {
            "rule_id": "xss-test",
            "file": "page.py",
            "path": "page.py",
            "line": 1,
            "start_line": 1,
            "severity": "LOW",
            "message": "Potential XSS",
            "matched_code": f"user_input = {malicious_code!r}",
            "suggested_fix": "Sanitise user input before rendering.",
            "ai_reasoning": "Raw user input is injected into the page without escaping.",
        },
    ]
    after = [dict(before[0])]  # still open

    html_out = generate_report_html(
        before_findings=before,
        after_findings=after,
        repo_path="/repo",
        after_scan_id="after-1",
        after_commit="abc123",
        after_date="2026-01-15",
        scanners_ran=["semgrep"],
    )

    # The raw tag must NOT appear verbatim anywhere in the output
    assert "<script>" not in html_out, \
        "a planted <script> tag must be escaped, not passed through verbatim"
    # The escaped form must be present
    assert "&lt;script&gt;" in html_out, \
        "the <script> tag should be HTML-escaped as &lt;script&gt;"


def test_mask_secrets_no_secret_leaks_with_colon():
    """mask_secrets must not leak secret values. _SECRET_RE on line 124 once
    included m.group(4) (the full secret value) after the mask, which the
    reviewer caught. access_key: is not covered by _SECRET_ENV_RE, so the leak
    from _SECRET_RE shows through the whole pipeline unless it is fixed."""
    secret = "abcdef0123456789abcdef0123456789abcdef0123"
    masked = mask_secrets(f'access_key: "{secret}"')
    assert secret not in masked, f"mask_secrets leaks the secret: {masked!r}"
    assert "****" in masked, "the value should be masked with ****"


def test_ai_reasoning_not_fixed_when_only_semgrep_ran():
    """ai-reasoning.business-logic is its own scanner. A re-scan that ran only
    semgrep never checked it again, so it must not be marked fixed."""
    before = [
        {
            "rule_id": "ai-reasoning.business-logic",
            "file": "app.py",
            "path": "app.py",
            "line": 5,
            "start_line": 5,
            "severity": "HIGH",
            "message": "delete without ownership check",
            "matched_code": "db.delete(resource_id)",
            "explanation": "No ownership check before delete.",
        },
    ]
    after = []
    html_out = generate_report_html(
        before_findings=before,
        after_findings=after,
        repo_path="/repo",
        after_scan_id="after-1",
        after_commit="abc1234",
        after_date="2026-12-25",
        scanners_ran=["semgrep"],
    )
    assert "Fixed, checked again" not in html_out, \
        "ai-reasoning must not be marked fixed when only semgrep ran"
    assert "Still open" in html_out


def test_mask_secrets_hides_three_secret_shapes():
    """mask_secrets must hide STRIPE_SECRET_KEY, AWS_SECRET_ACCESS_KEY and
    database URLs, not just api_key/password shapes."""
    stripe = "rk_live_" + "exampledummyvalue"
    secret_value = "[REDACTED]"
    cases = [
        ('STRIPE_SECRET_KEY = "' + stripe + '"', stripe),
        ('AWS_SECRET_ACCESS_KEY: "' + secret_value + '"', secret_value),
        ("postgres://" + secret_value + "@db.internal:5432/app", secret_value),
        ("redis://:" + secret_value + "@cache.internal:6379", secret_value),
    ]
    for text, secret in cases:
        masked = mask_secrets(text)
        assert secret not in masked, f"mask_secrets leaks {secret!r}: {masked!r}"


def test_no_before_scan_shows_still_open():
    """With no before scan, every finding is Still open -- we never claim
    fixed without a second scan."""
    findings = [
        {
            "rule_id": "x",
            "file": "a.py",
            "path": "a.py",
            "line": 1,
            "start_line": 1,
            "severity": "LOW",
            "message": "m",
            "matched_code": "code",
        },
    ]
    html_out = generate_report_html(
        before_findings=[],
        after_findings=findings,
        repo_path="/repo",
        after_scan_id="s1",
        after_commit="abc",
        after_date="2026-01-15",
        scanners_ran=["semgrep"],
    )
    assert "Still open" in html_out
    assert "Fixed, checked again" not in html_out


def test_finding_key_is_stable_across_line_movements():
    """Two findings for the same rule/file/code match by key even if the
    line number shifts."""
    a = {
        "rule_id": "r",
        "path": "f.py",
        "file": "f.py",
        "start_line": 10,
        "matched_code": "foo(x)",
    }
    b = {
        "rule_id": "r",
        "path": "f.py",
        "file": "f.py",
        "start_line": 12,  # moved
        "matched_code": "foo(x)",
    }
    assert _finding_key(a) == _finding_key(b)


def test_finding_key_treats_null_rule_id_like_missing_or_empty():
    """A finding saved with rule_id=None must get the same identity key as
    the same finding with rule_id missing or "", never the literal "None"."""
    base = {
        "path": "f.py",
        "file": "f.py",
        "start_line": 3,
        "matched_code": "foo(x)",
    }
    null_rule = dict(base, rule_id=None)
    missing_rule = dict(base)
    empty_rule = dict(base, rule_id="")

    assert _finding_key(null_rule) == _finding_key(missing_rule)
    assert _finding_key(null_rule) == _finding_key(empty_rule)

    # A real rule id still separates findings.
    assert _finding_key(dict(base, rule_id="r")) != _finding_key(null_rule)


def test_cli_write_report_end_to_end(tmp_path):
    """Seed a real telemetry DB in-process, then call write_report() directly
    (same code path the CLI runs) to confirm the HTML file is written and
    contains the expected content. The live DB is never touched."""
    import tempfile
    from pathlib import Path

    import telemetry as _telemetry

    with tempfile.TemporaryDirectory() as td:
        tmp_db = Path(td) / "report_smoke.db"
        saved_db = _telemetry.DB_PATH
        _telemetry.DB_PATH = tmp_db
        _telemetry.init_db()
        try:
            sid_before = _telemetry.start_scan("/repo", "smoke-before")
            _telemetry.record_scan_results(
                sid_before,
                ["semgrep"],
                [
                    {
                        "rule_id": "hardcoded-secret",
                        "path": "config.py",
                        "start_line": 10,
                        "end_line": 10,
                        "severity": "CRITICAL",
                        "exploitability": "high",
                        "message": "API key committed",
                        "matched_code": 'api_key = "sk-live-xyz"',
                        "ai_reasoning": "key in source",
                        "triage_status": "open",
                    },
                    {
                        "rule_id": "unsafe-eval",
                        "path": "app.py",
                        "start_line": 42,
                        "end_line": 42,
                        "severity": "MEDIUM",
                        "exploitability": "medium",
                        "message": "eval on input",
                        "matched_code": "eval(x)",
                        "ai_reasoning": "injection risk",
                        "triage_status": "open",
                    },
                ],
            )
            sid_after = _telemetry.start_scan("/repo", "smoke-after")
            _telemetry.record_scan_results(
                sid_after,
                ["semgrep"],
                [
                    {
                        "rule_id": "unsafe-eval",
                        "path": "app.py",
                        "start_line": 43,
                        "end_line": 43,
                        "severity": "MEDIUM",
                        "exploitability": "medium",
                        "message": "eval on input",
                        "matched_code": "eval(x)",
                        "ai_reasoning": "injection risk",
                        "triage_status": "open",
                    },
                ],
            )

            # Read back from the DB
            before_findings = _telemetry.get_findings_by_scan_id(sid_before)
            after_findings = _telemetry.get_findings_by_scan_id(sid_after)
            scanners = _telemetry.get_scanners_for_scan(sid_after)
            assert "semgrep" in scanners

            from report import write_report
            out_html = Path(td) / "report.html"
            written = write_report(
                before_findings,
                after_findings,
                repo_path="/repo",
                after_scan_id=sid_after,
                after_commit="bbb",
                after_date="2026-01-15",
                scanners_ran=scanners,
                out_path=str(out_html),
                not_checked=["trivy", "gitleaks"],
            )
            content = Path(written).read_text()
        finally:
            _telemetry.DB_PATH = saved_db

        assert "Fixed, checked again on 2026-01-15 at commit bbb" in content
        assert "Still open" in content
        assert "trivy" in content
        assert "sk-live-xyz" not in content, "the planted key must not appear in full"
        assert "hardcoded-secret" in content
        assert "unsafe-eval" in content


if __name__ == "__main__":
    test_one_fixed_one_still_open()
    test_planted_key_never_shows_in_full()
    test_script_tags_escaped()
    test_no_before_scan_shows_still_open()
    test_finding_key_is_stable_across_line_movements()
    test_finding_key_treats_null_rule_id_like_missing_or_empty()
    test_cli_end_to_end()



def test_bare_xoxb_token_masked():
    """Test that xoxb- GitHub bot tokens are masked in reports.
    
    GitHub bot tokens starting with xoxb- must be fully masked so the
    prefix xoxb- never appears in the HTML report.
    """
    token = "xoxb" + "-1234567890-abcdefghijklmnop"
    result = mask_secrets(token)
    assert "xoxb-" not in result, f"xoxb- token not masked! Result: {result!r}"
    print("All report tests passed.")


def test_headings_are_plain_words_and_the_rule_name_stays_for_the_developer():
    from report import _plain_title
    assert _plain_title("backend.rules.sql-injection-string-concat") == "A visitor can change the database question"
    assert _plain_title("python.flask.security.injection.user-eval.eval-injection") == "A visitor's text is run as program code"
    assert _plain_title("javascript.lang.security.detect-child-process.detect-child-process") == "A visitor can run commands on the server"
    assert _plain_title("some.pack.odd-new_thing") == "Odd new thing"
    assert _plain_title(None) == "Something to look at"
