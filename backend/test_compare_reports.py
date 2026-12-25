"""Tests for compare_reports.py (card 1701).

Runs only its own checks against compare_reports.py; no network, no model
calls, no other repo files needed.
"""

import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__)))

from compare_reports import (
    compare_findings,
    generate_compare_html,
    load_findings,
    main,
)


def _finding(rule_id, code, line=1, scanner="semgrep", severity="HIGH", **extra):
    finding = {
        "rule_id": rule_id,
        "file": "app.py",
        "path": "app.py",
        "line": line,
        "start_line": line,
        "severity": severity,
        "scanner": scanner,
        "message": f"{rule_id} problem",
        "matched_code": code,
        "snippet": code,
        "suggested_fix": f"Fix {rule_id}.",
    }
    finding.update(extra)
    return finding


def test_fixed():
    before = [_finding("sql-injection", "cursor.execute(q)")]
    result = compare_findings(before, [], ["semgrep"])

    assert [f["rule_id"] for f in result["fixed"]] == ["sql-injection"]
    assert result["still_open"] == []
    assert result["new"] == []
    assert result["counts"] == {"fixed": 1, "still_open": 0, "new": 0}

    page = generate_compare_html(before, [], scanners_ran=["semgrep"])
    assert "A visitor can change the database question" in page
    assert "not checked again" not in page


def test_still_open():
    before = [_finding("sql-injection", "cursor.execute(q)", line=3)]
    after = [_finding("sql-injection", "cursor.execute(q)", line=3)]
    result = compare_findings(before, after, ["semgrep"])

    assert len(result["still_open"]) == 1
    assert result["fixed"] == []
    assert result["new"] == []
    assert result["counts"] == {"fixed": 0, "still_open": 1, "new": 0}

    page = generate_compare_html(before, after, scanners_ran=["semgrep"])
    assert "Still open" in page


def test_new():
    after = [_finding("xss", "innerHTML = userInput")]
    result = compare_findings([], after, ["semgrep"])

    assert [f["rule_id"] for f in result["new"]] == ["xss"]
    assert result["fixed"] == []
    assert result["still_open"] == []
    assert result["counts"] == {"fixed": 0, "still_open": 0, "new": 1}


def test_moved_line_is_still_open_not_fixed_plus_new():
    before = [_finding("sql-injection", "cursor.execute(q)", line=8)]
    after = [_finding("sql-injection", "cursor.execute(q)", line=19)]
    result = compare_findings(before, after, ["semgrep"])

    assert len(result["still_open"]) == 1
    assert result["still_open"][0]["line"] == 19
    assert result["fixed"] == []
    assert result["new"] == []


def test_duplicates_are_counted_one_by_one():
    one = _finding("sql-injection", "cursor.execute(q)")

    two_before_one_after = compare_findings([dict(one), dict(one)], [dict(one)], ["semgrep"])
    assert len(two_before_one_after["still_open"]) == 1
    assert len(two_before_one_after["fixed"]) == 1
    assert two_before_one_after["new"] == []

    one_before_two_after = compare_findings([dict(one)], [dict(one), dict(one)], ["semgrep"])
    assert len(one_before_two_after["still_open"]) == 1
    assert one_before_two_after["fixed"] == []
    assert len(one_before_two_after["new"]) == 1

    two_and_two = compare_findings([dict(one), dict(one)], [dict(one), dict(one)], ["semgrep"])
    assert len(two_and_two["still_open"]) == 2
    assert two_and_two["fixed"] == []
    assert two_and_two["new"] == []


def test_empty_lists_are_allowed(tmp_path):
    result = compare_findings([], [], [])
    assert result["counts"] == {"fixed": 0, "still_open": 0, "new": 0}

    page = generate_compare_html([], [])
    assert "What changed since your last checkup" in page
    assert "None." in page

    before = tmp_path / "before.json"
    after = tmp_path / "after.json"
    out = tmp_path / "out.html"
    before.write_text("[]", encoding="utf-8")
    after.write_text("[]", encoding="utf-8")
    assert main([str(before), str(after), str(out)]) == 0
    assert out.is_file()


def test_broken_file_stops_with_a_clear_message(tmp_path, capsys):
    good = tmp_path / "good.json"
    bad_json = tmp_path / "bad.json"
    bad_shape = tmp_path / "shape.json"
    out = tmp_path / "out.html"
    good.write_text("[]", encoding="utf-8")
    bad_json.write_text("{not json", encoding="utf-8")
    bad_shape.write_text(json.dumps({"findings": []}), encoding="utf-8")

    assert main([str(bad_json), str(good), str(out)]) == 2
    err = capsys.readouterr().err
    assert "compare_reports" in err
    assert "not valid JSON" in err
    assert not out.exists()

    assert main([str(bad_shape), str(good), str(out)]) == 2
    err = capsys.readouterr().err
    assert "must hold a JSON list" in err
    assert not out.exists()

    try:
        load_findings(str(bad_json))
    except ValueError as exc:
        assert "not valid JSON" in str(exc)
    else:
        raise AssertionError("a broken file must raise a clear ValueError")


def test_secret_in_a_finding_is_masked():
    secret = "sk-live-4f8a2c9e1b0d"
    finding = _finding(
        "hardcoded-secret",
        f'api_key = "{secret}"',
        message=f"the key {secret} was committed",
        suggested_fix=f"remove {secret} and use the environment",
    )
    page = generate_compare_html([finding], [], scanners_ran=["semgrep"])

    assert secret not in page
    assert "api_key" in page
    assert "****" in page


def test_scanner_that_did_not_run_is_not_called_fixed():
    semgrep = _finding("sql-injection", "cursor.execute(q)", scanner="semgrep")
    gitleaks = _finding("github-pat", "ghp_example", scanner="gitleaks")

    result = compare_findings([semgrep, gitleaks], [], ["semgrep"])
    assert [f["rule_id"] for f in result["fixed"]] == ["sql-injection"]
    assert result["not_checked_by_scanner"] == {"gitleaks": 1}
    assert result["counts"]["fixed"] == 1

    page = generate_compare_html([semgrep, gitleaks], [], scanners_ran=["semgrep"])
    assert "not checked again" in page
    assert "gitleaks" in page

    unknown = compare_findings([semgrep, gitleaks], [])
    assert unknown["fixed"] == []
    assert unknown["not_checked_by_scanner"] == {"gitleaks": 1, "semgrep": 1}
    unknown_page = generate_compare_html([semgrep, gitleaks], [])
    assert "not checked again" in unknown_page
    assert "No list of scanners that ran" in unknown_page


def test_cli_ran_list_and_escaping(tmp_path):
    before = tmp_path / "before.json"
    after = tmp_path / "after.json"
    out = tmp_path / "out.html"
    before.write_text(
        json.dumps([_finding("sql-injection", "cursor.execute(q)")]),
        encoding="utf-8",
    )
    after.write_text("[]", encoding="utf-8")

    assert main([str(before), str(after), str(out), "--ran", "semgrep"]) == 0
    page = out.read_text(encoding="utf-8")
    assert "not checked again" not in page
    assert "Fixed" in page

    unsafe = _finding("<script>alert(1)</script>", "<img src=x onerror=alert(1)>")
    unsafe_page = generate_compare_html([unsafe], [], scanners_ran=["semgrep"])
    assert "<script>alert(1)</script>" not in unsafe_page
    assert "<img src=x onerror=alert(1)>" not in unsafe_page
    assert "&lt;script&gt;" in unsafe_page
