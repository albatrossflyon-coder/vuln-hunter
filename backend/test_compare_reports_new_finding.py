"""Tests for compare_findings new-findings logic (card 3754).

The new loop must collect unmatched after-findings, not re-scan from the
start of after_list (which shares entries with still_open and loses the
actual second copy when before had fewer items than after).
"""
import os
import sys
sys.path.insert(0, os.path.dirname(__file__))
from compare_reports import compare_findings


def _f(rule_id="sql-injection", line=1, scanner="semgrep"):
    return {
        "rule_id": rule_id,
        "file": "app.py",
        "line": line,
        "start_line": line,
        "severity": "HIGH",
        "scanner": scanner,
        "message": f"{rule_id} at line {line}",
        "matched_code": "cursor.execute(q)",
        "snippet": "cursor.execute(q)",
    }


def test_two_after_findings_one_before_new_bucket_gets_the_right_one():
    """before=1 item, after=2 items: new must be the second after item."""
    before = [_f(line=1)]
    after = [_f(line=1), _f(line=7)]  # same key, different line
    result = compare_findings(before, after, ["semgrep"])

    # still_open gets the first after item (line 1)
    assert len(result["still_open"]) == 1
    assert result["still_open"][0]["line"] == 1

    # new gets the second after item (line 7), not a copy of still_open
    assert len(result["new"]) == 1
    assert result["new"][0]["line"] == 7

    # they must be different dicts
    assert result["still_open"][0] is not result["new"][0]

    assert result["counts"] == {"fixed": 0, "still_open": 1, "new": 1}


def test_three_after_two_before_new_bucket_gets_right_two():
    before = [_f(line=1), _f(line=2)]
    after = [_f(line=1), _f(line=2), _f(line=3)]
    result = compare_findings(before, after, ["semgrep"])

    assert len(result["still_open"]) == 2
    assert [f["line"] for f in result["still_open"]] == [1, 2]
    assert len(result["new"]) == 1
    assert result["new"][0]["line"] == 3


def test_same_dict_reference_not_in_both_buckets():
    """Each finding appears in at most one of still_open/new/fixed."""
    one_dup = _f(line=5)
    before = [one_dup]
    after = [_f(line=5), _f(line=5)]
    result = compare_findings(before, after, ["semgrep"])

    still_open_ids = {id(f) for f in result["still_open"]}
    new_ids = {id(f) for f in result["new"]}
    assert still_open_ids.isdisjoint(new_ids), "same dict in still_open and new"

