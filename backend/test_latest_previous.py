"""Tests for checkup._latest_previous, the picker for the newest saved run.

Only temporary folders are used. Each run folder is shaped like the ones
checkup.run_checkup writes: a dated folder holding a findings.json saved
checkup object.
"""

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))

import checkup


def _saved_run(customer, name, findings="file"):
    run_dir = customer / name
    run_dir.mkdir(parents=True)
    target = run_dir / "findings.json"
    if findings == "file":
        target.write_text(
            json.dumps({"date": name[:10], "scanners_ran": ["semgrep"], "findings": []}),
            encoding="utf-8",
        )
    elif findings == "folder":
        target.mkdir()
    return run_dir


def test_newest_dated_run_is_previous(tmp_path):
    customer = tmp_path / "customer"
    _saved_run(customer, "2026-12-23")
    older = _saved_run(customer, "2026-12-24")
    newest = _saved_run(customer, "2026-12-25")
    assert checkup._latest_previous(customer) == newest
    assert checkup._latest_previous(customer) != older


def test_second_run_on_the_same_day_is_compared_by_number(tmp_path):
    customer = tmp_path / "customer"
    _saved_run(customer, "2026-12-25")
    _saved_run(customer, "2026-12-25-9")
    tenth = _saved_run(customer, "2026-12-25-10")
    assert checkup._latest_previous(customer) == tenth


def test_a_later_day_beats_a_higher_number_on_an_earlier_day(tmp_path):
    customer = tmp_path / "customer"
    _saved_run(customer, "2026-12-25-10")
    next_day = _saved_run(customer, "2026-12-26")
    assert checkup._latest_previous(customer) == next_day


def test_a_folder_that_was_never_saved_is_not_previous(tmp_path):
    customer = tmp_path / "customer"
    _saved_run(customer, "2026-12-24")
    (customer / "2026-12-25").mkdir()
    assert checkup._latest_previous(customer) == customer / "2026-12-24"


@pytest.mark.parametrize("kind", ["missing", "empty", "file", "no-saved-runs"])
def test_broken_or_empty_input_has_no_previous(tmp_path, kind):
    customer = tmp_path / "customer"
    if kind == "empty":
        customer.mkdir()
    elif kind == "file":
        customer.write_text("not a folder", encoding="utf-8")
    elif kind == "no-saved-runs":
        customer.mkdir()
        (customer / "notes.txt").write_text("not a run", encoding="utf-8")
        (customer / "2026-12-25").mkdir()
        (customer / "2026-12-26").mkdir()
        (customer / "2026-12-26" / "findings.json").mkdir()
    assert checkup._latest_previous(customer) is None


def test_a_malformed_run_name_never_beats_a_dated_run(tmp_path):
    customer = tmp_path / "customer"
    _saved_run(customer, "archive")
    dated = _saved_run(customer, "2026-12-25")
    assert checkup._latest_previous(customer) == dated
