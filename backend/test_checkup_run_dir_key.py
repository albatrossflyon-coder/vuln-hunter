"""Tests for checkup._run_dir_key, the key that orders saved checkup runs.

A saved run folder is named by _make_run_dir as YYYY-MM-DD or
YYYY-MM-DD-N, so the key must order by day first and by run number as a
number (2024-01-01-10 is newer than 2024-01-01-2, never older).
No scanner runs here: every input is a Path or a temporary folder.
"""

import os
import sys
from pathlib import Path

sys.path.insert(0, os.path.join(os.path.dirname(__file__)))

import checkup
from checkup import _run_dir_key


def _key(name):
    return _run_dir_key(Path(name))


# --- the normal case: a real run folder name -----------------------------


def test_a_day_folder_is_run_number_one():
    assert _key("2026-12-25") == ("2026-12-25", 1, "2026-12-25")


def test_a_numbered_folder_keeps_its_number():
    assert _key("2026-12-25-2") == ("2026-12-25", 2, "2026-12-25-2")


def test_run_numbers_compare_as_numbers_not_text():
    # Text order would put "-2" above "-10"; the run number must win.
    assert _key("2026-12-25-10") > _key("2026-12-25-2")
    assert _key("2026-12-25-2") > _key("2026-12-25")
    assert _key("2026-12-25-10") > _key("2026-12-25-9")


def test_a_later_day_wins_over_many_runs_of_an_earlier_day():
    assert _key("2026-12-26") > _key("2026-12-25-99")


# --- empty or missing input ---------------------------------------------


def test_empty_name_falls_back_to_the_name():
    assert _key("") == ("", 0, "")


def test_a_missing_folder_is_only_a_name():
    # _run_dir_key is pure: it must not look at the disk for this path.
    missing = Path("no-such-run-folder")
    assert not missing.exists()
    assert _run_dir_key(missing) == ("", 0, "no-such-run-folder")


# --- broken input -------------------------------------------------------


def test_names_that_are_not_run_folders_fall_back():
    for name in (
        "notes",
        "run-2026-12-25",
        "2026-1-1",
        "2026-12-25-",
        "2026-12-25-2-3",
        "2026-12-25x",
        "x2026-12-25",
    ):
        assert _key(name) == ("", 0, name), name


def test_impossible_calendar_dates_are_not_run_folders():
    # No run folder can have these names, and as plain text they would sort
    # above every real run and be picked as "the previous run" forever.
    for name in ("2026-02-30", "2026-13-01", "2026-99-99", "0000-01-01"):
        assert _key(name) == ("", 0, name), name


def test_non_ascii_digits_are_not_run_folders():
    # Python's \d also matches Arabic-Indic and full-width digits, and those
    # code points sort above ASCII, so they would beat every real run.
    for name in ("\u0662\u0660\u0662\u0666-\u0661\u0662-\u0662\u0665", "\uff12\uff10\uff12\uff16-\uff11\uff12-\uff12\uff15"):
        assert _key(name) == ("", 0, name), name


# --- the caller: _latest_previous picks the newest saved run -------------


def _run_folder(customer, name):
    folder = customer / name
    folder.mkdir()
    (folder / "findings.json").write_text('{"findings": []}', encoding="utf-8")
    return folder


def test_latest_previous_uses_the_numbered_run(tmp_path):
    customer = tmp_path / "customer"
    customer.mkdir()
    _run_folder(customer, "2026-12-24")
    _run_folder(customer, "2026-12-25")
    _run_folder(customer, "2026-12-25-2")
    newest = _run_folder(customer, "2026-12-25-10")
    _run_folder(customer, "notes")

    assert checkup._latest_previous(customer) == newest


def test_latest_previous_ignores_a_folder_that_only_looks_like_a_run(tmp_path):
    customer = tmp_path / "customer"
    customer.mkdir()
    real = _run_folder(customer, "2026-12-25")
    _run_folder(customer, "2026-99-99")

    assert checkup._latest_previous(customer) == real
