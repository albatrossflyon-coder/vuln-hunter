"""Tests for checkup._make_run_dir, the dated run folder chooser."""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

import checkup


DAY = "2026-12-25"


def test_missing_customer_folder_is_created_with_the_dated_run_dir(tmp_path):
    customer = tmp_path / "reports" / "customer"

    run_dir = checkup._make_run_dir(customer, DAY)

    assert run_dir == customer / DAY
    assert run_dir.is_dir()


def test_repeated_runs_on_the_same_day_get_numbered_folders(tmp_path):
    customer = tmp_path / "customer"

    run_dirs = [checkup._make_run_dir(customer, DAY) for _ in range(3)]

    assert [path.name for path in run_dirs] == [DAY, f"{DAY}-2", f"{DAY}-3"]
    assert all(path.is_dir() for path in run_dirs)


def test_a_file_with_the_day_name_is_skipped(tmp_path):
    customer = tmp_path / "customer"
    customer.mkdir()
    (customer / DAY).write_text("not a run folder", encoding="utf-8")

    run_dir = checkup._make_run_dir(customer, DAY)

    assert run_dir == customer / f"{DAY}-2"
    assert run_dir.is_dir()


def test_a_file_where_the_customer_folder_belongs_is_an_error(tmp_path):
    customer = tmp_path / "customer"
    customer.write_text("not a folder", encoding="utf-8")

    with pytest.raises(OSError):
        checkup._make_run_dir(customer, DAY)


@pytest.mark.parametrize("day", ["", None, ".", "..", "../outside", f"{DAY}/inside"])
def test_a_day_that_is_not_one_folder_name_is_rejected(tmp_path, day):
    customer = tmp_path / "customer"

    with pytest.raises(ValueError, match="day"):
        checkup._make_run_dir(customer, day)

    assert not (tmp_path / "outside").exists()


def test_an_absolute_day_cannot_write_outside_the_customer_folder(tmp_path):
    customer = tmp_path / "customer"
    outside = tmp_path / "outside"

    with pytest.raises(ValueError, match="day"):
        checkup._make_run_dir(customer, str(outside))

    assert not outside.exists()
