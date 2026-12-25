"""Tests for cli._format_scan_time (card 2499).

The only caller is _handle_report, which passes after.get("end_time") from a
telemetry scan row. In SQLite that column is REAL epoch seconds, and it is
NULL when a scan never finished, so the real shapes are float, int or None.
A corrupt row can also hand back a string.
"""

import cli


def test_epoch_seconds_from_a_scan_row():
    # end_time is stored as REAL epoch seconds by telemetry.
    assert cli._format_scan_time(1700000000.0) == "2023-11-14 22:13:20"
    assert cli._format_scan_time(1700000000) == "2023-11-14 22:13:20"
    assert cli._format_scan_time("1700000000") == "2023-11-14 22:13:20"


def test_missing_or_empty_end_time():
    # A scan that never finished has a NULL end_time; an empty string is the
    # same "nothing recorded" case.
    assert cli._format_scan_time(None) == "date not recorded"
    assert cli._format_scan_time("") == "date not recorded"


def test_broken_end_time_falls_back_to_its_text():
    assert cli._format_scan_time("not-a-time") == "not-a-time"


def test_out_of_range_end_time_does_not_raise():
    # A corrupt huge or infinite value must fall back like every other broken
    # input instead of escaping as OverflowError.
    assert cli._format_scan_time(float("inf")) == "inf"
    assert cli._format_scan_time("1e400") == "1e400"
