"""Tests for _split_ran() in compare_reports.py (card 2691).

_split_ran() turns the repeated or comma separated --ran values that
argparse hands to main() into one flat list of scanner names, or None
when no names were given at all. Only this function is exercised here:
no network, no scanners, no other repo files needed.
"""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__)))

from compare_reports import _split_ran


def test_one_scanner_name():
    assert _split_ran(["semgrep"]) == ["semgrep"]


def test_comma_separated_value_is_split():
    assert _split_ran(["semgrep,gitleaks"]) == ["semgrep", "gitleaks"]


def test_repeated_values_and_mixed_spacing():
    assert _split_ran(["semgrep", "gitleaks, trivy"]) == [
        "semgrep",
        "gitleaks",
        "trivy",
    ]


def test_surrounding_whitespace_is_dropped():
    assert _split_ran(["  semgrep  ", "\tgitleaks\n"]) == ["semgrep", "gitleaks"]


def test_any_iterable_works():
    assert _split_ran(("semgrep", "gitleaks")) == ["semgrep", "gitleaks"]


def test_missing_input_is_unknown():
    assert _split_ran(None) is None


def test_empty_input_is_unknown():
    assert _split_ran([]) is None


def test_input_with_no_names_is_unknown():
    # argparse gives [""] for `--ran ""` and [","] for `--ran ,`.
    # Those carry no scanner name, so they mean the same as no --ran at
    # all: the scanners that ran the second time are unknown.
    assert _split_ran([""]) is None
    assert _split_ran(["  "]) is None
    assert _split_ran([","]) is None
    assert _split_ran(["", " , "]) is None
