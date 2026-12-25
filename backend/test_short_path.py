"""Tests for _short_path() in report.py (card 2426).

The function turns a scanner's absolute finding path into a path inside the
scanned repo, so our own folder names never reach a customer. The inputs here
are shaped like the saved findings the two callers send: "file" or "path" is
an absolute path written by a scanner, and repo_path is the scanned repo root.
"""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__)))

from report import _short_path

REPO = "/srv/scans/GG-demo-shop"


def test_normal_finding_path_becomes_relative():
    """The usual case: a scanner saved an absolute path inside the repo."""
    assert _short_path(REPO + "/backend/report.py", REPO) == "backend/report.py"


def test_caller_reads_file_before_path():
    """Both callers send f.get("file") or f.get("path")."""
    finding = {"file": REPO + "/backend/main.py", "path": "/tmp/elsewhere.py"}
    assert _short_path(finding.get("file") or finding.get("path"), REPO) == "backend/main.py"


def test_empty_or_missing_input():
    """No path, or no finding fields at all, gives an empty location."""
    assert _short_path(None, REPO) == ""
    assert _short_path("", REPO) == ""
    finding = {"rule_id": "scanner-failed.semgrep"}
    assert _short_path(finding.get("file") or finding.get("path"), REPO) == ""


def test_broken_input_does_not_crash():
    """Malformed saved values are turned into text, never an exception."""
    assert _short_path(123, REPO) == "123"
    assert _short_path("/tmp/a.py", None) == "/tmp/a.py"


def test_windows_separators_and_trailing_repo_slash():
    """Windows paths and a repo root with a trailing separator still shorten."""
    assert _short_path(
        r"C:\work\GG-demo-shop\backend\app.py", "C:/work/GG-demo-shop/"
    ) == "backend/app.py"


def test_repo_root_match_ignores_case():
    """A drive or folder spelled in another case is still the same repo."""
    assert _short_path("/SRV/scans/GG-Demo-Shop/backend/app.py", REPO) == "backend/app.py"


def test_path_outside_repo_is_unchanged():
    """A finding from somewhere else keeps its full path."""
    assert _short_path("/tmp/other/app.py", REPO) == "/tmp/other/app.py"


def test_path_with_repo_prefix_but_not_a_boundary_is_unchanged():
    """A sibling folder whose name starts with the repo name is not inside it."""
    assert _short_path(REPO + "-old/backend/app.py", REPO) == REPO + "-old/backend/app.py"


def test_repo_root_itself_is_not_leaked():
    """A finding located at the repo root must not print our folder name.

    A failed scanner is saved with path == the resolved repo root, so this is
    real caller data, not a made-up edge.
    """
    assert _short_path(REPO, REPO) == ""
    assert _short_path(REPO + "/", REPO) == ""
    assert _short_path(REPO, REPO + "/") == ""
