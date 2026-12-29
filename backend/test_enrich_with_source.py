"""Tests for scanner._enrich_with_source().

The function turns one semgrep result into the finding dict the rest of the
pipeline uses. These tests feed it semgrep-shaped items and real files in
temporary folders only; no scan, service or network is involved.
"""

import sys
import tempfile
from pathlib import Path

# Make backend/ importable no matter which directory pytest is started from.
sys.path.insert(0, str(Path(__file__).resolve().parent))

from scanner import _enrich_with_source


def _semgrep_item(path, start_line, end_line, *, severity="ERROR", metadata=None):
    """One result shaped like semgrep's --json output."""
    return {
        "check_id": "python.lang.security.audit.subprocess-shell-true.subprocess-shell-true",
        "path": str(path),
        "start": {"line": start_line, "col": 5, "offset": 0},
        "end": {"line": end_line, "col": 20, "offset": 0},
        "extra": {
            "message": "Found subprocess call that uses a shell",
            "severity": severity,
            "metadata": metadata if metadata is not None else {
                "cwe": ["CWE-78"],
                "owasp": ["A03:2021 - Injection"],
            },
            "lines": "subprocess.run(cmd, shell)",
        },
    }


def test_enrich_normal_file_keeps_exact_snippet_and_matched_code():
    with tempfile.TemporaryDirectory(prefix="vh_enrich_") as tmp:
        src = Path(tmp) / "app.py"
        src.write_text("\n".join(f"line{i}" for i in range(1, 11)) + "\n", encoding="utf-8")

        result = _enrich_with_source(_semgrep_item(src, 5, 6))

    assert result["rule_id"] == "python.lang.security.audit.subprocess-shell-true.subprocess-shell-true"
    assert result["path"] == str(src)
    assert result["start_line"] == 5
    assert result["end_line"] == 6
    assert result["message"] == "Found subprocess call that uses a shell"
    assert result["severity"] == "ERROR"
    assert result["cwe"] == "CWE-78"
    assert result["owasp"] == "A03:2021 - Injection"
    # 3 lines before and 3 lines after, clamped to the file, with 1-based numbers.
    assert result["snippet"] == "\n".join(f"{i}: line{i}" for i in range(2, 10))
    # Only the matched lines, used for fingerprinting.
    assert result["matched_code"] == "line5\nline6"


def test_enrich_empty_file_returns_empty_source_fields():
    with tempfile.TemporaryDirectory(prefix="vh_enrich_") as tmp:
        src = Path(tmp) / "empty.py"
        src.write_text("", encoding="utf-8")

        result = _enrich_with_source(_semgrep_item(src, 1, 1))

    assert result["snippet"] == ""
    assert result["matched_code"] == ""
    assert result["rule_id"].endswith("subprocess-shell-true")


def test_enrich_missing_file_returns_empty_source_fields():
    with tempfile.TemporaryDirectory(prefix="vh_enrich_") as tmp:
        missing = Path(tmp) / "not_there.py"

        result = _enrich_with_source(_semgrep_item(missing, 3, 4))

    assert result["snippet"] == ""
    assert result["matched_code"] == ""
    assert result["severity"] == "ERROR"


def test_enrich_never_read_file_returns_empty_source_fields():
    with tempfile.TemporaryDirectory(prefix="vh_enrich_") as tmp:
        secret = Path(tmp) / ".env"
        secret.write_text("API_KEY=do-not-read\n", encoding="utf-8")

        result = _enrich_with_source(_semgrep_item(secret, 1, 1))

    assert result["snippet"] == ""
    assert result["matched_code"] == ""


def test_enrich_line_past_end_of_file_does_not_crash():
    with tempfile.TemporaryDirectory(prefix="vh_enrich_") as tmp:
        src = Path(tmp) / "short.py"
        src.write_text("only one line\n", encoding="utf-8")

        result = _enrich_with_source(_semgrep_item(src, 10, 12))

    assert result["snippet"] == ""
    assert result["matched_code"] == ""


def test_enrich_broken_path_that_is_a_directory_does_not_crash():
    """A semgrep item whose path is not a readable file is broken input.

    path.exists() is true for a directory, so the old code tried to read it
    as text and raised IsADirectoryError. Broken input must yield empty
    source fields instead of taking down the scan.
    """
    with tempfile.TemporaryDirectory(prefix="vh_enrich_") as tmp:
        result = _enrich_with_source(_semgrep_item(Path(tmp), 1, 1))

    assert result["snippet"] == ""
    assert result["matched_code"] == ""


def test_enrich_start_line_zero_handled_correctly():
    """Test that start_line=0 produces correct matched_code (regression test).

    The original code had a bug where lines[start_line - 1 : end_line]
    would produce lines[-1 : 1] = [] when start_line=0, causing matched_code
    to be empty incorrectly.
    """
    with tempfile.TemporaryDirectory(prefix="vh_enrich_") as tmp:
        src = Path(tmp) / "app.py"
        src.write_text("line1\nline2\nline3\nline4\nline5\n", encoding="utf-8")

        # start_line=0 should still produce meaningful matched_code
        result = _enrich_with_source(_semgrep_item(src, 0, 3))

        # matched_code should contain the matched lines, not be empty
        assert result["matched_code"] != "", (
            "matched_code should not be empty even when start_line=0"
        )

def test_enrich_directory_path_returns_empty_source_fields():
    """Test that _enrich_with_source handles directory paths correctly.
    
    This is a regression test for the directory path issue where path.exists()
    returns True for directories, causing IsADirectoryError when trying to read.
    The fix uses path.is_file() to properly guard against this.
    """
    with tempfile.TemporaryDirectory(prefix="vh_enrich_") as tmp:
        result = _enrich_with_source(_semgrep_item(Path(tmp), 1, 1))

    assert result["snippet"] == ""
    assert result["matched_code"] == ""
