"""Regression tests for to_sarif() repo-root path normalization (card 3684)."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from sarif import to_sarif


def _finding(path: str, start_line: int = 1, end_line: int = 1) -> dict:
    return {
        "rule_id": "rule-x",
        "path": path,
        "start_line": start_line,
        "end_line": end_line,
        "message": "msg",
        "exploitability": "medium",
        "severity": "MEDIUM",
    }


def _uri(finding: dict, repo_root: str = "") -> str:
    doc = to_sarif([finding], tool_name="test", repo_root=repo_root or None)
    return doc["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]


def test_abs_path_normalized_against_repo_root():
    assert _uri(_finding("/home/me/app/src/a.py"), repo_root="/home/me/app") == "src/a.py"


def test_backslash_paths_use_forward_slashes():
    assert _uri(_finding("C:\\work\\app\\a\\b.py"), repo_root="C:\\work\\app") == "a/b.py"


def test_already_relative_path_stays_unchanged():
    assert _uri(_finding("a/b.py"), repo_root="/home/me/app") == "a/b.py"


def test_windows_drive_root_normalization():
    """Test Windows drive root path normalization fix."""
    # When repo_root is C:\, path C:/work/app/x.py should become /work/app/x.py
    # (old code would give "work/app/x.py" missing the leading slash)
    finding = _finding("C:/work/app/a/b.py")
    assert _uri(finding, repo_root="C:\\") == "/work/app/a/b.py"
    # Also test C:/ format
    assert _uri(finding, repo_root="C:/") == "/work/app/a/b.py"
