"""SARIF artifact paths must be relative to the scanned repo root (card 3253)."""

import json
import os
import sys

sys.path.insert(0, os.path.dirname(__file__))

from sarif import to_sarif


def _uri(finding, **kwargs):
    doc = to_sarif([finding], **kwargs)
    return doc["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]


def _finding(path):
    return {"rule_id": "r", "message": "m", "path": path, "start_line": 1}


def test_inside_path_becomes_relative_with_forward_slashes():
    assert _uri(_finding("/home/me/app/a/b.py"), repo_root="/home/me/app") == "a/b.py"


def test_inside_path_on_a_standin_dir(tmp_path):
    assert _uri(_finding(str(tmp_path / "a" / "b.py")), repo_root=str(tmp_path)) == "a/b.py"


def test_outside_path_is_unchanged():
    assert _uri(_finding("/home/me/other/a/b.py"), repo_root="/home/me/app") == "/home/me/other/a/b.py"


def test_without_repo_root_output_is_byte_for_byte_unchanged():
    finding = _finding("/home/me/app/a/b.py")
    expected = {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "vuln-hunter",
                "informationUri": "https://github.com/albatrossflyon-coder/vuln-hunter",
                "version": "0.1.0",
                "rules": [{
                    "id": "r",
                    "shortDescription": {"text": "m"},
                    "fullDescription": {"text": "m"},
                    "properties": {},
                }],
            }},
            "results": [{
                "ruleId": "r",
                "level": "note",
                "message": {"text": "m"},
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": {"uri": "/home/me/app/a/b.py"},
                        "region": {"startLine": 1, "endLine": 1},
                    }
                }],
                "properties": {
                    "exploitability": None,
                    "scanner_severity": None,
                    "suggested_fix": None,
                },
            }],
        }],
    }
    assert json.dumps(to_sarif([finding]), sort_keys=True) == json.dumps(expected, sort_keys=True)


def test_repo_root_as_path_object():
    from pathlib import Path
    assert _uri(_finding("/home/me/app/a/b.py"), repo_root=Path("/home/me/app")) == "a/b.py"


def test_backslash_paths_use_forward_slashes():
    assert _uri(_finding(r"C:\work\app\a\b.py"), repo_root=r"C:\work\app") == "a/b.py"


def test_already_relative_path_stays_unchanged():
    assert _uri(_finding("a/b.py"), repo_root="/home/me/app") == "a/b.py"
