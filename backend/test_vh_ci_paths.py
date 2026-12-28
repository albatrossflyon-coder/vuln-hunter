"""Findings must carry paths relative to the scanned repo, or GitHub cannot show them on the pull request."""
import json
import sys

import pytest

import vh_ci


def test_paths_in_the_report_are_relative(tmp_path, monkeypatch):
    bad = tmp_path / "src" / "b.py"
    bad.parent.mkdir()
    bad.write_text("x = 1\n")
    monkeypatch.setattr(vh_ci, "run_scan", lambda repo, files=None: [
        {"rule_id": "r", "severity": "ERROR", "path": str(bad), "start_line": 1, "end_line": 1, "message": "m", "snippet": "x"}])
    out = tmp_path / "out.sarif"
    monkeypatch.setattr(sys, "argv", ["vh_ci", "--repo-path", str(tmp_path), "--sarif-out", str(out)])
    with pytest.raises(SystemExit) as stop:
        vh_ci.main()
    assert stop.value.code == 1
    place = json.loads(out.read_text())["runs"][0]["results"][0]["locations"][0]["physicalLocation"]
    assert place["artifactLocation"]["uri"] == "src/b.py"


def test_none_path_does_not_crash(tmp_path, monkeypatch):
    """A finding with path=None must not crash the path rewrite loop."""
    monkeypatch.setattr(vh_ci, "run_scan", lambda repo, files=None: [
        {"rule_id": "r", "severity": "ERROR", "path": None, "start_line": 1, "end_line": 1, "message": "m", "snippet": "x"}])
    out = tmp_path / "out.sarif"
    monkeypatch.setattr(sys, "argv", ["vh_ci", "--repo-path", str(tmp_path), "--sarif-out", str(out)])
    with pytest.raises(SystemExit) as stop:
        vh_ci.main()
    assert stop.value.code == 1
