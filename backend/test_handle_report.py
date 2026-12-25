"""Tests for _handle_report() in cli.py, the `report` subcommand.

No network, no database and no real report rendering: telemetry lookups are
replaced with stand-ins and write_report is replaced with a recorder, so each
branch of _handle_report() is named and checked on its own.
"""

import sys
import types
from pathlib import Path
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).parent))


def _stub(name, **attrs):
    """Only install a stand-in when the real module is not available."""
    if name in sys.modules:
        return
    module = types.ModuleType(name)
    for key, value in attrs.items():
        setattr(module, key, value)
    sys.modules[name] = module


# cli.py imports the whole scanner stack at module level; none of it is used
# by _handle_report(), and the proof machine has no openai/psutil/requests.
_stub("dotenv", load_dotenv=lambda *a, **k: None)
_stub("all_scanners", run_diff_scan=lambda *a, **k: [], run_full_scan=lambda *a, **k: [])
_stub("scanner", get_changed_files=lambda *a, **k: [])
_stub(
    "psutil",
    process_iter=lambda *a, **k: [],
    NoSuchProcess=type("NoSuchProcess", (Exception,), {}),
    AccessDenied=type("AccessDenied", (Exception,), {}),
)
_stub("requests")

import cli  # noqa: E402  (after the stand-ins)


def _scan(repo_path="/work/project", status="COMPLETED", end_time=1700000000.0):
    """A scan row shaped like telemetry.get_scan() returns it."""
    return {
        "scan_id": "after-1",
        "repo_path": repo_path,
        "tool": "vuln-hunter",
        "status": status,
        "start_time": 1699999000.0,
        "end_time": end_time,
        "duration_sec": 1000.0,
        "repo_size_bytes": 1234,
        "language_mix": "{}",
        "error_reason": None,
    }


def _finding(scan_id, rule_id, line=3):
    """A finding row shaped like telemetry.get_findings_by_scan_id() returns it."""
    return {
        "finding_id": f"{scan_id}-{rule_id}",
        "scan_id": scan_id,
        "rule_id": rule_id,
        "path": "app.py",
        "start_line": line,
        "end_line": line,
        "matched_code": "cursor.execute(q)",
        "snippet": "cursor.execute(q)",
        "severity": "HIGH",
        "exploitability": "HIGH",
        "message": f"{rule_id} problem",
        "triage_status": "open",
        "ai_reasoning": "",
        "timestamp": 1700000000.0,
    }


def _args(out, before_scan_id="", commit="", date="", not_checked=None):
    """The argparse namespace the `report` subcommand hands to _handle_report()."""
    return SimpleNamespace(
        after_scan_id="after-1",
        before_scan_id=before_scan_id,
        commit=commit,
        date=date,
        out=str(out),
        not_checked=not_checked,
    )


@pytest.fixture
def recorded(monkeypatch):
    """Patch telemetry + write_report and return a recorder of the calls."""
    calls = {"scans": {}, "findings": {}, "scanners": ["semgrep", "gitleaks"], "written": []}

    monkeypatch.setattr(cli.telemetry, "get_scan", lambda sid: calls["scans"].get(sid))
    monkeypatch.setattr(
        cli.telemetry, "get_findings_by_scan_id", lambda sid: calls["findings"].get(sid, [])
    )
    monkeypatch.setattr(
        cli.telemetry, "get_scanners_for_scan", lambda sid: calls["scanners"]
    )

    def fake_write_report(before_findings, after_findings, **kwargs):
        kwargs["before_findings"] = before_findings
        kwargs["after_findings"] = after_findings
        calls["written"].append(kwargs)
        out = Path(kwargs["out_path"])
        out.write_text("<html></html>", encoding="utf-8")
        return str(out.resolve())

    monkeypatch.setattr(cli, "write_report", fake_write_report)
    return calls


def _run(args):
    """Call _handle_report and return the SystemExit code (None if it returned)."""
    try:
        cli._handle_report(args)
    except SystemExit as exc:
        return exc.code
    return None


# --- the normal case -------------------------------------------------------

def test_completed_scan_writes_report(recorded, tmp_path, capsys):
    recorded["scans"]["after-1"] = _scan()
    recorded["findings"]["after-1"] = [_finding("after-1", "sql-injection")]
    out = tmp_path / "report.html"

    code = _run(_args(out, commit="abcdef1234567890"))

    assert code is None
    assert len(recorded["written"]) == 1
    call = recorded["written"][0]
    assert call["repo_path"] == "/work/project"
    assert call["after_scan_id"] == "after-1"
    assert call["after_commit"] == "abcdef123456"  # trimmed to 12 chars
    assert call["after_date"] == "2023-11-14 22:13:20"  # scan end_time, UTC
    assert call["scanners_ran"] == ["semgrep", "gitleaks"]
    assert call["not_checked"] is None
    assert call["after_scan_status"] == "COMPLETED"
    assert call["after_findings"] == recorded["findings"]["after-1"]
    assert f"Report written to {out.resolve()}" in capsys.readouterr().out


# --- empty or missing input ------------------------------------------------

def test_unknown_scan_id_exits(recorded, tmp_path, capsys):
    code = _run(_args(tmp_path / "report.html"))

    assert code == 1
    assert "Error: scan after-1 not found." in capsys.readouterr().err
    assert recorded["written"] == []


def test_scan_without_repo_path_exits(recorded, tmp_path, capsys):
    recorded["scans"]["after-1"] = _scan(repo_path="")

    code = _run(_args(tmp_path / "report.html"))

    assert code == 1
    assert "has no repo_path" in capsys.readouterr().err
    assert recorded["written"] == []


# --- broken input ---------------------------------------------------------

@pytest.mark.parametrize("status", ["RUNNING", "FAILED", ""])
def test_non_completed_scan_exits(recorded, tmp_path, capsys, status):
    recorded["scans"]["after-1"] = _scan(status=status)

    code = _run(_args(tmp_path / "report.html"))

    assert code == 1
    err = capsys.readouterr().err
    assert f"status '{status}'" in err
    assert "only COMPLETED scans are supported" in err
    assert recorded["written"] == []


def test_before_scan_from_another_repo_exits(recorded, tmp_path, capsys):
    recorded["scans"]["after-1"] = _scan(repo_path="/work/project")
    recorded["scans"]["before-1"] = _scan(repo_path="/work/other")

    code = _run(_args(tmp_path / "report.html", before_scan_id="before-1"))

    assert code == 1
    assert "must belong to the same repository" in capsys.readouterr().err
    assert recorded["written"] == []


# --- branches that change the answer --------------------------------------

def test_before_findings_are_passed(recorded, tmp_path):
    recorded["scans"]["after-1"] = _scan()
    recorded["scans"]["before-1"] = _scan()
    recorded["findings"]["before-1"] = [_finding("before-1", "xss", line=7)]
    recorded["findings"]["after-1"] = [_finding("after-1", "sql-injection")]

    code = _run(_args(tmp_path / "report.html", before_scan_id="before-1"))

    assert code is None
    call = recorded["written"][0]
    assert call["before_findings"] == recorded["findings"]["before-1"]
    assert call["after_findings"] == recorded["findings"]["after-1"]


def test_missing_before_scan_does_not_exit(recorded, tmp_path):
    # before_scan_id names a scan that is not in telemetry: the same-repo
    # check is skipped, but the run still writes a report.
    recorded["scans"]["after-1"] = _scan()
    recorded["findings"]["before-1"] = [_finding("before-1", "xss")]

    code = _run(_args(tmp_path / "report.html", before_scan_id="before-1"))

    assert code is None
    assert len(recorded["written"]) == 1
    assert recorded["written"][0]["before_findings"] == recorded["findings"]["before-1"]


def test_missing_commit_says_not_recorded(recorded, tmp_path):
    recorded["scans"]["after-1"] = _scan()

    _run(_args(tmp_path / "report.html"))

    assert recorded["written"][0]["after_commit"] == "commit not recorded"


def test_given_date_wins_over_scan_end_time(recorded, tmp_path):
    recorded["scans"]["after-1"] = _scan(end_time=1700000000.0)

    _run(_args(tmp_path / "report.html", date="2020-01-02"))

    assert recorded["written"][0]["after_date"] == "2020-01-02"


def test_missing_end_time_says_date_not_recorded(recorded, tmp_path):
    recorded["scans"]["after-1"] = _scan(end_time=None)

    _run(_args(tmp_path / "report.html"))

    assert recorded["written"][0]["after_date"] == "date not recorded"


def test_not_checked_is_passed_through(recorded, tmp_path):
    recorded["scans"]["after-1"] = _scan()

    _run(_args(tmp_path / "report.html", not_checked=["manual review", "secrets"]))

    assert recorded["written"][0]["not_checked"] == ["manual review", "secrets"]
