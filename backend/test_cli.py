"""Proof tests for backend/cli.py (card 2066).

cli.py is used by scripts/fresh-install-test.sh, but no test loaded it, so a
fault in it was only seen after it broke live. These cases cover the three
deciding pieces: _format_scan_time, _handle_report, and main's
ignore/list-ignored/unignore dispatch. Stand-ins and tmp_path only; no
scanner, service, network or live folder is touched.
"""

import sys
import types
from types import SimpleNamespace

import pytest


def _stub_if_missing(name, **attrs):
    """Fill in a module cli.py imports at load time but the tested paths never call.

    Only stubs what is actually absent, so a fully installed checkout still
    exercises the real modules.
    """
    if name in sys.modules:
        return
    module = types.ModuleType(name)
    for attr, value in attrs.items():
        setattr(module, attr, value)
    sys.modules[name] = module


_stub_if_missing("dotenv", load_dotenv=lambda *args, **kwargs: None)
_stub_if_missing("openai", OpenAI=object)
_stub_if_missing("psutil")
_stub_if_missing("requests")

import cli


# --- _format_scan_time -------------------------------------------------------

def test_format_scan_time_normal_epoch():
    assert cli._format_scan_time(1700000000) == "2023-11-14 22:13:20"


def test_format_scan_time_empty_values():
    assert cli._format_scan_time(None) == "date not recorded"
    assert cli._format_scan_time("") == "date not recorded"


def test_format_scan_time_broken_values_do_not_crash():
    assert cli._format_scan_time("not-a-date") == "not-a-date"
    # A corrupt scan row can hold an absurd epoch. Report generation must fall
    # back to the raw value instead of raising OverflowError.
    assert cli._format_scan_time(10**30) == str(10**30)


# --- _handle_report ----------------------------------------------------------

def _report_args(**overrides):
    values = {
        "after_scan_id": "after-1",
        "before_scan_id": "",
        "commit": "",
        "date": "",
        "out": "report.html",
        "not_checked": None,
    }
    values.update(overrides)
    return SimpleNamespace(**values)


def test_handle_report_normal(monkeypatch, capsys):
    seen = {}
    scan = {"repo_path": "/tmp/example-repo", "status": "COMPLETED", "end_time": 1700000000}
    monkeypatch.setattr(cli.telemetry, "get_scan", lambda scan_id: scan)
    monkeypatch.setattr(cli.telemetry, "get_findings_by_scan_id", lambda scan_id: [])
    monkeypatch.setattr(cli.telemetry, "get_scanners_for_scan", lambda scan_id: ["semgrep"])

    def fake_write_report(*args, **kwargs):
        seen.update(kwargs)
        return "/tmp/example-repo/report.html"

    monkeypatch.setattr(cli, "write_report", fake_write_report)

    cli._handle_report(_report_args())

    assert seen["repo_path"] == "/tmp/example-repo"
    assert seen["after_commit"] == "commit not recorded"
    assert seen["after_date"] == "2023-11-14 22:13:20"
    assert seen["scanners_ran"] == ["semgrep"]
    assert "Report written to /tmp/example-repo/report.html" in capsys.readouterr().out


def test_handle_report_missing_scan(monkeypatch, capsys):
    monkeypatch.setattr(cli.telemetry, "get_scan", lambda scan_id: None)

    with pytest.raises(SystemExit) as excinfo:
        cli._handle_report(_report_args(after_scan_id="missing"))

    assert excinfo.value.code == 1
    assert "scan missing not found" in capsys.readouterr().err


def test_handle_report_incomplete_scan(monkeypatch, capsys):
    scan = {"repo_path": "/tmp/example-repo", "status": "RUNNING", "end_time": None}
    monkeypatch.setattr(cli.telemetry, "get_scan", lambda scan_id: scan)

    with pytest.raises(SystemExit) as excinfo:
        cli._handle_report(_report_args())

    assert excinfo.value.code == 1
    assert "only COMPLETED scans are supported" in capsys.readouterr().err


# --- main dispatch -----------------------------------------------------------

def test_main_ignore_then_list(monkeypatch, tmp_path, capsys):
    repo = tmp_path / "repo"
    repo.mkdir()
    monkeypatch.setattr(
        sys,
        "argv",
        ["vuln-hunter", "ignore", str(repo), "fp-1", "--rule-id", "r1", "--path", "a.py", "--reason", "checked"],
    )
    cli.main()
    assert "Ignored fp-1." in capsys.readouterr().out

    monkeypatch.setattr(sys, "argv", ["vuln-hunter", "list-ignored", str(repo)])
    cli.main()
    assert "fp-1: r1 @ a.py -- checked" in capsys.readouterr().out


def test_main_list_ignored_empty(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(sys, "argv", ["vuln-hunter", "list-ignored", str(tmp_path)])
    cli.main()
    assert capsys.readouterr().out.strip() == "No ignored findings for this repo."


def test_main_unignore_unknown_fingerprint(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(sys, "argv", ["vuln-hunter", "unignore", str(tmp_path), "nope"])

    with pytest.raises(SystemExit) as excinfo:
        cli.main()

    assert excinfo.value.code == 1
    assert "nope was not in the ignore list." in capsys.readouterr().err
