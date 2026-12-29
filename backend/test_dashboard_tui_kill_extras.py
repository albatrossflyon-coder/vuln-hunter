"""Tests for VulnHunterApp.action_kill_extras() in dashboard_tui.py.

The real caller is the "k" binding, and its input is telemetry.list_mcp_pids().
These tests use stand-ins for textual, psutil and telemetry so no dashboard is
started, no process is touched and no package is needed.
"""

import sys
import types
from pathlib import Path

import pytest

BACKEND = Path(__file__).resolve().parent
if str(BACKEND) not in sys.path:
    sys.path.insert(0, str(BACKEND))

# Save originals so later test files that import the real modules are unaffected.
_saved = {name: sys.modules.get(name) for name in (
    "psutil", "telemetry", "textual", "textual.app", "textual.containers", "textual.widgets"
)}


def _install_stand_ins():
    psutil = types.ModuleType("psutil")

    class NoSuchProcess(Exception):
        pass

    class AccessDenied(Exception):
        pass

    class Process:
        def __init__(self, pid):
            self.pid = pid

        def kill(self):
            raise AssertionError("the test replaces psutil.Process")

    psutil.NoSuchProcess = NoSuchProcess
    psutil.AccessDenied = AccessDenied
    psutil.Process = Process
    sys.modules["psutil"] = psutil

    textual = types.ModuleType("textual")
    app_mod = types.ModuleType("textual.app")
    containers_mod = types.ModuleType("textual.containers")
    widgets_mod = types.ModuleType("textual.widgets")

    class App:
        pass

    class Static:
        def __init__(self, *args, **kwargs):
            pass

    app_mod.App = App
    app_mod.ComposeResult = object
    containers_mod.Grid = Static
    widgets_mod.Footer = Static
    widgets_mod.Header = Static
    widgets_mod.RichLog = Static
    widgets_mod.Static = Static
    textual.app = app_mod
    textual.containers = containers_mod
    textual.widgets = widgets_mod
    sys.modules["textual"] = textual
    sys.modules["textual.app"] = app_mod
    sys.modules["textual.containers"] = containers_mod
    sys.modules["textual.widgets"] = widgets_mod

    telemetry = types.ModuleType("telemetry")
    telemetry.list_mcp_pids = lambda: []
    sys.modules["telemetry"] = telemetry


_install_stand_ins()
import dashboard_tui  # noqa: E402

# Restore stubbed modules immediately so later test files that collect
# import the real modules instead of these stand-ins.
for name, orig in _saved.items():
    if orig is None:
        sys.modules.pop(name, None)
    else:
        sys.modules[name] = orig


class FakeLog:
    def __init__(self):
        self.lines = []

    def write(self, line):
        self.lines.append(line)


class FakeApp:
    def __init__(self, log):
        self.log = log

    def query_one(self, widget_type):
        assert widget_type is dashboard_tui.RichLog
        return self.log


def run_action(monkeypatch, pids, process=None):
    monkeypatch.setattr(dashboard_tui.telemetry, "list_mcp_pids", lambda: pids)
    if process is not None:
        monkeypatch.setattr(dashboard_tui.psutil, "Process", process)
    log = FakeLog()
    dashboard_tui.VulnHunterApp.action_kill_extras(FakeApp(log))
    return log


@pytest.mark.parametrize("pids", [[], [4242]])
def test_zero_or_one_process_writes_nothing_to_kill(monkeypatch, pids):
    touched = []
    log = run_action(monkeypatch, pids, lambda pid: touched.append(pid))

    assert touched == []
    assert log.lines == [
        "[yellow]Janitor:[/yellow] nothing to kill (0 or 1 process running)."
    ]


def test_missing_pid_list_is_treated_as_nothing_to_kill(monkeypatch):
    log = run_action(monkeypatch, None)

    assert log.lines == [
        "[yellow]Janitor:[/yellow] nothing to kill (0 or 1 process running)."
    ]


def test_keeps_highest_pid_and_kills_every_other(monkeypatch):
    killed = []

    def process(pid):
        class FakeProcess:
            def kill(self):
                killed.append(pid)

        return FakeProcess()

    log = run_action(monkeypatch, [300, 100, 200], process)

    assert killed == [100, 200]
    assert log.lines == [
        "[bold red]Janitor:[/bold red] kept PID 300, killed 2 extra(s)."
    ]


def test_gone_or_denied_processes_are_skipped_and_counted_honestly(monkeypatch):
    attempted = []

    def process(pid):
        class FakeProcess:
            def kill(self):
                attempted.append(pid)
                if pid == 10:
                    raise dashboard_tui.psutil.NoSuchProcess(pid)
                if pid == 20:
                    raise dashboard_tui.psutil.AccessDenied(pid)

        return FakeProcess()

    log = run_action(monkeypatch, [30, 10, 20], process)

    assert attempted == [10, 20]
    assert log.lines == [
        "[bold red]Janitor:[/bold red] kept PID 30, killed 0 extra(s)."
    ]
