"""Guards backend/dashboard_tui.py, which nothing else loads in a test.

Covers the three units that decide something:
  * ProcessMonitor.render     - OK vs WARN from the live MCP pid list
  * VulnHunterApp.update_telemetry - card values and the event log
  * VulnHunterApp.action_kill_extras - which MCP process is kept/killed

Stand-ins only: textual is stubbed (no app is started), psutil.Process is
faked (no real process is touched) and telemetry is a stub (no database).
Run: python3 test_dashboard_tui.py  or  python3 -m pytest test_dashboard_tui.py
"""

import sys
import types
from pathlib import Path
from unittest.mock import patch

HERE = Path(__file__).parent.resolve()
sys.path.insert(0, str(HERE))


def _install_stubs():
    # textual is not needed to exercise the logic; never start a real app.
    textual = types.ModuleType("textual")
    textual_app = types.ModuleType("textual.app")

    class App:
        def __init__(self, *a, **k):
            pass

    textual_app.App = App
    textual_app.ComposeResult = object

    textual_containers = types.ModuleType("textual.containers")

    class Grid:
        def __init__(self, *a, **k):
            pass

    textual_containers.Grid = Grid

    textual_widgets = types.ModuleType("textual.widgets")

    class Static:
        def __init__(self, *a, **k):
            self.id = k.get("id")

        def refresh(self):
            pass

    class Header(Static):
        pass

    class Footer(Static):
        pass

    class RichLog(Static):
        def __init__(self, *a, **k):
            super().__init__(*a, **k)
            self.lines = []

        def clear(self):
            self.lines.clear()

        def write(self, message):
            self.lines.append(message)

    textual_widgets.Static = Static
    textual_widgets.Header = Header
    textual_widgets.Footer = Footer
    textual_widgets.RichLog = RichLog

    # A fake psutil: Process is replaced per test, nothing real is inspected.
    psutil = types.ModuleType("psutil")

    class NoSuchProcess(Exception):
        pass

    class AccessDenied(Exception):
        pass

    psutil.NoSuchProcess = NoSuchProcess
    psutil.AccessDenied = AccessDenied
    psutil.Process = lambda pid: None

    # A fake telemetry module: no SQLite file is opened or written.
    telemetry = types.ModuleType("telemetry")
    telemetry.list_mcp_pids = lambda: []
    telemetry.get_telemetry_summary = lambda hours=24: {}
    telemetry.get_recent_events = lambda limit=15: []

    sys.modules.update(
        {
            "textual": textual,
            "textual.app": textual_app,
            "textual.containers": textual_containers,
            "textual.widgets": textual_widgets,
            "psutil": psutil,
            "telemetry": telemetry,
        }
    )


_install_stubs()

import dashboard_tui  # noqa: E402  (imported after the stand-ins are in place)


def _summary(**overrides):
    data = {
        "success_rate": 0.0,
        "completed": 0,
        "hung": 0,
        "crashed": 0,
        "p50_duration_sec": 0.0,
        "p90_duration_sec": 0.0,
        "p90_near_timeout": False,
        "fp_rate": 0.0,
        "silent_zero_scanners": [],
        "stopper_bugs_count": 0,
        "mcp_process_count": 0,
    }
    data.update(overrides)
    return data


def _app_with_widgets():
    app = dashboard_tui.VulnHunterApp()
    widgets = {
        "#m-success": dashboard_tui.MetricCard("SUCCESS RATE (24h)", id="m-success"),
        "#m-duration": dashboard_tui.MetricCard("P50 / P90 DURATION", id="m-duration"),
        "#m-fp": dashboard_tui.MetricCard("FP RATE", id="m-fp"),
        "#m-bugs": dashboard_tui.MetricCard("STOPPER BUGS (24h)", id="m-bugs"),
        "#proc-monitor": dashboard_tui.ProcessMonitor(id="proc-monitor"),
        "#log-stream": dashboard_tui.RichLog(id="log-stream"),
    }

    def query_one(selector, cls=None):
        if isinstance(selector, str):
            return widgets[selector]
        if selector is dashboard_tui.ProcessMonitor:
            return widgets["#proc-monitor"]
        if selector is dashboard_tui.RichLog:
            return widgets["#log-stream"]
        raise AssertionError(f"unexpected query_one selector: {selector!r}")

    app.query_one = query_one
    return app, widgets


# --- ProcessMonitor.render -------------------------------------------------

def test_process_monitor_render_normal_single_process():
    monitor = dashboard_tui.ProcessMonitor(id="proc-monitor")
    with patch.object(dashboard_tui.telemetry, "list_mcp_pids", return_value=[4321]):
        text = monitor.render()
    assert text.plain == "MCP Process Watchdog:\n [OK] 1 active (PID 4321)\n"


def test_process_monitor_render_empty_no_processes():
    monitor = dashboard_tui.ProcessMonitor(id="proc-monitor")
    with patch.object(dashboard_tui.telemetry, "list_mcp_pids", return_value=[]):
        text = monitor.render()
    assert text.plain == "MCP Process Watchdog:\n [OK] 0 mcp_server.py running\n"


def test_process_monitor_render_multiple_processes_warns():
    monitor = dashboard_tui.ProcessMonitor(id="proc-monitor")
    with patch.object(dashboard_tui.telemetry, "list_mcp_pids", return_value=[11, 22]):
        text = monitor.render()
    assert text.plain == (
        "MCP Process Watchdog:\n"
        " [WARN] 2 concurrent instances: [11, 22]\n"
        " Press 'k' to keep the newest, kill the rest\n"
    )


# --- VulnHunterApp.update_telemetry ----------------------------------------

def test_update_telemetry_normal_populates_cards_and_log():
    app, widgets = _app_with_widgets()
    summary = _summary(
        success_rate=87.5,
        completed=7,
        hung=1,
        crashed=0,
        p50_duration_sec=12.0,
        p90_duration_sec=25.5,
        p90_near_timeout=False,
        fp_rate=3.2,
        silent_zero_scanners=["semgrep"],
        stopper_bugs_count=2,
        mcp_process_count=1,
    )
    events = [
        {"event_type": "STOPPER_BUG", "component": "scanner", "message": "boom",
         "stack_trace": "Traceback: boom"},
        {"event_type": "WARN", "component": "pipeline", "message": "slow",
         "stack_trace": ""},
        {"event_type": "INFO", "component": "cli", "message": "started",
         "stack_trace": None},
    ]
    with patch.object(dashboard_tui.telemetry, "get_telemetry_summary", return_value=summary), \
         patch.object(dashboard_tui.telemetry, "get_recent_events", return_value=events):
        app.update_telemetry()

    assert widgets["#m-success"].value_str == "87.5%"
    assert widgets["#m-success"].subtext_str == "7 ok / 1 hung / 0 crashed"
    assert widgets["#m-duration"].value_str == "12.0s / 25.5s"
    assert widgets["#m-duration"].subtext_str == "within budget"
    assert widgets["#m-fp"].value_str == "3.2%"
    assert widgets["#m-fp"].subtext_str == "silent-zero: semgrep"
    assert widgets["#m-bugs"].value_str == "2"
    assert widgets["#m-bugs"].subtext_str == "mcp processes: 1"
    assert widgets["#log-stream"].lines == [
        "[white][INFO][/white] cli: started",
        "[yellow][WARN][/yellow] pipeline: slow",
        "[red][STOPPER_BUG][/red] scanner: boom",
        "[dim]Traceback: boom[/dim]",
    ]


def test_update_telemetry_empty_summary_shows_clean_defaults():
    app, widgets = _app_with_widgets()
    with patch.object(dashboard_tui.telemetry, "get_telemetry_summary", return_value=_summary()), \
         patch.object(dashboard_tui.telemetry, "get_recent_events", return_value=[]):
        app.update_telemetry()

    assert widgets["#m-success"].value_str == "0.0%"
    assert widgets["#m-success"].subtext_str == "0 ok / 0 hung / 0 crashed"
    assert widgets["#m-duration"].value_str == "0.0s / 0.0s"
    assert widgets["#m-duration"].subtext_str == "within budget"
    assert widgets["#m-fp"].subtext_str == "no silent-zero scanners"
    assert widgets["#m-bugs"].value_str == "0"
    assert widgets["#log-stream"].lines == []


def test_update_telemetry_degraded_input_flags_warnings():
    app, widgets = _app_with_widgets()
    summary = _summary(
        success_rate=50.0,
        completed=1,
        hung=1,
        crashed=1,
        p90_duration_sec=29.9,
        p90_near_timeout=True,
        silent_zero_scanners=["a", "b"],
        stopper_bugs_count=3,
    )
    events = [
        {"event_type": "ERROR", "component": "scanner", "message": "failed",
         "stack_trace": None},
        {"event_type": "UNKNOWN", "component": "x", "message": "weird",
         "stack_trace": "  trace  "},
    ]
    with patch.object(dashboard_tui.telemetry, "get_telemetry_summary", return_value=summary), \
         patch.object(dashboard_tui.telemetry, "get_recent_events", return_value=events):
        app.update_telemetry()

    assert widgets["#m-success"].subtext_str == "1 ok / 1 hung / 1 crashed"
    assert widgets["#m-duration"].subtext_str == "WARN: p90 near 30min timeout"
    assert widgets["#m-fp"].subtext_str == "silent-zero: a, b"
    # A missing stack trace writes no dim line; a present one is stripped.
    assert widgets["#log-stream"].lines == [
        "[white][UNKNOWN][/white] x: weird",
        "[dim]trace[/dim]",
        "[yellow][ERROR][/yellow] scanner: failed",
    ]


# --- VulnHunterApp.action_kill_extras --------------------------------------

def _log_widget():
    return dashboard_tui.RichLog(id="log-stream")


def test_kill_extras_normal_keeps_newest_and_kills_rest():
    app = dashboard_tui.VulnHunterApp()
    log = _log_widget()
    app.query_one = lambda selector, cls=None: log
    created, killed = [], []

    class FakeProcess:
        def __init__(self, pid):
            self.pid = pid
            created.append(pid)

        def kill(self):
            killed.append(self.pid)

    with patch.object(dashboard_tui.telemetry, "list_mcp_pids", return_value=[10, 20, 30]), \
         patch.object(dashboard_tui.psutil, "Process", FakeProcess):
        app.action_kill_extras()

    assert created == [10, 20]
    assert killed == [10, 20]
    assert log.lines == ["[bold red]Janitor:[/bold red] kept PID 30, killed 2 extra(s)."]


def test_kill_extras_empty_nothing_to_kill():
    app = dashboard_tui.VulnHunterApp()
    log = _log_widget()
    app.query_one = lambda selector, cls=None: log
    created = []

    class FakeProcess:
        def __init__(self, pid):
            created.append(pid)

        def kill(self):
            raise AssertionError("must not kill when no extras exist")

    with patch.object(dashboard_tui.telemetry, "list_mcp_pids", return_value=[]), \
         patch.object(dashboard_tui.psutil, "Process", FakeProcess):
        app.action_kill_extras()

    assert created == []
    assert log.lines == [
        "[yellow]Janitor:[/yellow] nothing to kill (0 or 1 process running)."
    ]


def test_kill_extras_broken_processes_are_skipped():
    app = dashboard_tui.VulnHunterApp()
    log = _log_widget()
    app.query_one = lambda selector, cls=None: log
    created, attempted = [], []

    class FakeProcess:
        def __init__(self, pid):
            self.pid = pid
            created.append(pid)

        def kill(self):
            attempted.append(self.pid)
            if self.pid == 10:
                raise dashboard_tui.psutil.AccessDenied()
            if self.pid == 20:
                raise dashboard_tui.psutil.NoSuchProcess()

    with patch.object(dashboard_tui.telemetry, "list_mcp_pids", return_value=[10, 20, 30]), \
         patch.object(dashboard_tui.psutil, "Process", FakeProcess):
        app.action_kill_extras()

    assert created == [10, 20]  # the newest (30) is never even constructed
    assert attempted == [10, 20]
    assert log.lines == ["[bold red]Janitor:[/bold red] kept PID 30, killed 0 extra(s)."]


def run_checks():
    tests = [
        (name, value)
        for name, value in sorted(globals().items())
        if name.startswith("test_") and callable(value)
    ]
    for name, test in tests:
        test()
        print("  ok  " + name)
    print(f"test_dashboard_tui: all {len(tests)} checks passed")


if __name__ == "__main__":
    run_checks()
