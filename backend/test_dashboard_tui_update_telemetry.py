"""Tests for VulnHunterApp.update_telemetry in backend/dashboard_tui.py.

No Textual app, terminal, telemetry database or service is used. The
third-party modules the TUI imports are stubbed, and the two telemetry calls
are replaced with stand-in data shaped like get_telemetry_summary() and
get_recent_events() return.
"""

import sys
import types
from pathlib import Path

import pytest

HERE = Path(__file__).parent.resolve()
sys.path.insert(0, str(HERE))

# Stand-ins for modules that are not installed on every box.
# Save originals so later test files that import the real modules are unaffected.
_saved_psutil = sys.modules.get("psutil")
_saved_telemetry = sys.modules.get("telemetry")
_saved_textual = sys.modules.get("textual")
_saved_textual_app = sys.modules.get("textual.app")
_saved_textual_containers = sys.modules.get("textual.containers")
_saved_textual_widgets = sys.modules.get("textual.widgets")

_psutil = types.ModuleType("psutil")
_psutil.Process = type("Process", (), {})
_psutil.NoSuchProcess = type("NoSuchProcess", (Exception,), {})
_psutil.AccessDenied = type("AccessDenied", (Exception,), {})
sys.modules["psutil"] = _psutil

_telemetry = types.ModuleType("telemetry")
_telemetry.get_telemetry_summary = lambda hours=24: {}
_telemetry.get_recent_events = lambda limit=30: []
_telemetry.list_mcp_pids = lambda: []
sys.modules["telemetry"] = _telemetry


class _Static:
    def __init__(self, *args, **kwargs):
        pass

    def refresh(self):
        pass


class _App:
    pass


class _Grid:
    def __init__(self, *args, **kwargs):
        pass


class _Header:
    def __init__(self, *args, **kwargs):
        pass


class _Footer:
    pass


class _RichLog:
    def __init__(self, *args, **kwargs):
        pass


_textual = types.ModuleType("textual")
_textual_app = types.ModuleType("textual.app")
_textual_app.App = _App
_textual_app.ComposeResult = object
_textual_containers = types.ModuleType("textual.containers")
_textual_containers.Grid = _Grid
_textual_widgets = types.ModuleType("textual.widgets")
_textual_widgets.Footer = _Footer
_textual_widgets.Header = _Header
_textual_widgets.RichLog = _RichLog
_textual_widgets.Static = _Static
_textual.app = _textual_app
_textual.containers = _textual_containers
_textual.widgets = _textual_widgets
sys.modules.update(
    {
        "textual": _textual,
        "textual.app": _textual_app,
        "textual.containers": _textual_containers,
        "textual.widgets": _textual_widgets,
    }
)

import dashboard_tui  # noqa: E402  (imported after the stand-ins)

# Restore stubbed modules immediately so later test files that collect
# import the real modules instead of these stand-ins.
for name, orig in (
    ("psutil", _saved_psutil),
    ("telemetry", _saved_telemetry),
    ("textual", _saved_textual),
    ("textual.app", _saved_textual_app),
    ("textual.containers", _saved_textual_containers),
    ("textual.widgets", _saved_textual_widgets),
):
    if orig is None:
        sys.modules.pop(name, None)
    else:
        sys.modules[name] = orig


class _Card:
    def __init__(self):
        self.value_str = None
        self.subtext_str = None
        self.refreshes = 0

    def refresh(self):
        self.refreshes += 1


class _ProcessMonitor:
    def __init__(self):
        self.refreshes = 0

    def refresh(self):
        self.refreshes += 1


class _Log:
    def __init__(self):
        self.clears = 0
        self.lines = []

    def clear(self):
        self.clears += 1

    def write(self, line):
        self.lines.append(line)


class _FakeApp:
    def __init__(self):
        self.cards = {name: _Card() for name in ("#m-success", "#m-duration", "#m-fp", "#m-bugs")}
        self.process_monitor = _ProcessMonitor()
        self.log = _Log()

    def query_one(self, selector, widget_type=None):
        if selector in self.cards:
            return self.cards[selector]
        if selector is dashboard_tui.ProcessMonitor:
            return self.process_monitor
        if selector is dashboard_tui.RichLog:
            return self.log
        raise AssertionError(f"unexpected selector: {selector!r}")


def _summary(**overrides):
    """A summary with the same keys and types telemetry.get_telemetry_summary returns."""
    data = {
        "window_hours": 24,
        "total_scans": 10,
        "completed": 8,
        "hung": 1,
        "crashed": 1,
        "success_rate": 80.0,
        "p50_duration_sec": 12.5,
        "p90_duration_sec": 1500.0,
        "p90_near_timeout": True,
        "scanner_volumes": {"semgrep": 5},
        "silent_zero_scanners": ["trivy"],
        "severity_breakdown": {"critical": 1, "high": 2, "medium": 0, "low": 0, "unknown": 0},
        "fp_rate": 12.5,
        "stopper_bugs_count": 2,
        "mcp_process_count": 1,
    }
    data.update(overrides)
    return data


def _run(summary, events):
    # dashboard_tui may have been imported by an earlier test file with a
    # different telemetry stand-in, so patch the module object dashboard_tui
    # actually references instead of this file's private stub.
    mod = dashboard_tui.telemetry
    mod.get_telemetry_summary = lambda hours: summary
    mod.get_recent_events = lambda limit: events
    app = _FakeApp()
    dashboard_tui.VulnHunterApp.update_telemetry(app)
    return app


def test_normal_input_fills_every_card_and_log_branch():
    events = [
        {"event_type": "STOPPER_BUG", "component": "orchestrator", "message": "scan stopped", "stack_trace": "Traceback: boom\n"},
        {"event_type": "WARN", "component": "scanner", "message": "slow", "stack_trace": None},
        {"event_type": "INFO", "component": "api", "message": "started", "stack_trace": ""},
    ]
    app = _run(_summary(), events)

    assert app.cards["#m-success"].value_str == "80.0%"
    assert app.cards["#m-success"].subtext_str == "8 ok / 1 hung / 1 crashed"
    assert app.cards["#m-duration"].value_str == "12.5s / 1500.0s"
    assert app.cards["#m-duration"].subtext_str == "WARN: p90 near 30min timeout"
    assert app.cards["#m-fp"].value_str == "12.5%"
    assert app.cards["#m-fp"].subtext_str == "silent-zero: trivy"
    assert app.cards["#m-bugs"].value_str == "2"
    assert app.cards["#m-bugs"].subtext_str == "mcp processes: 1"

    assert all(card.refreshes == 1 for card in app.cards.values())
    assert app.process_monitor.refreshes == 1
    assert app.log.clears == 1
    assert app.log.lines == [
        "[white][INFO][/white] api: started",
        "[yellow][WARN][/yellow] scanner: slow",
        "[red][STOPPER_BUG][/red] orchestrator: scan stopped",
        "[dim]Traceback: boom[/dim]",
    ]


def test_budget_and_no_silent_zero_branches():
    app = _run(_summary(p90_near_timeout=False, silent_zero_scanners=[]), [])

    assert app.cards["#m-duration"].subtext_str == "within budget"
    assert app.cards["#m-fp"].subtext_str == "no silent-zero scanners"
    assert app.log.lines == []


def test_empty_summary_and_empty_events_show_placeholders():
    app = _run({}, [])

    assert app.cards["#m-success"].value_str == "--"
    assert app.cards["#m-duration"].value_str == "--"
    assert app.cards["#m-fp"].value_str == "--"
    assert app.cards["#m-bugs"].value_str == "--"
    assert app.cards["#m-bugs"].subtext_str == "--"


def test_missing_summary_and_missing_events_do_not_crash():
    app = _run(None, None)

    assert app.cards["#m-success"].value_str == "--"
    assert app.log.lines == []


def test_broken_summary_fields_and_broken_event_rows_do_not_crash():
    summary = _summary(success_rate=None, p90_near_timeout=None, silent_zero_scanners=None)
    events = [
        {},
        {"event_type": "ERROR"},
        {"event_type": "INFO", "component": "api", "message": "ok", "stack_trace": "  "},
    ]
    app = _run(summary, events)

    assert app.cards["#m-success"].value_str == "--"
    assert app.cards["#m-duration"].subtext_str == "--"
    assert app.cards["#m-fp"].subtext_str == "--"
    assert app.log.lines == [
        "[white][INFO][/white] api: ok",
        "[yellow][ERROR][/yellow] : ",
        "[white][][/white] : ",
    ]


def test_none_summary_handled_gracefully():
    """Test that None summary from telemetry is handled gracefully.
    
    This test verifies that the 'or {}' fix in update_telemetry prevents
    crashes when telemetry.get_telemetry_summary() returns None.
    """
    # Patch telemetry.get_telemetry_summary to return None
    mod = dashboard_tui.telemetry
    original = mod.get_telemetry_summary
    mod.get_telemetry_summary = lambda hours: None
    
    try:
        app = _run(None, [])
        # Should not crash, should show placeholders
        assert app.cards["#m-success"].value_str == "--"
        assert app.cards["#m-duration"].value_str == "--"
        assert app.cards["#m-fp"].value_str == "--"
        assert app.cards["#m-bugs"].value_str == "--"
    finally:
        mod.get_telemetry_summary = original


def test_or_fix_with_none_summary():
    """Test that the 'or {}' fix in update_telemetry works when
    telemetry.get_telemetry_summary() returns None.
    
    This test verifies that the monkey-patch of
    dashboard_tui.telemetry.get_telemetry_summary actually
    exercises the or {} fix in update_telemetry.
    """
    # Patch dashboard_tui.telemetry.get_telemetry_summary to return None
    mod = dashboard_tui.telemetry
    original = mod.get_telemetry_summary
    mod.get_telemetry_summary = lambda hours: None
    
    try:
        app = _run(None, [])
        # Should not crash, should show placeholders due to or {}
        assert app.cards['#m-success'].value_str == '--'
        assert app.cards['#m-duration'].value_str == '--'
        assert app.cards['#m-fp'].value_str == '--'
        assert app.cards['#m-bugs'].value_str == '--'
    finally:
        mod.get_telemetry_summary = original
