"""ProcessMonitor.render(): the MCP process watchdog line on the dashboard.

Textual, rich and psutil are not installed on every box that runs the proof
tests, so they are stood in before the real dashboard module is imported.
telemetry.list_mcp_pids is stubbed per case: no real process is inspected.
"""
import sys
import types
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

# --- stand-ins for third-party modules dashboard_tui imports at module level ---
psutil = types.ModuleType("psutil")
psutil.process_iter = lambda *a, **k: []
psutil.NoSuchProcess = type("NoSuchProcess", (Exception,), {})
psutil.AccessDenied = type("AccessDenied", (Exception,), {})
psutil.Error = type("Error", (Exception,), {})

requests = types.ModuleType("requests")


class _Text:
    """The part of rich.text.Text that render() uses."""

    def __init__(self, *a, **k):
        self._parts = []

    def append(self, text, style=None):
        self._parts.append(str(text))

    @property
    def plain(self):
        return "".join(self._parts)


rich = types.ModuleType("rich")
rich_text = types.ModuleType("rich.text")
rich_text.Text = _Text
rich.text = rich_text
rich_markup = types.ModuleType("rich.markup")
rich_markup.escape = lambda text: text
rich.markup = rich_markup

textual = types.ModuleType("textual")
textual_app = types.ModuleType("textual.app")


class _App:
    pass


textual_app.App = _App
textual_app.ComposeResult = object

textual_containers = types.ModuleType("textual.containers")


class _Grid:
    def __init__(self, *a, **k):
        pass


textual_containers.Grid = _Grid

textual_widgets = types.ModuleType("textual.widgets")


class _Static:
    def __init__(self, *a, id=None, **k):
        self.id = id


for _name in ("Footer", "Header", "RichLog"):
    setattr(textual_widgets, _name, type(_name, (), {"__init__": lambda self, *a, **k: None}))
textual_widgets.Static = _Static

textual.app = textual_app
textual.containers = textual_containers
textual.widgets = textual_widgets

# Save originals BEFORE stubbing so we can restore them after the imports below.
_stubbed_originals = {
    name: sys.modules.get(name)
    for name in (
        "psutil", "requests", "rich", "rich.text", "rich.markup", "textual",
        "textual.app", "textual.containers", "textual.widgets",
    )
}

sys.modules.update(
    {
        "psutil": psutil,
        "requests": requests,
        "rich": rich,
        "rich.text": rich_text,
        "rich.markup": rich_markup,
        "textual": textual,
        "textual.app": textual_app,
        "textual.containers": textual_containers,
        "textual.widgets": textual_widgets,
    }
)

import telemetry  # noqa: E402
import dashboard_tui  # noqa: E402

# Restore stubbed modules immediately so later test files that collect
# import the real modules instead of these stand-ins.
for _name, _orig in _stubbed_originals.items():
    if _orig is None:
        sys.modules.pop(_name, None)
    else:
        sys.modules[_name] = _orig

del _stubbed_originals


def _render(monkeypatch, pids):
    if isinstance(pids, Exception):
        def broken():
            raise pids
        monkeypatch.setattr(dashboard_tui.telemetry, "list_mcp_pids", broken)
    else:
        monkeypatch.setattr(dashboard_tui.telemetry, "list_mcp_pids", lambda: pids)
    return dashboard_tui.ProcessMonitor(id="proc-monitor").render().plain


def test_one_mcp_process_is_reported_with_its_pid(monkeypatch):
    out = _render(monkeypatch, [4321])
    assert "MCP Process Watchdog:" in out
    assert "[OK] 1 active (PID 4321)" in out


def test_several_mcp_processes_warn_and_offer_the_kill_key(monkeypatch):
    out = _render(monkeypatch, [11, 22])
    assert "[WARN] 2 concurrent instances: [11, 22]" in out
    assert "Press 'k' to keep the newest, kill the rest" in out


def test_no_mcp_process_is_ok(monkeypatch):
    assert "[OK] 0 mcp_server.py running" in _render(monkeypatch, [])


def test_missing_process_list_is_treated_as_empty(monkeypatch):
    assert "[OK] 0 mcp_server.py running" in _render(monkeypatch, None)


def test_broken_pid_entries_are_not_counted(monkeypatch):
    out = _render(monkeypatch, [None, 4321])
    assert "[OK] 1 active (PID 4321)" in out
    assert "concurrent" not in out


def test_broken_process_list_does_not_crash_the_watchdog(monkeypatch):
    out = _render(monkeypatch, OSError("proc filesystem unavailable"))
    assert "[WARN] process list unavailable" in out
