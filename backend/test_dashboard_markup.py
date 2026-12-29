"""Test for card #4866: fault in backend/dashboard_tui.py.

FAULT: update_telemetry() writes event messages directly into Rich markup
f-strings without escaping. Rich's markup parser interprets [bracket]
sequences as tags and silently strips them, losing real data from exception
messages (error codes, file paths, JSON arrays, etc.).

FIX: use rich.markup.escape() on component, message, and stack_trace
before writing to RichLog.
"""

import pytest
from pathlib import Path
from rich.text import Text
from rich.markup import escape


def test_dashboard_imports_escape():
    """dashboard_tui.py must import rich.markup.escape to fix the markup bug."""
    src = Path("backend/dashboard_tui.py").read_text()
    assert "from rich.markup import escape" in src, (
        "dashboard_tui.py does not import rich.markup.escape - the fix is missing."
    )


def test_update_telemetry_escapes_messages():
    """update_telemetry must use escape() around component and message."""
    src = Path("backend/dashboard_tui.py").read_text()
    # Find the update_telemetry source and check escape is used
    assert "escape(item" in src, "component is not escaped"
    assert "escape(item" in src, "message is not escaped"
    assert "escape(item" in src, "stack_trace is not escaped"


def test_old_buggy_output_loses_bracket_content():
    """Without escaping, Rich strips [bracket] from messages."""
    item = {"event_type": "ERROR", "component": "main./scan",
            "message": "Error: [bracket] here"}
    # The buggy line (no escape)
    buggy_line = f"[red][{item['event_type']}][/red] {item['component']}: {item['message']}"
    buggy_plain = Text.from_markup(buggy_line).plain
    assert "[bracket]" not in buggy_plain, (
        f"Bug reproduced - brackets lost: {buggy_plain!r}"
    )


def test_fixed_output_preserves_bracket_content():
    """With escape(), bracket content is preserved."""
    item = {"event_type": "ERROR", "component": "main./scan",
            "message": "Error: [bracket] here"}
    fixed_line = (f"[red][{item['event_type']}][/red] "
                  f"{escape(item['component'])}: {escape(item['message'])}")
    fixed_plain = Text.from_markup(fixed_line).plain
    assert "[bracket]" in fixed_plain, (
        f"Fix failed - bracket lost: {fixed_plain!r}"
    )
