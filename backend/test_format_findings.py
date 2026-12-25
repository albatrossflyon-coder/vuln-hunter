"""Behavior tests for mcp_server._format_findings.

mcp_server pulls in the MCP server, the LLM client and telemetry at import
time, and those third-party packages are not installed in every test
environment. _format_findings is a pure function, so this test stubs only the
external modules that the import graph touches and then imports the real
function from mcp_server. No source text is compiled or run here.
"""

import contextlib
import sys
import types
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))


def _module(name, **attributes):
    module = types.ModuleType(name)
    for key, value in attributes.items():
        setattr(module, key, value)
    return module


class _FastMCP:
    def __init__(self, *args, **kwargs):
        pass

    def tool(self, *args, **kwargs):
        return lambda function: function


class _Context:
    pass


class _OpenAI:
    def __init__(self, *args, **kwargs):
        pass


class _RateLimitError(Exception):
    pass


@contextlib.contextmanager
def _stubbed_dependencies():
    """Temporarily satisfy mcp_server's third-party imports, then restore."""
    anyio = _module("anyio")
    dotenv = _module("dotenv", load_dotenv=lambda *args, **kwargs: None)
    mcp = _module("mcp")
    mcp_server_package = _module("mcp.server")
    fastmcp = _module("mcp.server.fastmcp", FastMCP=_FastMCP, Context=_Context)
    mcp.server = mcp_server_package
    mcp_server_package.fastmcp = fastmcp
    openai = _module("openai", OpenAI=_OpenAI, RateLimitError=_RateLimitError)
    psutil = _module("psutil")
    requests = _module("requests")
    stubs = {
        "anyio": anyio,
        "dotenv": dotenv,
        "mcp": mcp,
        "mcp.server": mcp_server_package,
        "mcp.server.fastmcp": fastmcp,
        "openai": openai,
        "psutil": psutil,
        "requests": requests,
    }
    saved = {name: sys.modules.get(name) for name in stubs}
    sys.modules.update(stubs)
    try:
        yield
    finally:
        for name, previous in saved.items():
            if previous is None:
                sys.modules.pop(name, None)
            else:
                sys.modules[name] = previous


with _stubbed_dependencies():
    import mcp_server

_format_findings = mcp_server._format_findings


def _finding(**overrides):
    finding = {
        "rule_id": "python.lang.security.audit.sql-injection",
        "path": "app/db.py",
        "start_line": 12,
        "end_line": 14,
        "message": "User input reaches a SQL query",
        "fingerprint": "abc123def456",
    }
    finding.update(overrides)
    return finding


def test_no_findings_plain():
    assert _format_findings([], 0) == "No findings."


def test_no_findings_with_ignored_count():
    assert _format_findings([], 3) == "No findings. (3 ignored)"


def test_none_findings_treated_as_empty():
    assert _format_findings(None, 0) == "No findings."


def test_header_counts_findings_and_ignored():
    text = _format_findings([_finding(), _finding()], 1)
    assert text.startswith("2 finding(s), 1 ignored:\n")


def test_rule_finding_renders_all_fields():
    text = _format_findings([_finding(exploitability="high", suggested_fix="Use parameters")], 0)
    assert "[rule]" in text
    assert "python.lang.security.audit.sql-injection" in text
    assert "app/db.py:12-14" in text
    assert "(high exploitability)" in text
    assert "User input reaches a SQL query" in text
    assert "Fix: Use parameters" in text
    assert "fingerprint: abc123def456" in text


def test_ai_reasoning_finding_is_tagged():
    text = _format_findings([_finding(finding_type="ai_reasoning")], 0)
    assert "[AI review]" in text
    assert "[rule]" not in text


def test_missing_optional_fields_use_fallbacks():
    text = _format_findings([_finding(suggested_fix=None)], 0)
    assert "(n/a exploitability)" in text
    assert "Fix: (none suggested)" in text


def test_empty_suggested_fix_uses_fallback():
    text = _format_findings([_finding(suggested_fix="")], 0)
    assert "Fix: (none suggested)" in text


def test_start_line_without_end_line_does_not_crash():
    text = _format_findings([_finding(end_line=None)], 0)
    assert "app/db.py:12-12" in text


def test_malformed_finding_missing_required_keys_does_not_crash():
    text = _format_findings([{"rule_id": "only.rule"}], 0)
    assert "only.rule" in text
    assert "(unknown file)" in text
    assert "(no message)" in text
    assert "(no fingerprint)" in text


def test_malformed_finding_non_dict_does_not_crash():
    text = _format_findings([None, "not a finding"], 0)
    assert "2 finding(s):" in text
    assert text.count("[rule]") == 2
