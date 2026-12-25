"""Tests for scan_diff() in mcp_server.py (card 2442).

scan_diff has four branches that change what the caller gets back:
  1. get_changed_files raises RuntimeError  -> "Error: ..." string
  2. run_diff_scan raises                   -> logged, then re-raised
  3. scan succeeds with findings            -> formatted finding list
  4. scan succeeds with nothing to report   -> "No findings." (plus ignored count)

These use a real temporary git repo (the same shape the MCP caller sends:
a repo path plus a git ref) and stand-ins for telemetry, the MCP context and
the scanners, so nothing touches the network, a key, or a live service.
"""

import asyncio
import subprocess
from contextlib import ExitStack
import sys
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

BACKEND = Path(__file__).parent
sys.path.insert(0, str(BACKEND))


# --------------------------------------------------------------------------
# Import mcp_server without the real `mcp` / `psutil` packages: this test only
# exercises scan_diff's own Python body, and those packages are not present in
# every environment that runs the test suite. The stand-ins keep @mcp.tool()
# from wrapping (and hiding) the real function.
# --------------------------------------------------------------------------
class _FakeMCP:
    def tool(self):
        def decorator(fn):
            return fn
        return decorator


def _import_mcp_server():
    stand_ins = ("mcp", "mcp.server", "mcp.server.fastmcp", "psutil")
    saved = {name: sys.modules.get(name) for name in stand_ins}
    mcp_mock = MagicMock()
    mcp_mock.server.fastmcp.FastMCP = lambda *args, **kwargs: _FakeMCP()
    mcp_mock.server.fastmcp.Context = object
    sys.modules["mcp"] = mcp_mock
    sys.modules["mcp.server"] = mcp_mock.server
    sys.modules["mcp.server.fastmcp"] = mcp_mock.server.fastmcp
    sys.modules.setdefault("psutil", MagicMock())
    try:
        import mcp_server
    finally:
        for name, module in saved.items():
            if module is None:
                sys.modules.pop(name, None)
            else:
                sys.modules[name] = module
    return mcp_server


mcp_server = _import_mcp_server()


# --------------------------------------------------------------------------
# Helpers: a real temp git repo, and the stand-ins the MCP caller provides.
# --------------------------------------------------------------------------
def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True)


@pytest.fixture
def repo(tmp_path):
    r = tmp_path / "repo"
    r.mkdir()
    _git(r, "init", "-q")
    _git(r, "config", "user.email", "test@example.com")
    _git(r, "config", "user.name", "Test")
    (r / "app.py").write_text("x = 1\n", encoding="utf-8")
    _git(r, "add", "-A")
    _git(r, "commit", "-q", "-m", "init")
    return r


@pytest.fixture
def ctx():
    c = MagicMock()
    c.report_progress = AsyncMock()
    return c


def _finding(**overrides):
    """A finding shaped like the dicts run_diff_scan really returns."""
    f = {
        "rule_id": "python.lang.security.audit.sqli",
        "path": "app.py",
        "start_line": 3,
        "end_line": 3,
        "message": "SQL injection",
        "suggested_fix": "use a parameterized query",
        "exploitability": "high",
        "fingerprint": "fp-1234",
    }
    f.update(overrides)
    return f


def _patched_scan(scan_return=None, scan_side_effect=None):
    """Patch everything scan_diff touches outside its own logic."""
    return [
        patch.object(mcp_server.telemetry, "start_scan", return_value="scan-1"),
        patch.object(mcp_server.telemetry, "record_scan_results"),
        patch.object(mcp_server.telemetry, "complete_scan"),
        patch.object(mcp_server.telemetry, "log_stopper_bug"),
        patch.object(mcp_server.all_scanners, "run_diff_scan",
                     return_value=scan_return, side_effect=scan_side_effect),
        patch.object(mcp_server.ignore_store, "filter_ignored",
                     side_effect=lambda repo_path, findings: list(findings)),
        patch.object(mcp_server, "_stall_watchdog", MagicMock()),
    ]


def _run_scan_diff(repo_path, ctx, base_ref="HEAD", deep_review=False, **scan_kwargs):
    with ExitStack() as stack:
        for p in _patched_scan(**scan_kwargs):
            stack.enter_context(p)
        return asyncio.run(
            mcp_server.scan_diff(str(repo_path), ctx, base_ref=base_ref, deep_review=deep_review)
        )


# --------------------------------------------------------------------------
# Branch 3: normal case -- changed files, findings come back formatted.
# --------------------------------------------------------------------------
def test_normal_case_formats_findings(repo, ctx):
    (repo / "app.py").write_text("x = 2\n", encoding="utf-8")  # uncommitted change
    out = _run_scan_diff(repo, ctx, scan_return=[_finding()])
    assert "1 finding(s)" in out
    assert "python.lang.security.audit.sqli" in out
    assert "app.py:3-3" in out
    assert "SQL injection" in out
    assert "fingerprint: fp-1234" in out
    ctx.report_progress.assert_any_await(0, 1, "running semgrep...")
    ctx.report_progress.assert_any_await(1, 1, "done")


# --------------------------------------------------------------------------
# Branch 4: empty diff / no findings -> the "nothing to report" answer.
# --------------------------------------------------------------------------
def test_empty_diff_returns_no_findings(repo, ctx):
    # Nothing changed since the commit: changed_files == [].
    out = _run_scan_diff(repo, ctx, scan_return=[])
    assert out == "No findings."


def test_all_findings_ignored_reports_count(repo, ctx):
    (repo / "app.py").write_text("x = 2\n", encoding="utf-8")
    finding = _finding()
    with ExitStack() as stack:
        for p in _patched_scan(scan_return=[finding]):
            stack.enter_context(p)
        stack.enter_context(patch.object(mcp_server.ignore_store, "filter_ignored", lambda repo_path, findings: []))
        out = asyncio.run(mcp_server.scan_diff(str(repo), ctx, base_ref="HEAD"))
    assert out == "No findings. (1 ignored)"


# --------------------------------------------------------------------------
# Branch 1: broken input -- a bad ref becomes an error string, not a crash.
# --------------------------------------------------------------------------
@pytest.mark.parametrize("bad_ref", ["", "my branch", "-output=x"])
def test_broken_base_ref_returns_error(repo, ctx, bad_ref):
    out = _run_scan_diff(repo, ctx, base_ref=bad_ref)
    assert out.startswith("Error: ")
    assert "is not a valid git ref" in out


def test_non_git_folder_returns_error(tmp_path, ctx):
    plain = tmp_path / "not-a-repo"
    plain.mkdir()
    out = _run_scan_diff(plain, ctx)
    assert out.startswith("Error: ")
    assert "git diff failed" in out


# --------------------------------------------------------------------------
# Branch 2: the scan itself blows up -> logged as a stopper bug, re-raised.
# --------------------------------------------------------------------------
def test_scanner_failure_is_logged_and_reraised(repo, ctx):
    (repo / "app.py").write_text("x = 2\n", encoding="utf-8")
    boom = RuntimeError("semgrep exploded")
    with ExitStack() as stack:
        for p in _patched_scan(scan_side_effect=boom):
            stack.enter_context(p)
        with pytest.raises(RuntimeError, match="semgrep exploded"):
            asyncio.run(mcp_server.scan_diff(str(repo), ctx, base_ref="HEAD"))
        mcp_server.telemetry.log_stopper_bug.assert_called_once()
        args = mcp_server.telemetry.log_stopper_bug.call_args.args
        assert args[1] == "mcp_server.scan_diff"
        assert "semgrep exploded" in args[2]
        # A failed scan must not be recorded as COMPLETED.
        mcp_server.telemetry.complete_scan.assert_not_called()


# --------------------------------------------------------------------------
# deep_review is a deciding input: it must reach the scanner unchanged.
# --------------------------------------------------------------------------
@pytest.mark.parametrize("flag", [False, True])
def test_deep_review_flag_passed_through(repo, ctx, flag):
    (repo / "app.py").write_text("x = 2\n", encoding="utf-8")
    with ExitStack() as stack:
        for p in _patched_scan(scan_return=[]):
            stack.enter_context(p)
        asyncio.run(mcp_server.scan_diff(str(repo), ctx, base_ref="HEAD", deep_review=flag))
        call = mcp_server.all_scanners.run_diff_scan.call_args
    # positional args: repo_path, changed_files, deep_review, base_ref
    assert call.args[2] is flag
    assert call.args[3] == "HEAD"


# --------------------------------------------------------------------------
# Missing input: a repo path that is not there still gets an Error answer.
# --------------------------------------------------------------------------
def test_missing_repo_path_returns_error(tmp_path, ctx):
    out = _run_scan_diff(tmp_path / "does-not-exist", ctx)
    assert out.startswith("Error: ")
    assert "git diff failed" in out


# --------------------------------------------------------------------------
# The format branch for AI-review findings ([AI review] vs [rule]).
# --------------------------------------------------------------------------
def test_ai_review_finding_gets_ai_tag(repo, ctx):
    (repo / "app.py").write_text("x = 2\n", encoding="utf-8")
    ai = _finding(finding_type="ai_reasoning", rule_id="business-logic.ownership",
                  message="missing ownership check")
    out = _run_scan_diff(repo, ctx, deep_review=True, scan_return=[ai])
    assert "[AI review] business-logic.ownership" in out
    assert "missing ownership check" in out


# --------------------------------------------------------------------------
# Telemetry records the scanners that really ran for this diff.
# --------------------------------------------------------------------------
def test_telemetry_records_invoked_scanners(repo, ctx):
    (repo / "app.py").write_text("x = 2\n", encoding="utf-8")
    recorded = MagicMock()
    with ExitStack() as stack:
        for p in _patched_scan(scan_return=[]):
            stack.enter_context(p)
        stack.enter_context(patch.object(mcp_server.telemetry, "record_scan_results", recorded))
        asyncio.run(mcp_server.scan_diff(str(repo), ctx, base_ref="HEAD"))
    call = recorded.call_args
    assert call.args[0] == "scan-1"
    assert call.args[1] == ["semgrep", "gitleaks"]
    assert call.args[2] == []


# --------------------------------------------------------------------------
# base_ref is a deciding input: it must reach the scanner unchanged.
# --------------------------------------------------------------------------
def test_base_ref_passed_through(repo, ctx):
    (repo / "app.py").write_text("x = 2\n", encoding="utf-8")
    with ExitStack() as stack:
        for p in _patched_scan(scan_return=[]):
            stack.enter_context(p)
        asyncio.run(mcp_server.scan_diff(str(repo), ctx, base_ref="HEAD"))
        call = mcp_server.all_scanners.run_diff_scan.call_args
    assert call.args[0] == str(repo)
    assert call.args[3] == "HEAD"
