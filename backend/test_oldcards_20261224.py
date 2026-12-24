"""Cards 1444, 1443, 1427, 1426, 247: behaviour the old-card fixes must keep."""
from pathlib import Path
from types import SimpleNamespace

import business_logic
import ignore_store
import scanner
import telemetry

HERE = Path(telemetry.__file__).resolve().parent


def _proc(pid, cwd, *cmdline):
    return SimpleNamespace(pid=pid, info={"pid": pid, "cmdline": list(cmdline)}, cwd=lambda: str(cwd))


def test_only_our_own_mcp_server_is_listed(monkeypatch, tmp_path):
    procs = [
        _proc(1, tmp_path, "grep", "mcp_server.py"),
        _proc(2, tmp_path, "python3", "-c", "x", "mcp_server.py"),
        _proc(3, tmp_path, "python3", str(tmp_path / "mcp_server.py")),
        _proc(4, tmp_path, "python3", "mcp_server.py"),
        _proc(5, HERE, "python3", "mcp_server.py"),
        _proc(6, HERE.parent, "python3", "-u", f"{HERE.name}/mcp_server.py"),
        _proc(7, tmp_path, "python3", str(HERE / "mcp_server.py")),
    ]
    monkeypatch.setattr(telemetry.psutil, "process_iter", lambda attrs: procs)
    assert telemetry.list_mcp_pids() == [5, 6, 7]


def test_two_redacted_leaks_in_one_file_have_two_fingerprints():
    fingerprint = next(v for k, v in vars(ignore_store).items() if "fingerprint" in k and callable(v))
    leak = {"rule_id": "gitleaks.rule", "path": "a.py", "matched_code": "REDACTED", "start_line": 3}
    assert fingerprint(leak) != fingerprint({**leak, "start_line": 9})
    code = {"rule_id": "x", "path": "a.py", "matched_code": "eval(x)", "start_line": 3}
    assert fingerprint(code) == fingerprint({**code, "start_line": 9})


def test_excluded_files_are_skipped_before_any_model_call(tmp_path):
    p = tmp_path / "node_modules" / "a.js"
    p.parent.mkdir()
    p.write_text("x()")
    assert scanner._is_never_read(p)
    assert business_logic.review_file(str(p)) == []


def test_php_rules_only_when_there_is_php(tmp_path):
    assert not scanner._has_php_files(str(tmp_path))
    (tmp_path / "a.php").write_text("<?php")
    assert scanner._has_php_files(str(tmp_path))
