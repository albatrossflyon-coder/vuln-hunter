"""Test that list_mcp_pids() detects mcp_server.py running via python3 -m."""
import sys
from pathlib import Path
from types import SimpleNamespace

import telemetry
from unittest.mock import patch

HERE = Path(telemetry.__file__).resolve().parent


def _proc(pid, cwd, *cmdline):
    return SimpleNamespace(pid=pid, info={"pid": pid, "cmdline": list(cmdline)}, cwd=lambda: str(cwd))


def test_list_mcp_pids_detects_minus_m():
    """python3 -m mcp_server should be detected."""
    procs = [
        _proc(10, HERE, "python3", "-m", "mcp_server"),
    ]
    with patch.object(telemetry.psutil, "process_iter", lambda attrs: procs):
        pids = telemetry.list_mcp_pids()
        assert 10 in pids, f"Expected PID 10 in {pids}, python3 -m mcp_server was not detected"


if __name__ == "__main__":
    test_list_mcp_pids_detects_minus_m()
    print("PASS: test_list_mcp_pids_detects_minus_m")
