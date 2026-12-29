"""Test that get_findings_by_scan_id returns [] for a scan that does not exist.

Run directly: python test_scan_findings_not_exist.py
No pytest dependency -- a self-contained check for the backend GraphQL findings.
"""
import os
import sqlite3
import sys
import tempfile
import time

# Stub psutil before telemetry imports it (save the original so later test files are unaffected).
_saved_psutil = sys.modules.get("psutil")
_stub_psutil = type(sys)("psutil")
_stub_psutil.process_iter = lambda attrs=None: []
_stub_psutil.AccessDenied = type("AccessDenied", (Exception,), {})
sys.modules["psutil"] = _stub_psutil

import telemetry

# Restore stubbed modules immediately so later test files that collect
# import the real modules instead of these stand-ins.
if _saved_psutil is None:
    sys.modules.pop("psutil", None)
else:
    sys.modules["psutil"] = _saved_psutil

_DEMO_DB = tempfile.mktemp(suffix=".db")

try:
    old_path = telemetry.DB_PATH
    telemetry.DB_PATH = _DEMO_DB
    telemetry.init_db()

    # Non-existent scan ID: must return empty list
    result = telemetry.get_findings_by_scan_id("nonexistent-scan-xyz")
    assert result == [], f"expected [], got {result!r}"

    # A scan that exists but has no findings: must return []
    scan_id = "scan-empty-001"
    with telemetry._connect() as conn:
        conn.execute(
            "INSERT OR REPLACE INTO scans (scan_id, repo_path, tool, status, start_time) VALUES (?, ?, ?, ?, ?)",
            (scan_id, "/tmp/test-repo", "test", "COMPLETED", time.time()),
        )

    result = telemetry.get_findings_by_scan_id(scan_id)
    assert result == [], f"expected [], got {result!r}"

    print("test_scan_findings_not_exist.py: PASSED")

finally:
    telemetry.DB_PATH = old_path
    if os.path.exists(_DEMO_DB):
        os.unlink(_DEMO_DB)
