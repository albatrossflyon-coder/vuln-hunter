"""Test that get_findings_by_scan_id returns [] for a scan that does not exist.

Runs directly: python test_scan_findings_not_exist.py
Or under pytest: python3 -m pytest -q test_scan_findings_not_exist.py
"""
import os
import sys
import tempfile
import time

# Stub psutil before telemetry imports it
_stub_psutil = type(sys)("psutil")
_stub_psutil.process_iter = lambda attrs=None: []
_stub_psutil.AccessDenied = type("AccessDenied", (Exception,), {})
sys.modules["psutil"] = _stub_psutil

import telemetry


def test_get_findings_by_scan_id():
    """get_findings_by_scan_id must return [] for a scan that does not exist,
    and also for a scan that exists but has no findings recorded."""
    db_path = tempfile.mktemp(suffix=".db")
    try:
        old_path = telemetry.DB_PATH
        telemetry.DB_PATH = db_path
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

    finally:
        telemetry.DB_PATH = old_path
        if os.path.exists(db_path):
            os.unlink(db_path)


if __name__ == "__main__":
    test_get_findings_by_scan_id()
    print("test_scan_findings_not_exist.py: PASSED")
