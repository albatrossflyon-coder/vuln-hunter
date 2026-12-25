"""Card 2474: reconcile_stale() -- the stale-scan reconciler every dashboard
poll runs before it reads scan status.

Run: python3 -m pytest backend/test_reconcile_stale.py -q

Every test uses a throwaway SQLite file (never the live one) and stands in
for list_mcp_pids(), the only thing here that touches real processes.
"""
import contextlib
import sqlite3
import sys
import time
import types
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))
try:
    import psutil  # noqa: F401
except ImportError:  # runtime dep, not installed on every box -- same stub as test_telemetry_key_gate.py
    sys.modules["psutil"] = types.ModuleType("psutil")

import telemetry  # noqa: E402

STALE_AGE = telemetry.STALL_TIMEOUT_SEC + 3600


@pytest.fixture
def db(tmp_path, monkeypatch):
    """A throwaway telemetry DB: no live file, no network push, no real processes."""
    path = tmp_path / "telemetry.db"
    monkeypatch.setattr(telemetry, "DB_PATH", path)
    monkeypatch.setattr(telemetry, "JSONL_PATH", tmp_path / "events.jsonl")
    monkeypatch.setattr(telemetry, "_push_remote", lambda payload: None)
    monkeypatch.setattr(telemetry, "list_mcp_pids", lambda: [])
    telemetry.init_db()
    return path


def _scan(age_sec, status=None):
    """A real scan row, as the MCP server writes it, aged by age_sec."""
    scan_id = telemetry.start_scan("/tmp/example-repo", "test", _push=False)
    with telemetry._connect() as conn:
        conn.execute("UPDATE scans SET start_time = ? WHERE scan_id = ?", (time.time() - age_sec, scan_id))
        if status:
            conn.execute("UPDATE scans SET status = ? WHERE scan_id = ?", (status, scan_id))
    return scan_id


def _row(db, scan_id):
    with contextlib.closing(sqlite3.connect(db)) as conn:
        conn.row_factory = sqlite3.Row
        return dict(conn.execute(
            "SELECT status, end_time, duration_sec, error_reason FROM scans WHERE scan_id = ?", (scan_id,)
        ).fetchone())


def test_stale_scan_becomes_hung_while_mcp_server_is_alive(db, monkeypatch):
    monkeypatch.setattr(telemetry, "list_mcp_pids", lambda: [4242])
    scan_id = _scan(STALE_AGE)
    assert telemetry.reconcile_stale() == 1
    row = _row(db, scan_id)
    assert row["status"] == "HUNG"
    assert row["error_reason"] == "Scan exceeded stall timeout with no completion signal"
    assert row["end_time"] is not None
    assert row["duration_sec"] >= telemetry.STALL_TIMEOUT_SEC


def test_stale_scan_becomes_crashed_when_mcp_server_is_gone(db, monkeypatch):
    monkeypatch.setattr(telemetry, "list_mcp_pids", lambda: [])
    scan_id = _scan(STALE_AGE)
    assert telemetry.reconcile_stale() == 1
    row = _row(db, scan_id)
    assert row["status"] == "CRASHED"
    assert row["error_reason"] == "mcp_server.py process no longer running -- scan lost with it"


def test_timeout_argument_decides_what_is_stale(db, monkeypatch):
    monkeypatch.setattr(telemetry, "list_mcp_pids", lambda: [])
    scan_id = _scan(100)
    assert telemetry.reconcile_stale(timeout_sec=50) == 1
    assert _row(db, scan_id)["status"] == "CRASHED"


def test_only_running_and_old_rows_change(db, monkeypatch):
    monkeypatch.setattr(telemetry, "list_mcp_pids", lambda: [4242])
    fresh = _scan(60)                                  # RUNNING, inside the timeout
    old_done = _scan(STALE_AGE, status="COMPLETED")     # old, but not RUNNING
    old_hung = _scan(STALE_AGE, status="HUNG")
    stale = _scan(STALE_AGE)                            # the only one to resolve
    assert telemetry.reconcile_stale() == 1
    assert _row(db, fresh)["status"] == "RUNNING"
    assert _row(db, old_done)["status"] == "COMPLETED"
    assert _row(db, old_hung)["status"] == "HUNG"
    assert _row(db, stale)["status"] == "HUNG"


def test_empty_table_resolves_nothing(db):
    assert telemetry.reconcile_stale() == 0


def test_broken_start_time_is_left_alone_without_crashing(db, monkeypatch):
    """A row whose start_time is not a number cannot be judged stale: skip it, do not crash."""
    monkeypatch.setattr(telemetry, "list_mcp_pids", lambda: [4242])
    scan_id = _scan(60)
    with telemetry._connect() as conn:
        conn.execute("UPDATE scans SET start_time = 'not-a-timestamp' WHERE scan_id = ?", (scan_id,))
    assert telemetry.reconcile_stale() == 0
    assert _row(db, scan_id)["status"] == "RUNNING"


def test_scan_completed_between_select_and_update_is_not_overwritten(db, monkeypatch):
    """A poll can run while a long scan finishes: the row stops being RUNNING
    after reconcile_stale's SELECT. It must not be relabelled HUNG/CRASHED."""
    monkeypatch.setattr(telemetry, "list_mcp_pids", lambda: [])
    scan_id = _scan(STALE_AGE)
    completed = {"done": False}

    class RacingConnection(sqlite3.Connection):
        def execute(self, sql, params=()):
            cursor = super().execute(sql, params)
            if not completed["done"] and sql.lstrip().startswith("SELECT scan_id, start_time FROM scans"):
                completed["done"] = True
                other = sqlite3.connect(db, timeout=10.0)  # the scan finishing in another thread
                try:
                    other.execute(
                        "UPDATE scans SET status = 'COMPLETED', end_time = ?, duration_sec = ? WHERE scan_id = ?",
                        (time.time(), STALE_AGE, scan_id),
                    )
                    other.commit()
                finally:
                    other.close()
            return cursor

    @contextlib.contextmanager
    def racing_connect():
        conn = sqlite3.connect(db, timeout=10.0, factory=RacingConnection)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode = WAL;")
        try:
            yield conn
            conn.commit()
        finally:
            conn.close()

    monkeypatch.setattr(telemetry, "_connect", racing_connect)
    assert telemetry.reconcile_stale() == 0
    assert completed["done"] is True
    assert _row(db, scan_id)["status"] == "COMPLETED"
