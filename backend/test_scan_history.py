"""Card 1428: every scan keeps its own findings, and a crashed scan is counted."""
import sqlite3
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))
import telemetry  # noqa: E402

FINDING = {"rule_id": "gitleaks.key", "path": "a.py", "start_line": 1, "end_line": 1, "matched_code": "x", "severity": "ERROR"}


@pytest.fixture
def db(tmp_path, monkeypatch):
    monkeypatch.setattr(telemetry, "DB_PATH", tmp_path / "t.db")
    monkeypatch.setattr(telemetry, "JSONL_PATH", tmp_path / "t.jsonl")
    monkeypatch.setattr(telemetry, "_push_remote", lambda payload: None)
    monkeypatch.setattr(telemetry, "list_mcp_pids", lambda: [])
    return tmp_path / "t.db"


def scan(repo):
    sid = telemetry.start_scan(repo, "test")
    telemetry.record_scan_results(sid, ["gitleaks"], [FINDING])
    telemetry.complete_scan(sid)
    return sid


def test_same_finding_stays_in_both_scans(db, tmp_path):
    telemetry.init_db()
    first, second = scan(str(tmp_path)), scan(str(tmp_path))
    assert len(telemetry.get_findings_by_scan_id(first)) == 1
    assert len(telemetry.get_findings_by_scan_id(second)) == 1


def test_old_database_keeps_every_row(db):
    old = sqlite3.connect(db)
    old.execute("CREATE TABLE findings (finding_id TEXT PRIMARY KEY, scan_id TEXT NOT NULL, rule_id TEXT NOT NULL, "
                "path TEXT NOT NULL, start_line INTEGER, end_line INTEGER, matched_code TEXT, snippet TEXT, severity TEXT, "
                "exploitability TEXT, message TEXT, triage_status TEXT, ai_reasoning TEXT, timestamp REAL NOT NULL)")
    old.execute("CREATE INDEX idx_findings_scan_id ON findings(scan_id)")
    old.executemany("INSERT INTO findings (finding_id, scan_id, rule_id, path, message, timestamp) VALUES (?, 's1', 'r', 'p', ?, 5)",
                    [(str(i), f"m{i}") for i in range(50)])
    old.commit()
    old.close()
    telemetry.init_db()
    telemetry.init_db()
    now = sqlite3.connect(db)
    assert now.execute("SELECT COUNT(*), MIN(timestamp) FROM findings").fetchone() == (50, 5)
    assert now.execute("SELECT message FROM findings WHERE finding_id = '7' AND scan_id = 's1'").fetchone() == ("m7",)
    assert [r[1] for r in now.execute("PRAGMA table_info(findings)") if r[5]] == ["finding_id", "scan_id"]
    assert now.execute("SELECT COUNT(*) FROM sqlite_master WHERE name IN ('idx_findings_scan_id', 'idx_findings_rule_id')").fetchone() == (2,)


def test_crashed_scan_is_counted(db, tmp_path):
    telemetry.init_db()
    scan(str(tmp_path))
    lost = telemetry.start_scan(str(tmp_path), "test")
    with telemetry._connect() as conn:
        conn.execute("UPDATE scans SET start_time = ? WHERE scan_id = ?", (time.time() - 7200, lost))
    summary = telemetry.get_telemetry_summary()
    flat = str(summary)
    assert summary["completed"] == 1 and summary["crashed"] == 1, flat
