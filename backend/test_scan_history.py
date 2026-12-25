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


def test_preexisting_db_without_unknown_count_column(db):
    """Old scanner_metrics table without unknown_count column boots and records cleanly."""
    conn = sqlite3.connect(db)
    conn.execute("CREATE TABLE scans (scan_id TEXT PRIMARY KEY, repo_path TEXT NOT NULL, tool TEXT NOT NULL, "
                 "status TEXT CHECK(status IN ('RUNNING','COMPLETED','FAILED','HUNG','CRASHED')) NOT NULL, "
                 "start_time REAL NOT NULL, end_time REAL, duration_sec REAL, repo_size_bytes INTEGER, "
                 "language_mix TEXT, error_reason TEXT, progress_step INTEGER DEFAULT 0, "
                 "progress_total INTEGER DEFAULT 0, current_scanner TEXT)")
    conn.execute("CREATE TABLE scanner_metrics (id INTEGER PRIMARY KEY AUTOINCREMENT, "
                 "scan_id TEXT NOT NULL, scanner_name TEXT NOT NULL, findings_count INTEGER NOT NULL DEFAULT 0, "
                 "critical_count INTEGER NOT NULL DEFAULT 0, high_count INTEGER NOT NULL DEFAULT 0, "
                 "medium_count INTEGER NOT NULL DEFAULT 0, low_count INTEGER NOT NULL DEFAULT 0)")
    conn.commit()
    conn.close()
    # init_db must add the missing column without crashing
    telemetry.init_db()
    # record_scan_results must insert unknown_count without a missing-column crash
    scan(str(db))


def test_severity_buckets_sum_to_total_findings(db, tmp_path):
    """critical + high + medium + low + unknown = total_findings; no double counting."""
    telemetry.init_db()
    findings = [
        {"rule_id": "trivy.m1", "path": "a.go", "start_line": 1, "end_line": 2,
         "matched_code": "x", "severity": "CRITICAL", "exploitability": None},
        {"rule_id": "trivy.m2", "path": "a.go", "start_line": 3, "end_line": 4,
         "matched_code": "x", "severity": "HIGH", "exploitability": None},
        {"rule_id": "trivy.m3", "path": "a.go", "start_line": 5, "end_line": 6,
         "matched_code": "x", "severity": "MEDIUM", "exploitability": None},
        {"rule_id": "trivy.m4", "path": "a.go", "start_line": 7, "end_line": 8,
         "matched_code": "x", "severity": "LOW", "exploitability": None},
        {"rule_id": "trivy.m5", "path": "a.go", "start_line": 9, "end_line": 10,
         "matched_code": "x", "severity": None, "exploitability": None},
        # exploitability + severity both set: must count in exactly one bucket
        {"rule_id": "trivy.m6", "path": "a.go", "start_line": 11, "end_line": 12,
         "matched_code": "x", "severity": "HIGH", "exploitability": "high"},
    ]
    sid = telemetry.start_scan(str(tmp_path), "test")
    telemetry.record_scan_results(sid, ["trivy"], findings)
    telemetry.complete_scan(sid)
    with telemetry._connect() as conn:
        row = conn.execute(
            "SELECT critical_count, high_count, medium_count, low_count, unknown_count, findings_count "
            "FROM scanner_metrics WHERE scan_id = ?", (sid,)
        ).fetchone()
    critical, high, medium, low, unknown, total = (row[0], row[1], row[2], row[3], row[4], row[5])
    assert total == len(findings), f"findings_count {total} != {len(findings)}"
    # one bucket per finding, no double counting
    assert critical + high + medium + low + unknown == total, \
        (f"sum of buckets {critical}+{high}+{medium}+{low}+{unknown} != total {total}")
    # specific expectations: m1..m4 land in their severity buckets, m5 in unknown,
    # m6 (exploitability="high" AND severity="HIGH") lands in high only (no double)
    assert critical == 1, critical
    assert high == 2, high   # m2 + m6
    assert medium == 1, medium
    assert low == 1, low
    assert unknown == 1, unknown  # m5


def test_semgrep_words_are_counted_as_severities(db, tmp_path):
    telemetry.init_db()
    sid = telemetry.start_scan(str(tmp_path), "test")
    base = {"path": "a.py", "start_line": 1, "end_line": 1, "matched_code": "x"}
    telemetry.record_scan_results(sid, ["semgrep"], [
        {**base, "rule_id": f"r{i}", "severity": w} for i, w in enumerate(["ERROR", "WARNING", "INFO"])])
    with telemetry._connect() as conn:
        row = conn.execute("SELECT high_count, medium_count, low_count, unknown_count FROM scanner_metrics WHERE scan_id = ?", (sid,)).fetchone()
    assert tuple(row) == (1, 1, 1, 0)
