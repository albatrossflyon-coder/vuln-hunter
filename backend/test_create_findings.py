"""Tests for _create_findings() in backend/telemetry.py

Card 2612: test and fix _create_findings() — normal case, empty/missing input,
broken input, and each branch that changes the answer.
"""
import sqlite3
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import telemetry  # noqa: E402


def _setup_old_schema(conn):
    """Set up findings table with old schema (finding_id sole PK)."""
    conn.execute("""
        CREATE TABLE findings (
            finding_id TEXT PRIMARY KEY,
            scan_id TEXT NOT NULL,
            rule_id TEXT NOT NULL,
            path TEXT NOT NULL,
            start_line INTEGER,
            end_line INTEGER,
            matched_code TEXT,
            snippet TEXT,
            severity TEXT,
            exploitability TEXT,
            message TEXT,
            triage_status TEXT,
            ai_reasoning TEXT,
            timestamp REAL NOT NULL
        )
    """)
    conn.execute("CREATE INDEX idx_findings_scan_id ON findings(scan_id)")
    conn.execute("CREATE INDEX idx_findings_rule_id ON findings(rule_id)")
    conn.executemany(
        "INSERT INTO findings (finding_id, scan_id, rule_id, path, start_line, end_line, matched_code, snippet, severity, exploitability, message, triage_status, ai_reasoning, timestamp) VALUES (?, 's1', 'r', 'p', 1, 2, 'x', 'snip', 'HIGH', NULL, 'msg', 'OPEN', NULL, 5.0)",
        [("f1",), ("f2",), ("f3",)]
    )
    conn.commit()


def _setup_new_schema(conn):
    """Set up findings table with new composite PK schema."""
    conn.execute("""
        CREATE TABLE findings (
            finding_id TEXT NOT NULL,
            scan_id TEXT NOT NULL REFERENCES scans(scan_id) ON DELETE CASCADE,
            rule_id TEXT NOT NULL,
            path TEXT NOT NULL,
            start_line INTEGER,
            end_line INTEGER,
            matched_code TEXT,
            snippet TEXT,
            severity TEXT,
            exploitability TEXT,
            message TEXT,
            triage_status TEXT,
            ai_reasoning TEXT,
            timestamp REAL NOT NULL,
            PRIMARY KEY (scan_id, finding_id)
        )
    """)
    conn.executemany(
        "INSERT INTO findings (finding_id, scan_id, rule_id, path, start_line, end_line, matched_code, snippet, severity, exploitability, message, triage_status, ai_reasoning, timestamp) VALUES (?, 's1', 'r', 'p', 1, 2, 'x', 'snip', 'HIGH', NULL, 'msg', 'OPEN', NULL, 5.0)",
        [("f1",), ("f2",), ("f3",)]
    )
    conn.commit()


def test_new_schema_is_untouched():
    """Normal case: findings already has composite PK, _create_findings should leave it unchanged."""
    with tempfile.TemporaryDirectory() as tmp:
        db = Path(tmp) / "t.db"
        conn = sqlite3.connect(db)
        _setup_new_schema(conn)
        # Use connection with sqlite3.Row factory (as real caller does)
        c = sqlite3.connect(db)
        c.row_factory = sqlite3.Row
        telemetry._create_findings(c)
        # Verify rows still intact
        rows = c.execute("SELECT COUNT(*) FROM findings").fetchone()[0]
        assert rows == 3, f"Expected 3 rows intact, got {rows}"
        # Composite PK should still have both scan_id and finding_id
        key_info = [r[1] for r in c.execute("PRAGMA table_info(findings)") if r[5]]
        assert "scan_id" in key_info and "finding_id" in key_info
        c.close()


def test_missing_findings_table_creates_it():
    """Empty/missing input: no findings table exists, CREATE TABLE IF NOT EXISTS runs."""
    with tempfile.TemporaryDirectory() as tmp:
        db = Path(tmp) / "t.db"
        conn = sqlite3.connect(db)
        # Only create scans table, no findings table at all
        conn.execute("""
            CREATE TABLE scans (scan_id TEXT PRIMARY KEY, repo_path TEXT NOT NULL, tool TEXT NOT NULL,
                status TEXT NOT NULL, start_time REAL NOT NULL, end_time REAL, duration_sec REAL,
                repo_size_bytes INTEGER, language_mix TEXT, error_reason TEXT, progress_step INTEGER DEFAULT 0,
                progress_total INTEGER DEFAULT 0, current_scanner TEXT)
        """)
        conn.execute("INSERT INTO scans VALUES ('s1', '/repo', 'test', 'COMPLETED', 1.0, 2.0, 1.0, 1000, 'py', NULL, 0, 0, NULL)")
        conn.commit()
        # Call _create_findings with plain connection (no row_factory set)
        telemetry._create_findings(conn)
        # Verify table was created with expected 13 columns
        cols = [r[1] for r in conn.execute("PRAGMA table_info(findings)")]
        expected = ["finding_id", "scan_id", "rule_id", "path", "start_line", "end_line", "matched_code",
                    "snippet", "severity", "exploitability", "message", "triage_status", "ai_reasoning", "timestamp"]
        assert cols == expected, f"Columns {cols} != {expected}"
        # Verify composite PK info
        pk_cols = [r[1] for r in conn.execute("PRAGMA table_info(findings)") if r[5]]
        assert set(pk_cols) == {"scan_id", "finding_id"}


def test_old_schema_migration_with_rows():
    """Migration branch: old schema with sole PK finding_id → composite PK (scan_id,finding_id)."""
    with tempfile.TemporaryDirectory() as tmp:
        db = Path(tmp) / "t.db"
        conn = sqlite3.connect(db)
        _setup_old_schema(conn)
        # Call _create_findings with connection that has sqlite3.Row
        c = sqlite3.connect(db)
        c.row_factory = sqlite3.Row
        telemetry._create_findings(c)
        # Verify migration: 3 rows preserved
        count = c.execute("SELECT COUNT(*) FROM findings").fetchone()[0]
        assert count == 3, f"Expected 3 rows after migration, got {count}"
        # Old table findings_old should be gone
        tables = c.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='findings_old'").fetchone()
        assert tables is None, "findings_old should have been dropped after migration"
        # New composite PK: both scan_id and finding_id present in PRAGMA
        key_info = [r[1] for r in c.execute("PRAGMA table_info(findings)") if r[5]]
        assert "scan_id" in key_info and "finding_id" in key_info
        c.close()


def test_old_schema_no_migration_when_composite_pk():
    """When findings already has composite PK, nothing changes (no migration branch taken)."""
    with tempfile.TemporaryDirectory() as tmp:
        db = Path(tmp) / "t.db"
        conn = sqlite3.connect(db)
        _setup_new_schema(conn)
        telemetry._create_findings(conn)
        # Rows unchanged
        count = conn.execute("SELECT COUNT(*) FROM findings").fetchone()[0]
        assert count == 3, f"Expected 3 rows unchanged, got {count}"
        # No findings_old should exist
        tables = conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='findings_old'").fetchone()
        assert tables is None, "findings_old should not exist when PK is already composite"


def test_plain_connection_without_row_factory():
    """Broken input: plain sqlite3 connection without row_factory = sqlite3.Row.

    The old code crashes with TypeError because it uses r["name"] dict access on tuple rows.
    After fix, the function should work using positional indices r[1]/r[5].
    This test must FAIL on the old code and PASS after the fix.
    """
    with tempfile.TemporaryDirectory() as tmp:
        db = Path(tmp) / "t.db"
        conn = sqlite3.connect(db)  # default row_factory → tuples; no row access by name
        _setup_old_schema(conn)
        # This should NOT raise TypeError after fix
        telemetry._create_findings(conn)
        # Verify migration succeeded: 3 rows migrated from old to new schema
        count = conn.execute("SELECT COUNT(*) FROM findings").fetchone()[0]
        assert count == 3, f"Expected 3 rows migrated, got {count}"
        # Old table dropped after migration
        tables = conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='findings_old'").fetchone()
        assert tables is None, "findings_old should have been dropped after migration"