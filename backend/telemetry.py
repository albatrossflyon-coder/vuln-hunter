"""SQLite + JSONL telemetry for vuln-hunter's own scan pipeline.

Two writers for every event: SQLite (for queries) and an append-only JSONL
file (for crash survivability -- a corrupted/locked SQLite file or a mid-write
process kill shouldn't erase the record of what just happened, which is
exactly the gap that made last night's scan_repo crash on openwork
undiagnosable: zero traceback captured anywhere).

A "hung" or "crashed" scan can never self-report -- the scanning code that
would call complete_scan() is exactly what stopped running. reconcile_stale()
closes that gap by inferring HUNG/CRASHED from scans still RUNNING past the
MCP idle timeout, using whether an mcp_server.py process is still alive to
tell the two apart. Callers (the telemetry endpoints, the TUI) should call
this before reading summaries so stale rows get resolved instead of showing
as perpetually "RUNNING".
"""

import json
import os
import sqlite3
import threading
import time
import traceback
import urllib.parse
import uuid
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional

import psutil
import requests

import ignore_store
from ignore_store import fingerprint

DB_PATH = Path(__file__).parent / "vuln_hunter_telemetry.db"
JSONL_PATH = Path(__file__).parent / "vuln_hunter_events.jsonl"

# Matches mcp_server.py's Claude-Code-side idle timeout: past this with no
# end_time, a RUNNING scan is presumed dead, not just slow.
STALL_TIMEOUT_SEC = 1800

SCANNERS = ("semgrep", "gitleaks", "pip-audit", "trivy")


def _push_remote(payload: Dict[str, Any]) -> None:
    """Best-effort mirror of a telemetry event to the deployed Render backend's
    /telemetry/ingest, so the hosted Operations Center dashboard shows local
    MCP scan activity too, not just scans that hit the public /scan/url route.

    Unset by default -- only fires when both env vars are set, which they are
    only on machines that opt in (this one). Fire-and-forget in a background
    thread with a short timeout: a slow/sleeping Render free-tier instance
    must never add latency to an actual scan, and a failure here must never
    surface as a scan failure -- this is a mirror, not part of the scan."""
    remote_url = os.getenv("TELEMETRY_REMOTE_URL")
    api_key = os.getenv("SCAN_API_KEY")
    if not remote_url:
        return
    # semgrep: dynamic-urllib-use-detected -- TELEMETRY_REMOTE_URL is operator
    # config, not user input, but urllib.request does follow file:// unlike
    # requests -- restrict the scheme so a misconfigured env var can't turn
    # this into a local-file read instead of a network push.
    if not remote_url.startswith("https://"):
        return

    def _send() -> None:
        try:
            parts = urllib.parse.urlsplit(remote_url)
            if parts.scheme != "https" or not parts.netloc:
                return
            headers = {"Content-Type": "application/json"}
            if api_key:
                headers["X-API-Key"] = api_key
            requests.post(
                f"{parts.scheme}://{parts.netloc}{parts.path.rstrip('/')}/telemetry/ingest",
                data=json.dumps(payload, default=str),
                headers=headers,
                timeout=5,
            )
        except Exception:
            pass  # ponytail: best-effort mirror, a dead/sleeping remote must never affect the local scan

    threading.Thread(target=_send, daemon=True).start()


def scanner_for_rule_id(rule_id: str) -> str:
    """Derive which scanner produced a finding from its rule_id prefix --
    see all_scanners.py callers (gitleaks.py/dep_scan.py/trivy_scan.py each
    prefix their rule_id; scanner.py's semgrep findings use the bare
    check_id, no prefix)."""
    rule_id = str(rule_id or "")
    if rule_id.startswith("scanner-failed."):  # all_scanners.py: scanner-failed.<scanner>
        return rule_id[len("scanner-failed."):] or "semgrep"
    for prefix in ("gitleaks.", "pip-audit.", "trivy."):
        if rule_id.startswith(prefix):
            return prefix.rstrip(".")
    return "semgrep"


@contextmanager
def _connect() -> Iterator[sqlite3.Connection]:
    conn = sqlite3.connect(DB_PATH, timeout=10.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode = WAL;")
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def _create_findings(conn: sqlite3.Connection) -> None:
    """The same finding in two scans is two rows. Up to 2026-12 finding_id alone was the key, so a repeat finding
    left the older scan; such a table is copied over once, in one transaction, keeping every row."""
    conn.execute("BEGIN IMMEDIATE")
    key = [r[1] for r in conn.execute("PRAGMA table_info(findings)") if r[5]]
    if key == ["finding_id"]:
        conn.execute("ALTER TABLE findings RENAME TO findings_old")
        conn.execute("DROP INDEX IF EXISTS idx_findings_scan_id")
        conn.execute("DROP INDEX IF EXISTS idx_findings_rule_id")
    conn.execute("""
        CREATE TABLE IF NOT EXISTS findings (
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
        );
        """)
    if key == ["finding_id"]:
        cols = ("finding_id, scan_id, rule_id, path, start_line, end_line, matched_code, snippet, "
                "severity, exploitability, message, triage_status, ai_reasoning, timestamp")
        conn.execute("INSERT INTO findings (" + cols + ") SELECT " + cols + " FROM findings_old")  # nosemgrep: fixed text
        conn.execute("DROP TABLE findings_old")
    conn.commit()


def init_db() -> None:
    with _connect() as conn:
        conn.execute("""
        CREATE TABLE IF NOT EXISTS scans (
            scan_id TEXT PRIMARY KEY,
            repo_path TEXT NOT NULL,
            tool TEXT NOT NULL,
            status TEXT CHECK(status IN ('RUNNING','COMPLETED','FAILED','HUNG','CRASHED')) NOT NULL,
            start_time REAL NOT NULL,
            end_time REAL,
            duration_sec REAL,
            repo_size_bytes INTEGER,
            language_mix TEXT,
            error_reason TEXT,
            progress_step INTEGER DEFAULT 0,
            progress_total INTEGER DEFAULT 0,
            current_scanner TEXT
        );
        """)
        # CREATE TABLE IF NOT EXISTS doesn't add columns to an existing table
        # (a DB from before this change). SQLite has no ADD COLUMN IF NOT
        # EXISTS, so add and swallow the "duplicate column" error instead.
        # semgrep: sql-injection-string-concat -- these are fixed literals,
        # not interpolated variables, but a pre-built statement list (instead
        # of an f-string loop) removes the dynamic-SQL pattern entirely.
        for stmt in (
            "ALTER TABLE scans ADD COLUMN progress_step INTEGER DEFAULT 0;",
            "ALTER TABLE scans ADD COLUMN progress_total INTEGER DEFAULT 0;",
            "ALTER TABLE scans ADD COLUMN current_scanner TEXT;",
        ):
            try:
                conn.execute(stmt)
            except sqlite3.OperationalError:
                pass
        conn.execute("""
        CREATE TABLE IF NOT EXISTS scanner_metrics (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_id TEXT NOT NULL REFERENCES scans(scan_id) ON DELETE CASCADE,
            scanner_name TEXT NOT NULL,
            findings_count INTEGER NOT NULL DEFAULT 0,
            critical_count INTEGER NOT NULL DEFAULT 0,
            high_count INTEGER NOT NULL DEFAULT 0,
            medium_count INTEGER NOT NULL DEFAULT 0,
            low_count INTEGER NOT NULL DEFAULT 0,
            unknown_count INTEGER NOT NULL DEFAULT 0
        );
        """)
        # Existing DB created before unknown_count existed: add the column once.
        try:
            conn.execute("ALTER TABLE scanner_metrics ADD COLUMN unknown_count INTEGER NOT NULL DEFAULT 0;")
        except sqlite3.OperationalError:
            pass
        _create_findings(conn)
        conn.execute("""
        CREATE TABLE IF NOT EXISTS events (
            event_id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_id TEXT REFERENCES scans(scan_id) ON DELETE SET NULL,
            event_type TEXT CHECK(event_type IN ('INFO','WARN','ERROR','STOPPER_BUG')) NOT NULL,
            component TEXT NOT NULL,
            message TEXT NOT NULL,
            stack_trace TEXT,
            timestamp REAL NOT NULL
        );
        """)
        conn.execute("CREATE INDEX IF NOT EXISTS idx_scans_start ON scans(start_time);")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_scans_repo ON scans(repo_path);")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_events_ts ON events(timestamp);")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_findings_scan_id ON findings(scan_id);")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_findings_rule_id ON findings(rule_id);")


def _append_jsonl(record: Dict[str, Any]) -> None:
    with open(JSONL_PATH, "a", encoding="utf-8") as f:
        f.write(json.dumps(record, default=str) + "\n")


def log_event(
    event_type: str,
    component: str,
    message: str,
    scan_id: Optional[str] = None,
    exc: Optional[BaseException] = None,
) -> None:
    stack = "".join(traceback.format_exception(type(exc), exc, exc.__traceback__)) if exc else None
    now = time.time()
    with _connect() as conn:
        conn.execute(
            "INSERT INTO events (scan_id, event_type, component, message, stack_trace, timestamp) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (scan_id, event_type, component, message, stack, now),
        )
    _append_jsonl({
        "kind": "event", "scan_id": scan_id, "event_type": event_type,
        "component": component, "message": message, "stack_trace": stack, "timestamp": now,
    })


def start_scan(
    repo_path: str,
    tool: str,
    repo_size_bytes: int = 0,
    language_mix: Optional[Dict[str, float]] = None,
    scan_id: Optional[str] = None,
    _push: bool = True,
) -> str:
    """scan_id is normally generated here. /telemetry/ingest passes the
    caller's own id instead, so a mirrored scan's start/progress/complete
    events all land on the same row here as they did on the source machine.

    _push=False is what /telemetry/ingest's handler passes: this function is
    the terminal end of the mirror, and it reuses these same local-write
    functions to get there -- without _push=False it would re-push what it
    just received, forever (caught live: a 6-event test produced 1200+
    ingest calls before this flag existed)."""
    scan_id = scan_id or f"scan-{uuid.uuid4().hex[:8]}"
    now = time.time()
    with _connect() as conn:
        # INSERT OR IGNORE: a caller-supplied scan_id can legitimately repeat
        # (a retried /telemetry/ingest push after a flaky connection to a
        # sleeping Render instance) -- a second start for an id that already
        # exists should be a no-op, not a crash on the scan_id PRIMARY KEY.
        conn.execute(
            "INSERT OR IGNORE INTO scans (scan_id, repo_path, tool, status, start_time, repo_size_bytes, language_mix) "
            "VALUES (?, ?, ?, 'RUNNING', ?, ?, ?)",
            (scan_id, repo_path, tool, now, repo_size_bytes, json.dumps(language_mix or {})),
        )
    _append_jsonl({"kind": "scan_start", "scan_id": scan_id, "repo_path": repo_path, "tool": tool, "timestamp": now})
    if _push:
        _push_remote({"kind": "scan_start", "scan_id": scan_id, "repo_path": repo_path, "tool": tool})
    return scan_id


def report_progress(scan_id: str, step: int, total: int, scanner_name: str, _push: bool = True) -> None:
    """Called after each scanner in a run finishes -- see all_scanners.py's
    on_progress callback. Local write is fire-and-forget cheap (one UPDATE);
    the remote push is what lets the hosted dashboard show it live.
    _push=False: see start_scan's docstring -- same anti-loop reason."""
    with _connect() as conn:
        conn.execute(
            "UPDATE scans SET progress_step = ?, progress_total = ?, current_scanner = ? WHERE scan_id = ?",
            (step, total, scanner_name, scan_id),
        )
    if _push:
        _push_remote({"kind": "scan_progress", "scan_id": scan_id, "step": step, "total": total, "scanner": scanner_name})


def complete_scan(scan_id: str, status: str = "COMPLETED", error_reason: Optional[str] = None, _push: bool = True) -> None:
    """_push=False: see start_scan's docstring -- same anti-loop reason."""
    now = time.time()
    with _connect() as conn:
        row = conn.execute("SELECT start_time FROM scans WHERE scan_id = ?", (scan_id,)).fetchone()
        duration = now - row["start_time"] if row else None
        conn.execute(
            "UPDATE scans SET status = ?, end_time = ?, duration_sec = ?, error_reason = ? WHERE scan_id = ?",
            (status, now, duration, error_reason, scan_id),
        )
    _append_jsonl({"kind": "scan_end", "scan_id": scan_id, "status": status, "error_reason": error_reason, "timestamp": now})
    log_event("INFO" if status == "COMPLETED" else "ERROR", "orchestrator", f"scan {status}: {error_reason or 'ok'}", scan_id=scan_id)
    if _push:
        _push_remote({"kind": "scan_end", "scan_id": scan_id, "status": status, "error_reason": error_reason})


def log_stopper_bug(scan_id: str, component: str, message: str, exc: Optional[BaseException] = None) -> None:
    log_event("STOPPER_BUG", component, message, scan_id=scan_id, exc=exc)
    complete_scan(scan_id, status="CRASHED", error_reason=message)


def record_scan_results(scan_id: str, invoked_scanners: List[str], findings: List[Dict[str, Any]]) -> None:
    """One scanner_metrics row per scanner in invoked_scanners (all_scanners.py's
    diff-scan path conditionally skips gitleaks/pip-audit/trivy -- pass only
    what this specific scan actually ran). A scanner with zero matching
    findings still gets an explicit 0 row, so get_telemetry_summary's
    silent-zero check can tell "ran clean" apart from "never invoked"."""
    buckets: Dict[str, List[Dict[str, Any]]] = {name: [] for name in invoked_scanners}
    for f in findings:
        buckets.setdefault(scanner_for_rule_id(f.get("rule_id", "")), []).append(f)

    with _connect() as conn:
        for scanner_name, items in buckets.items():
            sev = {"critical": 0, "high": 0, "medium": 0, "low": 0, "unknown": 0}
            for f in items:
                # One bucket per finding: exploitability, else severity, else unknown.
                bucket = (f.get("exploitability") or f.get("severity") or "unknown").lower()
                # semgrep says ERROR, WARNING, INFO
                bucket = {"error": "high", "warning": "medium", "info": "low"}.get(bucket, bucket)
                if bucket in sev:
                    sev[bucket] += 1
                else:
                    sev["unknown"] += 1
            conn.execute(
                "INSERT INTO scanner_metrics (scan_id, scanner_name, findings_count, critical_count, high_count, medium_count, low_count, unknown_count) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (scan_id, scanner_name, len(items), sev["critical"], sev["high"], sev["medium"], sev["low"], sev["unknown"]),
            )

        now = time.time()
        for f in findings:
            conn.execute(
                "INSERT OR REPLACE INTO findings (finding_id, scan_id, rule_id, path, start_line, end_line, "
                "matched_code, snippet, severity, exploitability, message, triage_status, ai_reasoning, timestamp) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    fingerprint(f),
                    scan_id,
                    f.get("rule_id", ""),
                    f.get("path", ""),
                    f.get("start_line"),
                    f.get("end_line"),
                    f.get("matched_code"),
                    f.get("snippet"),
                    f.get("severity"),
                    f.get("exploitability"),
                    f.get("message"),
                    f.get("triage_status"),
                    f.get("ai_reasoning"),
                    now,
                ),
            )


def list_mcp_pids() -> List[int]:
    expected = (Path(__file__).resolve().parent / "mcp_server.py").resolve()
    pids = []
    for p in psutil.process_iter(["pid", "cmdline"]):
        try:
            cmdline = p.info["cmdline"] or []
            if len(cmdline) < 2:
                continue
            if not Path(cmdline[0]).name.lower().startswith("python"):
                continue
            script = None
            for i, part in enumerate(cmdline[1:]):
                if part == "-m" and i + 1 < len(cmdline[1:]):
                    script = cmdline[1:][i + 1]
                    break
                if part == "-c":
                    break
                if part.startswith("-"):
                    continue
                script = part
                break
            if script is None:
                continue
            script_name = Path(script).name
            if script_name not in ("mcp_server.py", "mcp_server"):
                continue
            # Normalize mcp_server to mcp_server.py for path comparison
            if script_name == "mcp_server":
                if Path(script).is_absolute():
                    script = str(Path(script).with_suffix(".py"))
                else:
                    script = str(Path(script).parent / (Path(script).name + ".py"))
            script_path = Path(script)
            if not script_path.is_absolute():
                script_path = Path(p.cwd()) / script_path
            if script_path.resolve() == expected:
                pids.append(p.info["pid"])
        except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
            continue
    return pids


def reconcile_stale(timeout_sec: int = STALL_TIMEOUT_SEC) -> int:
    """Resolve scans stuck in RUNNING past timeout_sec into HUNG or CRASHED.
    Returns the number resolved. Safe to call on every dashboard poll --
    only touches rows that are actually stale."""
    now = time.time()
    cutoff = now - timeout_sec
    alive = bool(list_mcp_pids())
    resolved = 0
    with _connect() as conn:
        stale = conn.execute(
            "SELECT scan_id, start_time FROM scans WHERE status = 'RUNNING' AND start_time < ?", (cutoff,)
        ).fetchall()
        for row in stale:
            status = "HUNG" if alive else "CRASHED"
            reason = (
                "Scan exceeded stall timeout with no completion signal"
                if alive
                else "mcp_server.py process no longer running -- scan lost with it"
            )
            cursor = conn.execute(
                "UPDATE scans SET status = ?, end_time = ?, duration_sec = ?, error_reason = ? "
                "WHERE scan_id = ? AND status = 'RUNNING'",
                (status, now, now - row["start_time"], reason, row["scan_id"]),
            )
            resolved += cursor.rowcount
    return resolved


def get_telemetry_summary(hours: int = 24) -> Dict[str, Any]:
    reconcile_stale()
    cutoff = time.time() - hours * 3600
    with _connect() as conn:
        scans = conn.execute(
            "SELECT status, duration_sec FROM scans WHERE start_time >= ? AND duration_sec IS NOT NULL",
            (cutoff,),
        ).fetchall()
        total = conn.execute("SELECT COUNT(*) c FROM scans WHERE start_time >= ?", (cutoff,)).fetchone()["c"]
        completed = sum(1 for s in scans if s["status"] == "COMPLETED")
        hung = sum(1 for s in scans if s["status"] == "HUNG")
        crashed = sum(1 for s in scans if s["status"] == "CRASHED")

        durations = sorted(s["duration_sec"] for s in scans if s["status"] == "COMPLETED")  # a hung scan's wait is not a scan time
        p50 = durations[len(durations) // 2] if durations else 0.0
        p90 = durations[int(len(durations) * 0.9)] if durations else 0.0

        scanner_rows = conn.execute(
            """
            SELECT sm.scanner_name,
                   SUM(sm.findings_count) total_findings,
                   SUM(sm.critical_count) critical, SUM(sm.high_count) high,
                   SUM(sm.medium_count) medium, SUM(sm.low_count) low,
                   SUM(sm.unknown_count) unknown_count,
                   COUNT(*) scan_count
            FROM scanner_metrics sm JOIN scans s ON sm.scan_id = s.scan_id
            WHERE s.start_time >= ? GROUP BY sm.scanner_name
            """,
            (cutoff,),
        ).fetchall()
        scanner_volumes = {r["scanner_name"]: r["total_findings"] for r in scanner_rows}
        severity = {"critical": 0, "high": 0, "medium": 0, "low": 0, "unknown": 0}
        for r in scanner_rows:
            severity["critical"] += r["critical"] or 0
            severity["high"] += r["high"] or 0
            severity["medium"] += r["medium"] or 0
            severity["low"] += r["low"] or 0
            severity["unknown"] += r["unknown_count"] or 0

        silent_zero = [
            r["scanner_name"] for r in scanner_rows
            if r["total_findings"] == 0 and r["scan_count"] > 0
        ]

        bugs = conn.execute(
            "SELECT COUNT(*) c FROM events WHERE event_type = 'STOPPER_BUG' AND timestamp >= ?", (cutoff,)
        ).fetchone()["c"]

        repo_paths = {r["repo_path"] for r in conn.execute("SELECT DISTINCT repo_path FROM scans WHERE start_time >= ?", (cutoff,))}

    # ponytail: ignore_store keeps a running per-repo list, not "ignored within
    # this window" -- so this is total-currently-ignored / findings-seen-in-window,
    # an approximation, not a precise per-window ratio. Good enough for a trend
    # indicator; revisit if it ever needs to be exact.
    total_findings = sum(scanner_volumes.values())
    total_ignored = sum(len(ignore_store.load_ignored(rp)) for rp in repo_paths)
    fp_rate = (total_ignored / total_findings * 100.0) if total_findings else 0.0

    success_rate = (completed / total * 100.0) if total else 100.0
    return {
        "window_hours": hours,
        "total_scans": total,
        "completed": completed,
        "hung": hung,
        "crashed": crashed,
        "success_rate": round(success_rate, 1),
        "p50_duration_sec": round(p50, 1),
        "p90_duration_sec": round(p90, 1),
        "p90_near_timeout": p90 > 1200,
        "scanner_volumes": scanner_volumes,
        "silent_zero_scanners": silent_zero,
        "severity_breakdown": severity,
        "fp_rate": round(fp_rate, 1),
        "stopper_bugs_count": bugs,
        "mcp_process_count": len(list_mcp_pids()),
    }


def get_active_scans() -> List[Dict[str, Any]]:
    """Currently-RUNNING scans with progress, for the dashboard's live
    progress bar. reconcile_stale() first so a hung/dead scan doesn't show
    as perpetually "in progress"."""
    reconcile_stale()
    now = time.time()
    with _connect() as conn:
        rows = conn.execute(
            "SELECT scan_id, repo_path, tool, start_time, progress_step, progress_total, current_scanner "
            "FROM scans WHERE status = 'RUNNING' ORDER BY start_time DESC"
        ).fetchall()
    return [
        {
            "scan_id": r["scan_id"],
            "repo_path": r["repo_path"],
            "tool": r["tool"],
            "elapsed_sec": round(now - r["start_time"], 1),
            "progress_step": r["progress_step"] or 0,
            "progress_total": r["progress_total"] or 0,
            "current_scanner": r["current_scanner"],
        }
        for r in rows
    ]


def get_repo_staleness() -> List[Dict[str, Any]]:
    with _connect() as conn:
        rows = conn.execute(
            """
            SELECT repo_path, MAX(CASE WHEN status = 'COMPLETED' THEN end_time END) last_success,
                   MAX(start_time) last_attempt,
                   (SELECT status FROM scans s2 WHERE s2.repo_path = s1.repo_path ORDER BY start_time DESC LIMIT 1) last_status
            FROM scans s1 GROUP BY repo_path ORDER BY last_attempt DESC
            """
        ).fetchall()
    now = time.time()
    return [
        {
            "repo_path": r["repo_path"],
            "last_success_ago_sec": (now - r["last_success"]) if r["last_success"] else None,
            "last_status": r["last_status"],
        }
        for r in rows
    ]


def get_findings_by_scan_id(scan_id: str) -> List[Dict[str, Any]]:
    """Findings recorded for one scan, with already-ignored ones (per the
    scan's repo .vulnhunter-ignore.json, see ignore_store.py) filtered out."""
    with _connect() as conn:
        scan_row = conn.execute("SELECT repo_path FROM scans WHERE scan_id = ?", (scan_id,)).fetchone()
        if scan_row is None:
            return []
        repo_path = scan_row["repo_path"]
        rows = conn.execute(
            "SELECT finding_id, scan_id, rule_id, path, start_line, end_line, matched_code, snippet, "
            "severity, exploitability, message, triage_status, ai_reasoning, timestamp "
            "FROM findings WHERE scan_id = ?",
            (scan_id,),
        ).fetchall()
    findings = [dict(r) for r in rows]
    return ignore_store.filter_ignored(repo_path, findings)


def get_scan(scan_id: str) -> Optional[Dict[str, Any]]:
    """One scan's row (repo_path, status, start_time, ...), or None."""
    with _connect() as conn:
        row = conn.execute(
            "SELECT scan_id, repo_path, tool, status, start_time, end_time, duration_sec, "
            "repo_size_bytes, language_mix, error_reason FROM scans WHERE scan_id = ?",
            (scan_id,),
        ).fetchone()
    return dict(row) if row else None


def get_scanners_for_scan(scan_id: str) -> List[str]:
    """Scanner names that actually ran for this scan (from scanner_metrics),
    ordered as in SCANNERS. Used by the report to say what was checked."""
    with _connect() as conn:
        rows = conn.execute(
            "SELECT DISTINCT scanner_name FROM scanner_metrics WHERE scan_id = ?", (scan_id,)
        ).fetchall()
    ran = {r["scanner_name"] for r in rows}
    ordered = [s for s in SCANNERS if s in ran]
    ordered += sorted(ran - set(SCANNERS))
    return ordered


def get_recent_events(limit: int = 30) -> List[Dict[str, Any]]:
    with _connect() as conn:
        rows = conn.execute(
            "SELECT event_id, scan_id, event_type, component, message, stack_trace, timestamp "
            "FROM events ORDER BY event_id DESC LIMIT ?",
            (limit,),
        ).fetchall()
    return [dict(r) for r in rows]


init_db()
