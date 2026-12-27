import json
import tempfile
from pathlib import Path

import telemetry


def test_fp_rate_no_findings_with_ignored(monkeypatch):
    """When there are no findings in the window but some ignored entries exist,
    fp_rate should be 100.0, not 0.0."""
    # Set up temporary DB and JSONL
    tmp = Path(tempfile.mkdtemp())
    db_path = tmp / "telemetry.db"
    jsonl_path = tmp / "events.jsonl"
    monkeypatch.setattr(telemetry, "DB_PATH", db_path)
    monkeypatch.setattr(telemetry, "JSONL_PATH", jsonl_path)
    monkeypatch.setattr(telemetry, "_push_remote", lambda payload: None)

    telemetry.init_db()

    # Create a repo path and an ignore file with entries
    repo_path = str(tmp / "test-repo")
    Path(repo_path).mkdir(exist_ok=True)
    ignore_file = Path(repo_path) / ".vulnhunter-ignore.json"
    ignore_file.write_text(json.dumps({
        "fp1": {"rule_id": "r1", "path": "a.py", "reason": "test false positive"}
    }))

    # Start a scan for this repo (no scanner results = total_findings = 0)
    scan_id = telemetry.start_scan(repo_path, "test", _push=False)

    # Call get_telemetry_summary and check fp_rate
    summary = telemetry.get_telemetry_summary(hours=24)
    fp_rate = summary["fp_rate"]

    # The fix: fp_rate should be 100.0 when total_findings == 0 and total_ignored > 0
    assert fp_rate == 100.0, (
        f"Expected fp_rate 100.0 when no findings but ignored entries exist, "
        f"got {fp_rate}"
    )
