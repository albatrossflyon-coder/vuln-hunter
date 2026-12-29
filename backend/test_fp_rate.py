"""fault-hunt card 5493: fp_rate zero-findings behavior.

ignore_store is a global per-repo list, not window-scoped, and telemetry
records raw findings before ignore filtering. A window with zero findings
therefore has no false-positive rate to report; fabricating 100.0 from
unrelated ignored entries would be misleading.
"""
import json
import sys
import types
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

# Stub psutil only when absent, then restore sys.modules so later test files
# are unaffected (same convention as test_scan_findings_not_exist.py).
_saved_psutil = sys.modules.get("psutil")
try:
    import psutil  # noqa: F401
except ModuleNotFoundError:
    _stub_psutil = types.ModuleType("psutil")
    _stub_psutil.process_iter = lambda attrs=None: []
    _stub_psutil.AccessDenied = type("AccessDenied", (Exception,), {})
    sys.modules["psutil"] = _stub_psutil

import telemetry  # noqa: E402

if _saved_psutil is None:
    sys.modules.pop("psutil", None)
else:
    sys.modules["psutil"] = _saved_psutil


def test_fp_rate_is_zero_when_window_has_no_findings(tmp_path, monkeypatch):
    monkeypatch.setattr(telemetry, "DB_PATH", tmp_path / "telemetry.db")
    monkeypatch.setattr(telemetry, "JSONL_PATH", tmp_path / "events.jsonl")
    monkeypatch.setattr(telemetry, "_push_remote", lambda payload: None)
    monkeypatch.setattr(telemetry, "list_mcp_pids", lambda: [])
    telemetry.init_db()

    repo = tmp_path / "test-repo"
    repo.mkdir()
    # An ignored entry from an earlier scan exists in this repo's global store.
    (repo / ".vulnhunter-ignore.json").write_text(json.dumps({
        "fp1": {"rule_id": "r1", "path": "a.py", "reason": "old false positive"}
    }), encoding="utf-8")

    # This scan ran a scanner and found nothing in the window.
    scan_id = telemetry.start_scan(str(repo), "test", _push=False)
    telemetry.record_scan_results(scan_id, ["semgrep"], [])
    telemetry.complete_scan(scan_id, _push=False)

    summary = telemetry.get_telemetry_summary(hours=24)

    assert summary["scanner_volumes"] == {"semgrep": 0}
    assert summary["fp_rate"] == 0.0
