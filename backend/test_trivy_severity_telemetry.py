"""Regression test for Trivy MEDIUM findings being counted as LOW."""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))
import telemetry  # noqa: E402
import trivy_scan  # noqa: E402


@pytest.fixture
def telemetry_db(tmp_path, monkeypatch):
    monkeypatch.setattr(telemetry, "DB_PATH", tmp_path / "telemetry.db")
    monkeypatch.setattr(telemetry, "JSONL_PATH", tmp_path / "events.jsonl")
    monkeypatch.setattr(telemetry, "_push_remote", lambda payload: None)
    telemetry.init_db()
    return tmp_path


def test_trivy_medium_is_recorded_as_medium(telemetry_db):
    vuln = {
        "VulnerabilityID": "CVE-2020-8203",
        "PkgName": "lodash",
        "InstalledVersion": "4.17.15",
        "FixedVersion": "4.17.19",
        "Severity": "MEDIUM",
        "Title": "Prototype pollution in lodash",
    }
    finding = trivy_scan._to_finding(vuln, "package-lock.json", str(telemetry_db))

    scan_id = telemetry.start_scan(str(telemetry_db), "test")
    telemetry.record_scan_results(scan_id, ["trivy"], [finding])

    with telemetry._connect() as conn:
        row = conn.execute(
            "SELECT medium_count, low_count FROM scanner_metrics WHERE scan_id = ?",
            (scan_id,),
        ).fetchone()

    assert tuple(row) == (1, 0), f"SEVERITY: {finding['severity']} EXPLOITABILITY: {finding['exploitability']} ROW: {tuple(row)}"
