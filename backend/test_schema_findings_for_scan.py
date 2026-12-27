"""Tests for Query.findings_for_scan in backend/schema.py.

The only caller is the GraphQL query field itself. telemetry.get_findings_by_scan_id
returns rows shaped like the findings table joined with scans (see telemetry.py):
finding_id, scan_id, rule_id, path, start_line, end_line, matched_code, snippet,
severity, exploitability, message, triage_status, ai_reasoning, timestamp and the
fingerprint added by ignore_store.filter_ignored.

strawberry-graphql and telemetry's runtime dependencies are not installed on every
box, so this stubs only those modules and the telemetry lookup, then calls the real
resolver. Run from the repo root:
    python -m pytest -q -p no:cacheprovider backend/test_schema_findings_for_scan.py
"""

import dataclasses
import sys
import types
from pathlib import Path
from unittest.mock import patch

HERE = Path(__file__).parent.resolve()
sys.path.insert(0, str(HERE))

# Minimal stand-ins for the third-party modules that are not installed here.
strawberry = types.ModuleType("strawberry")


class _ID(str):
    pass


def _type(cls=None, **kwargs):
    def wrap(c):
        return dataclasses.dataclass(c)

    return wrap(cls) if cls is not None else wrap


strawberry.ID = _ID
strawberry.type = _type
strawberry.field = lambda fn=None, **kwargs: fn if fn is not None else (lambda f: f)


class _Schema:
    def __init__(self, *args, **kwargs):
        pass


strawberry.Schema = _Schema
sys.modules["strawberry"] = strawberry

telemetry = types.ModuleType("telemetry")
telemetry.get_findings_by_scan_id = lambda scan_id: []
sys.modules["telemetry"] = telemetry

import schema  # noqa: E402  (real resolver, after the stand-ins)


def _row(**overrides):
    """One finding exactly as telemetry.get_findings_by_scan_id returns it."""
    row = {
        "finding_id": "fid-1",
        "scan_id": "scan-1",
        "rule_id": "python.lang.security.audit.sql",
        "path": "app/db.py",
        "start_line": 12,
        "end_line": 13,
        "matched_code": "cursor.execute(query)",
        "snippet": "12: cursor.execute(query)",
        "severity": "HIGH",
        "exploitability": "high",
        "message": "SQL injection",
        "triage_status": "triaged",
        "ai_reasoning": "user input reaches the query",
        "timestamp": 1234.5,
        "fingerprint": "fid-1",
    }
    row.update(overrides)
    return row


def _resolve(rows, scan_id="scan-1"):
    with patch.object(schema.telemetry, "get_findings_by_scan_id", return_value=rows) as lookup:
        result = schema.Query().findings_for_scan(scan_id)
    lookup.assert_called_once_with(scan_id)
    return result


def test_normal_finding_maps_every_field():
    [finding] = _resolve([_row()])
    assert finding.id == "fid-1"
    assert finding.scan_id == "scan-1"
    assert finding.title == "SQL injection"
    assert finding.severity == "HIGH"
    assert finding.path == "app/db.py"
    assert finding.start_line == 12


def test_title_and_severity_fall_back_to_scanner_fields():
    [finding] = _resolve([_row(message=None, severity=None)])
    assert finding.title == "python.lang.security.audit.sql"
    assert finding.severity == "high"


def test_title_and_severity_are_empty_without_any_candidate():
    [finding] = _resolve([_row(message=None, rule_id="", severity=None, exploitability=None)])
    assert finding.title == ""
    assert finding.severity == ""


def test_missing_path_and_start_line_use_defaults():
    row = _row(start_line=None)
    del row["path"]
    [finding] = _resolve([row])
    assert finding.path == ""
    assert finding.start_line == 0


def test_empty_and_nonexistent_scan_return_no_findings():
    assert _resolve([]) == []
    assert _resolve([], scan_id="no-such-scan") == []


def test_broken_rows_do_not_break_the_whole_list():
    broken_without_id = {"rule_id": "broken"}
    broken_without_path = _row(finding_id="fid-2", path=None)
    findings = _resolve([broken_without_id, broken_without_path, _row()])
    assert [str(f.id) for f in findings] == ["fid-2", "fid-1"]
    assert findings[0].path == ""

def test_finding_id_zero_is_included():
    """Finding with finding_id=0 should NOT be skipped - this fixes a real fault of lost data."""
    rows = [{"finding_id": 0, "rule_id": "id", "message": "msg", "severity": "HIGH", 
             "path": "p", "start_line": 1}]
    findings = _resolve(rows)
    # After the fix, finding_id=0 should be included (not lost data)
    assert len(findings) == 1, f"Expected 1 finding, got {len(findings)}"
    assert findings[0].id == "0", f"Expected id='0', got {findings[0].id}"

def test_finding_id_empty_string_is_included():
    """Finding with finding_id='' should NOT be skipped - this fixes a real fault of lost data."""
    rows = [{"finding_id": "", "rule_id": "id", "message": "msg", "severity": "HIGH", 
             "path": "p", "start_line": 1}]
    findings = _resolve(rows)
    # After the fix, finding_id="" should be included (not lost data)
    assert len(findings) == 1, f"Expected 1 finding, got {len(findings)}"
    assert findings[0].id == "", f"Expected id='', got {findings[0].id}"

def test_finding_id_none_is_still_skipped():
    """Finding with missing finding_id (None) should still be skipped."""
    rows = [{"rule_id": "id", "message": "msg", "severity": "HIGH", "path": "p", "start_line": 1}]
    findings = _resolve(rows)
    # finding_id=None should still be skipped
    assert len(findings) == 0, f"Expected 0 findings (None should be skipped), got {len(findings)}"
