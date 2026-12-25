"""Card 1510: one scanner that fails must not kill the scan, and must not look clean."""
import pytest

import all_scanners
from main import Finding


def _fail(*a, **k):
    raise RuntimeError("pip-audit failed: conflicting dependencies")


@pytest.fixture
def scanners(monkeypatch):
    monkeypatch.setattr(all_scanners, "run_scan", lambda *a, **k: [])
    monkeypatch.setattr(all_scanners, "triage_all", lambda f: f)
    monkeypatch.setattr(all_scanners, "run_gitleaks_scan", lambda p: [{"rule_id": "leak"}])
    monkeypatch.setattr(all_scanners, "run_pip_audit_scan", _fail)
    monkeypatch.setattr(all_scanners, "run_trivy_scan", lambda p: [{"rule_id": "cve"}])
    return monkeypatch


def test_other_results_are_kept_and_the_failure_is_shown(scanners, tmp_path):
    steps = []
    found = all_scanners.run_full_scan(str(tmp_path), lambda *a: steps.append(a))
    assert [f["rule_id"] for f in found] == ["leak", "scanner-failed.pip-audit", "cve"]
    assert "conflicting" in found[1]["explanation"]
    assert steps == [("semgrep", 1, 4), ("gitleaks", 2, 4), ("pip-audit", 3, 4), ("trivy", 4, 4)]


def test_diff_scan_shows_the_failure_too(scanners, tmp_path):
    found = all_scanners.run_diff_scan(str(tmp_path), ["requirements.txt"])
    assert [f["rule_id"] for f in found][0] == "scanner-failed.pip-audit"


def test_everything_failing_is_an_error(scanners, tmp_path):
    for name in ("run_scan", "run_gitleaks_scan", "run_trivy_scan"):
        scanners.setattr(all_scanners, name, _fail)
    with pytest.raises(RuntimeError, match="every scanner failed"):
        all_scanners.run_full_scan(str(tmp_path))


def test_the_failure_fits_the_api_answer(tmp_path):
    Finding(**all_scanners._failed_scanner_finding(str(tmp_path), "trivy", "boom"), fingerprint="x")
