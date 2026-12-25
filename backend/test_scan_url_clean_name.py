"""A scan of a web address is saved under that address, never with a login in it (card 1562)."""
import subprocess

from fastapi.testclient import TestClient

import main


def test_login_part_is_removed():
    login = "someone:made-up"
    assert main._clean_scan_url(f" https://{login}@host.example/o/r.git ") == "https://host.example/o/r.git"
    assert main._clean_scan_url(f"https://{login}@host.example:8443/o/r?x=1") == "https://host.example:8443/o/r?x=1"
    assert main._clean_scan_url("https://host.example/o/r") == "https://host.example/o/r"


def test_the_scan_is_saved_under_the_clean_address(monkeypatch):
    saved = []
    main.app.dependency_overrides[main.require_scan_key] = lambda: None
    main.app.dependency_overrides[main.require_scan_rate_limit] = lambda: None
    monkeypatch.setattr(main.subprocess, "run", lambda *a, **k: subprocess.CompletedProcess(a, 0, "", ""))
    monkeypatch.setattr(main.all_scanners, "run_full_scan", lambda *a, **k: [])
    monkeypatch.setattr(main.telemetry, "start_scan", lambda name, **k: saved.append(name) or "id")
    monkeypatch.setattr(main.telemetry, "record_scan_results", lambda *a, **k: None)
    monkeypatch.setattr(main.telemetry, "complete_scan", lambda *a, **k: None)
    try:
        r = TestClient(main.app).post("/scan/url", json={"url": "https://someone:made-up@host.example/o/r"})
    finally:
        main.app.dependency_overrides.clear()
    assert r.status_code == 200, r.text
    assert saved == ["https://host.example/o/r"]
