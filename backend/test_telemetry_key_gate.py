"""Regression test for card 1592: the read-only endpoints that expose scanned
repo names must answer with totals only when SCAN_API_KEY is configured and
the caller did not present it, and with the full data otherwise.

Covers all four addresses (/ignored, /telemetry/repos, /telemetry/events,
/telemetry/active) in the three required modes:
  * key configured, no header   -> totals only, no repo name/path in the text
  * key configured, right key  -> full list
  * no key configured          -> full list (local use unchanged)

Run: python test_telemetry_key_gate.py (standalone) or
     python -m pytest test_telemetry_key_gate.py

No real server and no pytest needed. fastapi/strawberry/psutil/openai are not
installed on every box, so this stubs only those third-party modules and
imports the real backend/main.py, then calls the real route functions.
"""

import asyncio
from contextlib import contextmanager
import json
import os
import sqlite3
import sys
import tempfile
import time
import types
from pathlib import Path
from unittest.mock import patch

HERE = Path(__file__).parent.resolve()
sys.path.insert(0, str(HERE))

# Save originals so later test files that import the real modules are unaffected.
_saved = {name: sys.modules.get(name) for name in (
    "fastapi", "fastapi.middleware", "fastapi.middleware.cors", "fastapi.responses",
    "pydantic", "strawberry", "strawberry.fastapi", "psutil", "dotenv", "requests", "openai", "schema",
    "telemetry", "main", "all_scanners", "ignore_store", "sarif", "scanner"
)}

SECRET_REPO = "C:/secret-place/very-private-repo"


class _HTTPException(Exception):
    def __init__(self, status_code=500, detail=None, headers=None):
        super().__init__(detail)
        self.status_code = status_code
        self.detail = detail
        self.headers = headers


class _FastAPI:
    def __init__(self, *a, **k):
        pass

    def add_middleware(self, *a, **k):
        pass

    def include_router(self, *a, **k):
        pass

    def get(self, *a, **k):
        return lambda fn: fn

    post = get
    delete = get


def _install_stubs():
    fastapi = types.ModuleType("fastapi")
    fastapi.FastAPI = _FastAPI
    fastapi.Header = lambda default=None: default
    fastapi.Depends = lambda dep=None: dep
    fastapi.HTTPException = _HTTPException
    fastapi.Request = type("Request", (), {})

    mw = types.ModuleType("fastapi.middleware")
    cors = types.ModuleType("fastapi.middleware.cors")
    cors.CORSMiddleware = type("CORSMiddleware", (), {})
    mw.cors = cors

    responses = types.ModuleType("fastapi.responses")
    responses.JSONResponse = type("JSONResponse", (), {})

    pydantic = types.ModuleType("pydantic")
    pydantic.BaseModel = type("BaseModel", (), {})

    strawberry = types.ModuleType("strawberry")
    strawberry_fastapi = types.ModuleType("strawberry.fastapi")
    strawberry_fastapi.GraphQLRouter = type("GraphQLRouter", (), {"__init__": lambda self, *a, **k: None})
    strawberry.fastapi = strawberry_fastapi

    psutil = types.ModuleType("psutil")
    psutil.process_iter = lambda *a, **k: []
    psutil.NoSuchProcess = type("NoSuchProcess", (Exception,), {})
    psutil.AccessDenied = type("AccessDenied", (Exception,), {})

    dotenv = types.ModuleType("dotenv")
    dotenv.load_dotenv = lambda *a, **k: None

    requests = types.ModuleType("requests")

    openai = types.ModuleType("openai")
    openai.OpenAI = type("OpenAI", (), {"__init__": lambda self, *a, **k: None})
    openai.__path__ = []

    schema = types.ModuleType("schema")
    schema.schema = object()

    sys.modules.update(
        {
            "fastapi": fastapi,
            "fastapi.middleware": mw,
            "fastapi.middleware.cors": cors,
            "fastapi.responses": responses,
            "pydantic": pydantic,
            "strawberry": strawberry,
            "strawberry.fastapi": strawberry_fastapi,
            "psutil": psutil,
            "dotenv": dotenv,
            "requests": requests,
            "openai": openai,
            "schema": schema,
        }
    )


_install_stubs()
import main  # noqa: E402  (real app, after the stubs)
import telemetry  # noqa: E402

# Restore stubbed modules immediately so later test files that collect
# import the real modules instead of these stand-ins.
for name, orig in _saved.items():
    if orig is None:
        sys.modules.pop(name, None)
    else:
        sys.modules[name] = orig


def _seed_db(db_path: Path) -> None:
    conn = sqlite3.connect(db_path)
    conn.execute(
        "CREATE TABLE scans (scan_id TEXT PRIMARY KEY, repo_path TEXT, tool TEXT, status TEXT, "
        "start_time REAL, end_time REAL, duration_sec REAL, error_reason TEXT, "
        "progress_step INTEGER, progress_total INTEGER, current_scanner TEXT, "
        "repo_size_bytes INTEGER, language_mix TEXT)"
    )
    conn.execute(
        "CREATE TABLE events (event_id INTEGER PRIMARY KEY AUTOINCREMENT, scan_id TEXT, "
        "event_type TEXT, component TEXT, message TEXT, stack_trace TEXT, timestamp REAL)"
    )
    conn.execute(
        "INSERT INTO scans (scan_id, repo_path, tool, status, start_time) VALUES (?, ?, ?, ?, ?)",
        ("scan-secret-1", SECRET_REPO, "semgrep", "RUNNING", time.time()),
    )
    conn.execute(
        "INSERT INTO events (scan_id, event_type, component, message, timestamp) VALUES (?, ?, ?, ?, ?)",
        ("scan-secret-1", "INFO", "orchestrator", "scanning " + SECRET_REPO, time.time()),
    )
    conn.commit()
    conn.close()


def _call(endpoint, *args, **kwargs):
    return asyncio.run(endpoint(*args, **kwargs))


TEST_KEY = "test-key-1592"


@contextmanager
def _seeded_endpoints():
    with tempfile.TemporaryDirectory() as tmp_name:
        tmp = Path(tmp_name)
        db_path = tmp / "telemetry.db"
        _seed_db(db_path)
        repo_dir = tmp / "repo"
        repo_dir.mkdir()
        (repo_dir / ".vulnhunter-ignore.json").write_text(
            json.dumps({"deadbeefcafe0001": {"rule_id": "r1", "path": "a.py", "reason": "safe"}}),
            encoding="utf-8",
        )

        with patch.object(telemetry, "DB_PATH", db_path), \
             patch.object(telemetry, "JSONL_PATH", tmp / "events.jsonl"), \
             patch.object(telemetry, "list_mcp_pids", return_value=[]):
            yield {
                "repos": {
                    "endpoint": "/telemetry/repos",
                    "handler": main.telemetry_repos,
                    "args": (),
                    "total_field": "total_repos",
                    "full_type": list,
                },
                "events": {
                    "endpoint": "/telemetry/events",
                    "handler": main.telemetry_events,
                    "args": (30,),
                    "total_field": "total_events",
                    "full_type": list,
                },
                "active": {
                    "endpoint": "/telemetry/active",
                    "handler": main.telemetry_active,
                    "args": (),
                    "total_field": "total_active_scans",
                    "full_type": list,
                },
                "ignored": {
                    "endpoint": "/ignored",
                    "handler": main.list_ignored,
                    "args": (str(repo_dir),),
                    "total_field": "total_ignored",
                    "full_type": dict,
                },
            }


def _set_key(configured: bool) -> None:
    if configured:
        os.environ["SCAN_API_KEY"] = TEST_KEY
    else:
        os.environ.pop("SCAN_API_KEY", None)


def _check_totals_only(spec) -> None:
    """Key configured, no header -> totals only, with no names or paths."""
    _set_key(True)
    try:
        body = _call(spec["handler"], *spec["args"], x_api_key=None)
        text = json.dumps(body)
        assert isinstance(body, dict), f"{spec['endpoint']}: expected totals object, got {type(body)}"
        assert spec["total_field"] in body, f"{spec['endpoint']}: missing {spec['total_field']}: {body}"
        assert body.get("detail"), f"{spec['endpoint']}: missing detail marker: {body}"
        assert SECRET_REPO not in text, f"{spec['endpoint']}: leaked repo path in totals mode: {text}"
        assert "deadbeefcafe0001" not in text, f"{spec['endpoint']}: leaked ignore fingerprint: {text}"
    finally:
        _set_key(False)


def _check_full_list(spec, *, with_key: bool) -> None:
    """Right key, or no key configured -> the unchanged full answer."""
    _set_key(with_key)
    try:
        body = _call(spec["handler"], *spec["args"], x_api_key=TEST_KEY if with_key else None)
        assert isinstance(body, spec["full_type"]), (
            f"{spec['endpoint']}: expected {spec['full_type']} "
            f"(with_key={with_key}), got {type(body)}: {body}"
        )
        assert len(body) >= 1, f"{spec['endpoint']}: expected seeded data, got {body}"
        if spec["endpoint"] != "/ignored":
            assert SECRET_REPO in json.dumps(body), f"{spec['endpoint']}: full data should contain the repo path"
    finally:
        _set_key(False)


def test_repos_totals_only_without_header():
    with _seeded_endpoints() as endpoints:
        _check_totals_only(endpoints["repos"])


def test_repos_full_list_with_right_key():
    with _seeded_endpoints() as endpoints:
        _check_full_list(endpoints["repos"], with_key=True)


def test_repos_full_list_with_no_key_configured():
    with _seeded_endpoints() as endpoints:
        _check_full_list(endpoints["repos"], with_key=False)


def test_events_totals_only_without_header():
    with _seeded_endpoints() as endpoints:
        _check_totals_only(endpoints["events"])


def test_events_full_list_with_right_key():
    with _seeded_endpoints() as endpoints:
        _check_full_list(endpoints["events"], with_key=True)


def test_events_full_list_with_no_key_configured():
    with _seeded_endpoints() as endpoints:
        _check_full_list(endpoints["events"], with_key=False)


def test_active_totals_only_without_header():
    with _seeded_endpoints() as endpoints:
        _check_totals_only(endpoints["active"])


def test_active_full_list_with_right_key():
    with _seeded_endpoints() as endpoints:
        _check_full_list(endpoints["active"], with_key=True)


def test_active_full_list_with_no_key_configured():
    with _seeded_endpoints() as endpoints:
        _check_full_list(endpoints["active"], with_key=False)


def test_ignored_totals_only_without_header():
    with _seeded_endpoints() as endpoints:
        _check_totals_only(endpoints["ignored"])


def test_ignored_full_list_with_right_key():
    with _seeded_endpoints() as endpoints:
        _check_full_list(endpoints["ignored"], with_key=True)


def test_ignored_full_list_with_no_key_configured():
    with _seeded_endpoints() as endpoints:
        _check_full_list(endpoints["ignored"], with_key=False)


def run_checks() -> None:
    tests = [
        (name, value)
        for name, value in sorted(globals().items())
        if name.startswith("test_") and callable(value)
    ]
    for name, test in tests:
        test()
        print("  ok  " + name)
    print(f"test_telemetry_key_gate: all {len(tests)} checks passed")


if __name__ == "__main__":
    run_checks()
