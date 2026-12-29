"""Card 2679: backend/main.py _key_gated_data() is named and guarded here.

Callers (git grep -n "_key_gated_data"):
  backend/main.py:403  list_ignored      -> ignore_store.load_ignored()      dict
  backend/main.py:418  telemetry_repos   -> telemetry.get_repo_staleness()   list
  backend/main.py:423  telemetry_events  -> telemetry.get_recent_events()    list
  backend/main.py:428  telemetry_active  -> telemetry.get_active_scans()     list

The function has two deciding branches:
  * SCAN_API_KEY unset, or the caller's key matches -> the full data
  * otherwise -> {total_field: len(full_data), "detail": ...} (no names, no paths)

Run: python3 test_key_gated_data.py (standalone) or
     python3 -m pytest -q test_key_gated_data.py

No server, no network, no keys, no live folders. Only third-party modules
that main.py needs are stubbed, then the real backend/main.py is imported and
the real _key_gated_data() is called with data shaped like its callers send.
"""

import asyncio
import json
import os
import sys
import tempfile
import types
from contextlib import contextmanager
from pathlib import Path

HERE = Path(__file__).parent.resolve()
sys.path.insert(0, str(HERE))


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
    """Stub only what main.py imports that cannot run without a server."""
    fastapi = types.ModuleType("fastapi")
    fastapi.FastAPI = _FastAPI
    fastapi.Header = lambda default=None: default
    fastapi.Depends = lambda dep=None: dep
    fastapi.HTTPException = type("HTTPException", (Exception,), {})
    fastapi.Request = type("Request", (), {})

    mw = types.ModuleType("fastapi.middleware")
    cors = types.ModuleType("fastapi.middleware.cors")
    cors.CORSMiddleware = type("CORSMiddleware", (), {})
    mw.cors = cors

    responses = types.ModuleType("fastapi.responses")
    responses.JSONResponse = type("JSONResponse", (), {})

    strawberry = types.ModuleType("strawberry")
    strawberry.__path__ = []
    strawberry_fastapi = types.ModuleType("strawberry.fastapi")
    strawberry_fastapi.GraphQLRouter = type(
        "GraphQLRouter", (), {"__init__": lambda self, *a, **k: None}
    )
    strawberry.fastapi = strawberry_fastapi

    dotenv = types.ModuleType("dotenv")
    dotenv.load_dotenv = lambda *a, **k: None

    openai = types.ModuleType("openai")
    openai.OpenAI = type("OpenAI", (), {"__init__": lambda self, *a, **k: None})
    openai.__path__ = []

    schema = types.ModuleType("schema")
    schema.schema = object()

    # main only calls telemetry at request time; a stub keeps import from
    # creating a real telemetry database in the repo.
    telemetry = types.ModuleType("telemetry")

    sys.modules.update(
        {
            "fastapi": fastapi,
            "fastapi.middleware": mw,
            "fastapi.middleware.cors": cors,
            "fastapi.responses": responses,
            "strawberry": strawberry,
            "strawberry.fastapi": strawberry_fastapi,
            "dotenv": dotenv,
            "openai": openai,
            "schema": schema,
            "telemetry": telemetry,
        }
    )


_before = dict(sys.modules)
_install_stubs()
import main  # noqa: E402  (the real module, after the stubs)

# Take the stand-ins, and every module that loaded on top of them, out again
# so the other test files get the real ones.
sys.modules.clear()
sys.modules.update(_before)

TEST_KEY = "stand-in-key-2679"
DETAIL = "limited data without API key"
_MISSING = object()

# Shapes of the real values the four callers hand to _key_gated_data.
IGNORED = {
    "deadbeefcafe0001": {"rule_id": "r1", "path": "a.py", "reason": "safe"},
    "deadbeefcafe0002": {"rule_id": "r2", "path": "b.py", "reason": "false positive"},
}
REPO_ROWS = [
    {"repo_path": "/srv/scans/private-repo", "last_success_ago_sec": 12.0, "last_status": "COMPLETED"},
    {"repo_path": "/srv/scans/other-repo", "last_success_ago_sec": None, "last_status": "FAILED"},
]
EVENT_ROWS = [
    {
        "event_id": 2,
        "scan_id": "scan-1",
        "event_type": "INFO",
        "component": "orchestrator",
        "message": "scanning /srv/scans/private-repo",
        "stack_trace": None,
        "timestamp": 1700000002.0,
    }
]
ACTIVE_ROWS = [
    {
        "scan_id": "scan-1",
        "repo_path": "/srv/scans/private-repo",
        "tool": "semgrep",
        "elapsed_sec": 3.5,
        "progress_step": 1,
        "progress_total": 4,
        "current_scanner": "semgrep",
    }
]
SECRET = "/srv/scans/private-repo"


@contextmanager
def _scan_key(value=_MISSING):
    """Set SCAN_API_KEY for one test and put the environment back."""
    old = os.environ.get("SCAN_API_KEY", _MISSING)
    if value is _MISSING:
        os.environ.pop("SCAN_API_KEY", None)
    else:
        os.environ["SCAN_API_KEY"] = value
    try:
        yield
    finally:
        if old is _MISSING:
            os.environ.pop("SCAN_API_KEY", None)
        else:
            os.environ["SCAN_API_KEY"] = old


def test_full_data_when_no_key_is_configured():
    with _scan_key():
        got = main._key_gated_data(None, REPO_ROWS, "total_repos")
    assert got is REPO_ROWS
    assert got[0]["repo_path"] == SECRET


def test_full_data_when_key_is_configured_and_header_matches():
    with _scan_key(TEST_KEY):
        got = main._key_gated_data(TEST_KEY, EVENT_ROWS, "total_events")
    assert got is EVENT_ROWS
    assert SECRET in json.dumps(got)


def test_totals_only_when_key_is_configured_and_header_is_missing():
    with _scan_key(TEST_KEY):
        got = main._key_gated_data(None, EVENT_ROWS, "total_events")
    assert got == {"total_events": 1, "detail": DETAIL}
    assert SECRET not in json.dumps(got)


def test_totals_only_when_header_is_wrong_or_empty():
    # Broken credential input: wrong key, empty header and a prefix of the key.
    with _scan_key(TEST_KEY):
        for broken in ("wrong-key", "", TEST_KEY[:-1]):
            got = main._key_gated_data(broken, ACTIVE_ROWS, "total_active_scans")
            assert got == {"total_active_scans": 1, "detail": DETAIL}, broken
            assert SECRET not in json.dumps(got), broken


def test_empty_input_counts_as_zero():
    with _scan_key(TEST_KEY):
        assert main._key_gated_data(None, [], "total_events") == {"total_events": 0, "detail": DETAIL}
        assert main._key_gated_data(None, {}, "total_ignored") == {"total_ignored": 0, "detail": DETAIL}


def test_missing_key_config_returns_full_data_even_with_a_stray_header():
    # The first branch is about the server config, not about the header.
    with _scan_key():
        got = main._key_gated_data("stale-header", IGNORED, "total_ignored")
    assert got is IGNORED


def test_each_caller_shaped_value_is_counted():
    cases = [
        (IGNORED, "total_ignored", 2),
        (REPO_ROWS, "total_repos", 2),
        (EVENT_ROWS, "total_events", 1),
        (ACTIVE_ROWS, "total_active_scans", 1),
    ]
    with _scan_key(TEST_KEY):
        for data, field, count in cases:
            got = main._key_gated_data(None, data, field)
            assert got == {field: count, "detail": DETAIL}, field


def test_totals_only_response_has_no_underlying_data():
    with _scan_key(TEST_KEY):
        got = main._key_gated_data(None, IGNORED, "total_ignored")
    assert set(got) == {"total_ignored", "detail"}
    assert "deadbeefcafe0001" not in json.dumps(got)
    assert "a.py" not in json.dumps(got)


def _write_ignore_file(repo: Path, text: str) -> None:
    (repo / ".vulnhunter-ignore.json").write_text(text, encoding="utf-8")


def test_ignored_endpoint_with_a_real_ignore_file_in_both_modes():
    with tempfile.TemporaryDirectory() as tmp:
        repo = Path(tmp)
        _write_ignore_file(repo, json.dumps(IGNORED))
        with _scan_key():
            full = asyncio.run(main.list_ignored(repo_path=str(repo), x_api_key=None))
        with _scan_key(TEST_KEY):
            limited = asyncio.run(main.list_ignored(repo_path=str(repo), x_api_key=None))
    assert full == IGNORED
    assert limited == {"total_ignored": 2, "detail": DETAIL}


def test_corrupt_ignore_file_does_not_crash_totals_mode():
    # load_ignored() returns whatever valid JSON the file holds, so a file
    # containing "null" hands _key_gated_data None. That raised TypeError in
    # the totals-only branch (len(None)); a count of 0 is the safe answer.
    with tempfile.TemporaryDirectory() as tmp:
        repo = Path(tmp)
        _write_ignore_file(repo, "null")
        with _scan_key(TEST_KEY):
            got = asyncio.run(main.list_ignored(repo_path=str(repo), x_api_key=None))
    assert got == {"total_ignored": 0, "detail": DETAIL}


if __name__ == "__main__":
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            fn()
            print("PASS", name)
    print("test_key_gated_data: all checks passed")
