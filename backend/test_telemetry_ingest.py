"""Tests for telemetry_ingest() in backend/main.py.

Card 2134: the handler has several branches and no test names it.

fastapi, pydantic, strawberry and other service dependencies are not installed
on every box, so this stubs only those third-party modules, imports the real
backend/main.py, and calls the real route function with events shaped like the
TelemetryIngestEvent model. The telemetry store is replaced by mocks, so no
database, network, service, or live folder is touched.

Run: python3 -m pytest backend/test_telemetry_ingest.py -q
"""

import asyncio
import sys
import types
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

HERE = Path(__file__).parent.resolve()
sys.path.insert(0, str(HERE))


class _HTTPException(Exception):
    def __init__(self, status_code=500, detail=None, headers=None):
        super().__init__(detail)
        self.status_code = status_code
        self.detail = detail
        self.headers = headers


class _FastAPI:
    def __init__(self, *args, **kwargs):
        pass

    def add_middleware(self, *args, **kwargs):
        pass

    def include_router(self, *args, **kwargs):
        pass

    def get(self, *args, **kwargs):
        return lambda fn: fn

    post = get
    delete = get


def _install_stubs():
    """Install stand-ins for modules this machine does not have."""
    fastapi = types.ModuleType("fastapi")
    fastapi.FastAPI = _FastAPI
    fastapi.Header = lambda default=None: default
    fastapi.Depends = lambda dep=None: dep
    fastapi.HTTPException = _HTTPException
    fastapi.Request = type("Request", (), {})

    middleware = types.ModuleType("fastapi.middleware")
    cors = types.ModuleType("fastapi.middleware.cors")
    cors.CORSMiddleware = type("CORSMiddleware", (), {})
    middleware.cors = cors

    responses = types.ModuleType("fastapi.responses")
    responses.JSONResponse = type("JSONResponse", (), {})

    pydantic = types.ModuleType("pydantic")
    pydantic.BaseModel = type("BaseModel", (), {})

    strawberry = types.ModuleType("strawberry")
    strawberry_fastapi = types.ModuleType("strawberry.fastapi")
    strawberry_fastapi.GraphQLRouter = type(
        "GraphQLRouter", (), {"__init__": lambda self, *a, **k: None}
    )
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
            "fastapi.middleware": middleware,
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
import main  # noqa: E402  (real handler, after the third-party stand-ins)


def _event(**overrides):
    """Build input with the same field names and defaults as the request model."""
    fields = {
        "kind": "scan_start",
        "scan_id": "scan-1",
        "repo_path": "/tmp/example-repo",
        "tool": "claude-code",
        "step": None,
        "total": None,
        "scanner": None,
        "status": None,
        "error_reason": None,
    }
    fields.update(overrides)
    return SimpleNamespace(**fields)


def _run(event):
    """Call the real handler with all telemetry writes replaced by mocks."""
    with patch.object(main.telemetry, "start_scan") as start_scan, \
         patch.object(main.telemetry, "report_progress") as report_progress, \
         patch.object(main.telemetry, "complete_scan") as complete_scan:
        result = asyncio.run(main.telemetry_ingest(event))
    return result, start_scan, report_progress, complete_scan


def test_telemetry_ingest_scan_start():
    result, start, progress, end = _run(
        _event(kind="scan_start", repo_path="/tmp/example-repo", tool="claude-code")
    )

    assert result == {"status": "ok"}
    start.assert_called_once_with(
        "/tmp/example-repo", "claude-code", scan_id="scan-1", _push=False
    )
    progress.assert_not_called()
    end.assert_not_called()


def test_telemetry_ingest_scan_start_missing_optionals_uses_defaults():
    result, start, progress, end = _run(
        _event(kind="scan_start", repo_path=None, tool=None)
    )

    assert result == {"status": "ok"}
    start.assert_called_once_with("", "unknown", scan_id="scan-1", _push=False)
    progress.assert_not_called()
    end.assert_not_called()


def test_telemetry_ingest_scan_progress():
    result, start, progress, end = _run(
        _event(kind="scan_progress", step=2, total=4, scanner="gitleaks")
    )

    assert result == {"status": "ok"}
    progress.assert_called_once_with("scan-1", 2, 4, "gitleaks", _push=False)
    start.assert_not_called()
    end.assert_not_called()


def test_telemetry_ingest_scan_progress_missing_values_uses_defaults():
    result, start, progress, end = _run(
        _event(kind="scan_progress", step=None, total=None, scanner=None)
    )

    assert result == {"status": "ok"}
    progress.assert_called_once_with("scan-1", 0, 0, "", _push=False)
    start.assert_not_called()
    end.assert_not_called()


def test_telemetry_ingest_scan_end():
    result, start, progress, end = _run(
        _event(kind="scan_end", status="FAILED", error_reason="boom")
    )

    assert result == {"status": "ok"}
    end.assert_called_once_with(
        "scan-1", status="FAILED", error_reason="boom", _push=False
    )
    start.assert_not_called()
    progress.assert_not_called()


def test_telemetry_ingest_scan_end_defaults_status():
    result, start, progress, end = _run(
        _event(kind="scan_end", status=None, error_reason=None)
    )

    assert result == {"status": "ok"}
    end.assert_called_once_with(
        "scan-1", status="COMPLETED", error_reason=None, _push=False
    )
    start.assert_not_called()
    progress.assert_not_called()


@pytest.mark.parametrize("kind", ["", "nope", None])
def test_telemetry_ingest_unknown_or_broken_kind(kind):
    with pytest.raises(_HTTPException) as exc:
        _run(_event(kind=kind))

    assert exc.value.status_code == 422
    assert exc.value.detail == f"unknown event kind: {kind}"
