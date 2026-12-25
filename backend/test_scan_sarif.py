"""Tests for the POST /scan/sarif endpoint in backend/main.py.

main.py builds the FastAPI app at import time and imports runtime packages
(fastapi, pydantic, strawberry, dotenv) that are not needed to test one
endpoint. This file therefore loads the real main.py with importlib while
standing in only those external framework modules. Everything under test is
real: _resolve_repo_dir, _finalize, ignore_store.filter_ignored, to_sarif and
the route decorator that registers /scan/sarif with its dependencies.

The source is imported normally: main.py's logic is not re-implemented here.
"""

import asyncio
import importlib.util
import json
import sys
import types
from pathlib import Path

import pytest

BACKEND_DIR = Path(__file__).resolve().parent
MAIN_PY = BACKEND_DIR / "main.py"
_MISSING = object()


class FakeHTTPException(Exception):
    """Stand-in for fastapi.HTTPException: only the fields main.py uses."""

    def __init__(self, status_code, detail=None, headers=None):
        super().__init__(detail)
        self.status_code = status_code
        self.detail = detail
        self.headers = headers


class FakeJSONResponse:
    """Stand-in for fastapi.responses.JSONResponse, including its json check."""

    def __init__(self, content=None, status_code=200):
        json.dumps(content)  # the real response serialises, so fail the same way
        self.content = content
        self.status_code = status_code


class FakeBaseModel:
    """Stand-in for pydantic.BaseModel: main.py only declares and constructs it."""

    def __init__(self, **data):
        for name, value in data.items():
            setattr(self, name, value)


class FakeRequest:
    """Stand-in for fastapi.Request: headers and client are all that is read."""

    def __init__(self, headers=None, client=None):
        self.headers = headers or {}
        self.client = client


class FakeFastAPI:
    """Records what main.py registers instead of building a real ASGI app."""

    def __init__(self, *args, **kwargs):
        self.title = kwargs.get("title")
        self.version = kwargs.get("version")
        self.middleware = []
        self.routers = []
        self.routes = []

    def add_middleware(self, middleware, **kwargs):
        self.middleware.append((middleware, kwargs))

    def include_router(self, router, **kwargs):
        self.routers.append((router, kwargs))

    def _record(self, method, path, **kwargs):
        def decorator(endpoint):
            self.routes.append(
                {
                    "method": method,
                    "path": path,
                    "endpoint": endpoint,
                    "dependencies": list(kwargs.get("dependencies") or []),
                    "response_model": kwargs.get("response_model"),
                }
            )
            return endpoint

        return decorator

    def post(self, path, **kwargs):
        return self._record("POST", path, **kwargs)

    def get(self, path, **kwargs):
        return self._record("GET", path, **kwargs)

    def delete(self, path, **kwargs):
        return self._record("DELETE", path, **kwargs)


class FakeGraphQLRouter:
    def __init__(self, schema, **kwargs):
        self.schema = schema
        self.kwargs = kwargs


class FakeCORSMiddleware:
    def __init__(self, app, **kwargs):
        self.app = app
        self.kwargs = kwargs


def _module(name, **attrs):
    module = types.ModuleType(name)
    module.__dict__.update(attrs)
    return module


def _depends(dependency=None, **kwargs):
    """fastapi.Depends: return the dependency itself so routes can be checked."""
    return dependency


def _header(default=None, **kwargs):
    return default


def _stub_modules():
    """External framework modules plus the heavy internal collaborators.

    ignore_store and sarif are deliberately not stubbed: _finalize calls the
    real ignore_store.filter_ignored and the endpoint returns real SARIF.
    """
    fastapi = _module(
        "fastapi",
        Depends=_depends,
        FastAPI=FakeFastAPI,
        Header=_header,
        HTTPException=FakeHTTPException,
        Request=FakeRequest,
    )
    fastapi.__path__ = []
    fastapi_middleware = _module("fastapi.middleware")
    fastapi_middleware.__path__ = []
    fastapi_cors = _module("fastapi.middleware.cors", CORSMiddleware=FakeCORSMiddleware)
    fastapi_responses = _module("fastapi.responses", JSONResponse=FakeJSONResponse)

    pydantic = _module("pydantic", BaseModel=FakeBaseModel)

    strawberry = _module("strawberry")
    strawberry.__path__ = []
    strawberry_fastapi = _module("strawberry.fastapi", GraphQLRouter=FakeGraphQLRouter)

    dotenv = _module("dotenv", load_dotenv=lambda *args, **kwargs: None)

    all_scanners = _module(
        "all_scanners",
        run_full_scan=lambda repo_path: [],
        run_diff_scan=lambda *args, **kwargs: [],
        diff_scanners_invoked=lambda *args, **kwargs: [],
        FULL_SCAN_SCANNERS=[],
    )
    telemetry = _module("telemetry")
    schema = _module("schema", schema=object())
    scanner = _module("scanner", get_changed_files=lambda *args, **kwargs: [])

    return {
        "fastapi": fastapi,
        "fastapi.middleware": fastapi_middleware,
        "fastapi.middleware.cors": fastapi_cors,
        "fastapi.responses": fastapi_responses,
        "pydantic": pydantic,
        "strawberry": strawberry,
        "strawberry.fastapi": strawberry_fastapi,
        "dotenv": dotenv,
        "all_scanners": all_scanners,
        "telemetry": telemetry,
        "schema": schema,
        "scanner": scanner,
    }


def _load_main():
    """Import the real backend/main.py once the framework stand-ins exist."""
    backend = str(BACKEND_DIR)
    added_path = backend not in sys.path
    if added_path:
        sys.path.insert(0, backend)
    stubs = _stub_modules()
    saved = {name: sys.modules.get(name, _MISSING) for name in stubs}
    sys.modules.update(stubs)
    try:
        spec = importlib.util.spec_from_file_location("main_under_test", MAIN_PY)
        module = importlib.util.module_from_spec(spec)
        sys.modules["main_under_test"] = module
        spec.loader.exec_module(module)
    finally:
        for name, previous in saved.items():
            if previous is _MISSING:
                sys.modules.pop(name, None)
            else:
                sys.modules[name] = previous
        sys.modules.pop("main_under_test", None)
        if added_path:
            try:
                sys.path.remove(backend)
            except ValueError:
                pass
    return module, stubs


@pytest.fixture()
def main():
    """The real main.py loaded without the runtime framework packages."""
    module, _ = _load_main()
    return module


@pytest.fixture()
def scanners(main):
    """The all_scanners stand-in main.py imported; tests set its behaviour."""
    return main.all_scanners


def _finding(**overrides):
    finding = {
        "rule_id": "python.lang.security.audit.eval",
        "message": "Use of eval",
        "path": "app/views.py",
        "start_line": 12,
        "end_line": 14,
        "severity": "ERROR",
        "exploitability": "high",
        "explanation": "User input reaches eval",
        "suggested_fix": "Use ast.literal_eval",
        "cwe": "CWE-95",
        "owasp": "A03:2021",
        "matched_code": "eval(user_input)",
    }
    finding.update(overrides)
    return finding


def _scan(main, scanners, repo_path, *, findings=(), error=None):
    calls = []

    def run_full_scan(path):
        calls.append(path)
        if error is not None:
            raise error
        return list(findings)

    scanners.run_full_scan = run_full_scan
    request = main.ScanRequest(repo_path=str(repo_path))
    return asyncio.run(main.scan_sarif(request)), calls


def test_scan_sarif_route_is_registered_with_both_dependencies(main):
    routes = [route for route in main.app.routes if route["path"] == "/scan/sarif"]

    assert len(routes) == 1
    route = routes[0]
    assert route["method"] == "POST"
    assert route["endpoint"] is main.scan_sarif
    assert route["dependencies"] == [main.require_scan_key, main.require_scan_rate_limit]


def test_scan_key_dependency_gates_the_endpoint(main, monkeypatch):
    monkeypatch.setenv("SCAN_API_KEY", "expected-key")

    with pytest.raises(main.HTTPException) as missing:
        main.require_scan_key(None)
    assert missing.value.status_code == 401

    with pytest.raises(main.HTTPException) as wrong:
        main.require_scan_key("wrong-key")
    assert wrong.value.status_code == 401

    assert main.require_scan_key("expected-key") is None


def test_scan_rate_limit_dependency_returns_429_when_exhausted(main, monkeypatch):
    monkeypatch.setenv("SCAN_RATE_LIMIT_PER_HOUR", "1")
    main._scan_limiter._hits.clear()
    request = FakeRequest(headers={}, client=None)

    main.require_scan_rate_limit(request, None)
    with pytest.raises(main.HTTPException) as excinfo:
        main.require_scan_rate_limit(request, None)

    assert excinfo.value.status_code == 429
    assert "Retry-After" in excinfo.value.headers


def test_normal_case_returns_a_real_sarif_document(main, scanners, tmp_path):
    response, calls = _scan(main, scanners, tmp_path, findings=[_finding()])

    assert isinstance(response, FakeJSONResponse)
    assert response.status_code == 200
    document = response.content
    assert document["version"] == "2.1.0"
    results = document["runs"][0]["results"]
    assert len(results) == 1
    assert results[0]["ruleId"] == "python.lang.security.audit.eval"
    assert results[0]["level"] == "error"  # exploitability "high"
    location = results[0]["locations"][0]["physicalLocation"]
    assert location["artifactLocation"]["uri"] == "app/views.py"
    assert location["region"] == {"startLine": 12, "endLine": 14}
    assert calls == [str(tmp_path.resolve())]


def test_empty_findings_give_an_empty_sarif_result(main, scanners, tmp_path):
    response, _ = _scan(main, scanners, tmp_path, findings=[])

    assert response.status_code == 200
    assert response.content["runs"][0]["results"] == []


def test_missing_repo_path_is_rejected_with_400(main, scanners, tmp_path):
    missing = tmp_path / "no-such-repo"

    with pytest.raises(main.HTTPException) as excinfo:
        _scan(main, scanners, missing)

    assert excinfo.value.status_code == 400
    assert str(missing) in excinfo.value.detail


def test_repo_path_that_is_a_file_is_rejected_with_400(main, scanners, tmp_path):
    a_file = tmp_path / "not-a-dir.txt"
    a_file.write_text("x")

    with pytest.raises(main.HTTPException) as excinfo:
        _scan(main, scanners, a_file)

    assert excinfo.value.status_code == 400


def test_scanner_runtime_error_becomes_500(main, scanners, tmp_path):
    with pytest.raises(main.HTTPException) as excinfo:
        _scan(main, scanners, tmp_path, error=RuntimeError("semgrep crashed"))

    assert excinfo.value.status_code == 500
    assert excinfo.value.detail == "semgrep crashed"


def test_scanner_other_exception_propagates_unchanged(main, scanners, tmp_path):
    error = ValueError("unexpected scanner bug")

    with pytest.raises(ValueError) as excinfo:
        _scan(main, scanners, tmp_path, error=error)

    assert excinfo.value is error


def test_ignored_findings_are_dropped_by_the_real_finalize(main, scanners, tmp_path):
    ignored = _finding(rule_id="ignored.rule", path="ignored.py", matched_code="bad()")
    kept = _finding(rule_id="kept.rule", path="kept.py", matched_code="good()")
    fingerprint = main.ignore_store.fingerprint(ignored)
    main.ignore_store.add_ignore(str(tmp_path), fingerprint, rule_id=ignored["rule_id"], path=ignored["path"])
    assert (tmp_path / ".vulnhunter-ignore.json").is_file()

    response, _ = _scan(main, scanners, tmp_path, findings=[ignored, kept])

    result_ids = [result["ruleId"] for result in response.content["runs"][0]["results"]]
    assert result_ids == ["kept.rule"]
    # The real _finalize attached fingerprints, so the ignore store was read.
    kept_and_ignored = main._finalize(str(tmp_path), [_finding(rule_id="ignored.rule", path="ignored.py", matched_code="bad()"), kept])
    assert [finding["rule_id"] for finding in kept_and_ignored[0]] == ["kept.rule"]
    assert kept_and_ignored[1] == 1


def test_relative_repo_path_is_canonicalised_before_scanning(main, scanners, tmp_path):
    sub = tmp_path / "pkg"
    sub.mkdir()

    _, calls = _scan(main, scanners, sub / ".." / "pkg")

    assert calls == [str(sub.resolve())]
