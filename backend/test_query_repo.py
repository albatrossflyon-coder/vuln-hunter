"""Tests for schema.Query.query_repo -- the GraphQL repo lookup.

query_repo(name) reads telemetry.get_repo_staleness() (rows keyed by
repo_path) and returns a Repo for an exact path match, else None.

Run: python3 -m pytest backend/test_query_repo.py -q
"""
import dataclasses
import sys
import types
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

try:  # psutil is imported by telemetry, but query_repo never uses it
    import psutil  # noqa: F401
except ImportError:
    _psutil = types.ModuleType("psutil")
    _psutil.process_iter = lambda attrs=None: []
    _psutil.AccessDenied = type("AccessDenied", (Exception,), {})
    sys.modules["psutil"] = _psutil

try:  # strawberry is the GraphQL library; stand in only when it is absent
    import strawberry  # noqa: F401
except ImportError:
    _strawberry = types.ModuleType("strawberry")

    class _ID(str):
        pass

    _strawberry.ID = _ID
    _strawberry.type = dataclasses.dataclass
    _strawberry.field = lambda fn: fn
    _strawberry.Schema = lambda query: None
    sys.modules["strawberry"] = _strawberry

import schema
import telemetry


# Shaped like what get_repo_staleness() really returns.
STALENESS_ROWS = [
    {
        "repo_path": "/home/dev/projects/vuln-hunter",
        "last_success_ago_sec": 42.5,
        "last_status": "COMPLETED",
    },
    {
        "repo_path": "/home/dev/projects/other-app",
        "last_success_ago_sec": None,
        "last_status": "FAILED",
    },
]


def _query(monkeypatch, rows, name):
    monkeypatch.setattr(telemetry, "get_repo_staleness", lambda: rows)
    return schema.Query().query_repo(name)


def test_finds_repo_by_path(monkeypatch):
    repo = _query(monkeypatch, STALENESS_ROWS, "/home/dev/projects/other-app")
    assert repo is not None
    assert repo.id == "/home/dev/projects/other-app"
    assert repo.name == "/home/dev/projects/other-app"


def test_unknown_repo_returns_none(monkeypatch):
    assert _query(monkeypatch, STALENESS_ROWS, "/home/dev/projects/missing") is None


def test_empty_staleness_returns_none(monkeypatch):
    assert _query(monkeypatch, [], "/home/dev/projects/vuln-hunter") is None


def test_empty_name_returns_none(monkeypatch):
    assert _query(monkeypatch, STALENESS_ROWS, "") is None


def test_row_without_repo_path_is_skipped(monkeypatch):
    rows = [{"last_status": "RUNNING"}, *STALENESS_ROWS]
    repo = _query(monkeypatch, rows, "/home/dev/projects/vuln-hunter")
    assert repo is not None
    assert repo.name == "/home/dev/projects/vuln-hunter"


def test_non_dict_row_is_skipped(monkeypatch):
    rows = [None, *STALENESS_ROWS]
    repo = _query(monkeypatch, rows, "/home/dev/projects/vuln-hunter")
    assert repo is not None
    assert repo.name == "/home/dev/projects/vuln-hunter"


def test_none_staleness_returns_none(monkeypatch):
    assert _query(monkeypatch, None, "/home/dev/projects/vuln-hunter") is None
