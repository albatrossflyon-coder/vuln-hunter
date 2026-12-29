"""Tests for _send() in backend/telemetry.py (card 2216).

_send() is the inner function _push_remote() hands to a daemon thread. It
decides the request target, the headers, and whether anything is sent at all.
These tests drive the real _push_remote() with a synchronous thread stand-in
and a recording requests.post stand-in: no network, no key, no live folder.

The payloads below are the shapes the real callers send: start_scan,
report_progress and complete_scan in telemetry.py.

Run: python -m pytest -q backend/test_telemetry_send.py
"""

import json
import sys
import types
from pathlib import Path

import pytest

HERE = Path(__file__).parent.resolve()
sys.path.insert(0, str(HERE))

# psutil/requests are not installed on every box. Stub only what telemetry.py
# imports at module load, before importing it.
# Save originals so later test files that import the real modules are unaffected.
_saved_psutil = sys.modules.get("psutil")
_saved_requests = sys.modules.get("requests")

if "psutil" not in sys.modules:
    _psutil = types.ModuleType("psutil")
    _psutil.process_iter = lambda *a, **k: []
    _psutil.NoSuchProcess = type("NoSuchProcess", (Exception,), {})
    _psutil.AccessDenied = type("AccessDenied", (Exception,), {})
    sys.modules["psutil"] = _psutil

_requests = types.ModuleType("requests")
_requests.post = lambda *a, **k: None
sys.modules.setdefault("requests", _requests)

import telemetry  # noqa: E402

# Restore stubbed modules immediately so later test files that collect
# import the real modules instead of these stand-ins.
if _saved_psutil is None:
    sys.modules.pop("psutil", None)
else:
    sys.modules["psutil"] = _saved_psutil
if _saved_requests is None:
    sys.modules.pop("requests", None)
else:
    sys.modules["requests"] = _saved_requests


class _SyncThread:
    """Thread stand-in: _send runs on start() so assertions are deterministic."""

    def __init__(self, target=None, daemon=None, **kwargs):
        self.target = target
        self.daemon = daemon

    def start(self):
        self.target()


class _PostRecorder:
    def __init__(self):
        self.calls = []
        self.error = None

    def __call__(self, url, **kwargs):
        self.calls.append((url, kwargs))
        if self.error is not None:
            raise self.error
        return types.SimpleNamespace(status_code=200)


@pytest.fixture
def post(monkeypatch):
    recorder = _PostRecorder()
    monkeypatch.setattr(telemetry.threading, "Thread", _SyncThread)
    monkeypatch.setattr(telemetry.requests, "post", recorder)
    monkeypatch.delenv("TELEMETRY_REMOTE_URL", raising=False)
    monkeypatch.delenv("SCAN_API_KEY", raising=False)
    return recorder


# The exact payload shapes the three real callers build.
START_PAYLOAD = {"kind": "scan_start", "scan_id": "scan-abc123", "repo_path": "/tmp/example-repo", "tool": "semgrep"}
PROGRESS_PAYLOAD = {"kind": "scan_progress", "scan_id": "scan-abc123", "step": 2, "total": 4, "scanner": "gitleaks"}
END_PAYLOAD = {"kind": "scan_end", "scan_id": "scan-abc123", "status": "COMPLETED", "error_reason": None}


def test_normal_case_posts_the_real_event_to_the_ingest_endpoint(post, monkeypatch):
    monkeypatch.setenv("TELEMETRY_REMOTE_URL", "https://ops.example.test")
    monkeypatch.setenv("SCAN_API_KEY", "key-123")

    telemetry._push_remote(START_PAYLOAD)

    assert len(post.calls) == 1
    url, kwargs = post.calls[0]
    assert url == "https://ops.example.test/telemetry/ingest"
    assert json.loads(kwargs["data"]) == START_PAYLOAD
    assert kwargs["headers"] == {"Content-Type": "application/json", "X-API-Key": "key-123"}
    assert kwargs["timeout"] == 5


def test_missing_remote_url_sends_nothing(post):
    telemetry._push_remote(START_PAYLOAD)

    assert post.calls == []


def test_empty_remote_url_sends_nothing(post, monkeypatch):
    monkeypatch.setenv("TELEMETRY_REMOTE_URL", "")

    telemetry._push_remote(START_PAYLOAD)

    assert post.calls == []


@pytest.mark.parametrize("url", ["http://ops.example.test", "file:///etc/passwd", "ftp://ops.example.test"])
def test_non_https_remote_url_sends_nothing(post, monkeypatch, url):
    monkeypatch.setenv("TELEMETRY_REMOTE_URL", url)

    telemetry._push_remote(START_PAYLOAD)

    assert post.calls == []


def test_missing_api_key_still_posts_without_the_header(post, monkeypatch):
    monkeypatch.setenv("TELEMETRY_REMOTE_URL", "https://ops.example.test")

    telemetry._push_remote(PROGRESS_PAYLOAD)

    assert len(post.calls) == 1
    assert post.calls[0][1]["headers"] == {"Content-Type": "application/json"}


def test_empty_api_key_still_posts_without_the_header(post, monkeypatch):
    monkeypatch.setenv("TELEMETRY_REMOTE_URL", "https://ops.example.test")
    monkeypatch.setenv("SCAN_API_KEY", "")

    telemetry._push_remote(END_PAYLOAD)

    assert len(post.calls) == 1
    assert "X-API-Key" not in post.calls[0][1]["headers"]


def test_trailing_slash_is_not_doubled(post, monkeypatch):
    monkeypatch.setenv("TELEMETRY_REMOTE_URL", "https://ops.example.test/")

    telemetry._push_remote(END_PAYLOAD)

    assert post.calls[0][0] == "https://ops.example.test/telemetry/ingest"


def test_base_path_is_kept(post, monkeypatch):
    monkeypatch.setenv("TELEMETRY_REMOTE_URL", "https://ops.example.test/api/")

    telemetry._push_remote(START_PAYLOAD)

    assert post.calls[0][0] == "https://ops.example.test/api/telemetry/ingest"


def test_remote_url_without_host_is_not_used(post, monkeypatch):
    monkeypatch.setenv("TELEMETRY_REMOTE_URL", "https://")

    telemetry._push_remote(START_PAYLOAD)

    assert post.calls == []


def test_query_string_does_not_swallow_the_endpoint_path(post, monkeypatch):
    monkeypatch.setenv("TELEMETRY_REMOTE_URL", "https://ops.example.test?token=abc")

    telemetry._push_remote(START_PAYLOAD)

    assert len(post.calls) == 1
    assert post.calls[0][0] == "https://ops.example.test/telemetry/ingest"


def test_failed_post_is_swallowed_and_never_raises(post, monkeypatch):
    monkeypatch.setenv("TELEMETRY_REMOTE_URL", "https://ops.example.test")
    post.error = ConnectionError("host is asleep")

    telemetry._push_remote(START_PAYLOAD)

    assert len(post.calls) == 1

def test_three_slashes_without_host_is_rejected(post, monkeypatch):
    """https:///example has no netloc - startswith would allow it, urlsplit correctly rejects it."""
    monkeypatch.setenv("TELEMETRY_REMOTE_URL", "https:///example")

    telemetry._push_remote(START_PAYLOAD)

    assert post.calls == []
