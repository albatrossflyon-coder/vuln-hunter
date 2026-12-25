"""Unit tests for _SlidingWindowLimiter.record() in backend/main.py.

The only caller is require_scan_rate_limit() in backend/main.py. It passes
[f"ip:{client_ip}"] plus [f"key:{x_api_key}"] when a key is present, always
with a positive limit, and treats 0 as allowed and a positive result as the
Retry-After seconds.

Run: python -m pytest -q backend/test_sliding_window_limiter_record.py
"""

import sys
import threading
import time
import types
from pathlib import Path

import pytest

# fastapi, strawberry, pydantic, openai and friends are not installed on every
# box. Stub only those third-party modules and import the real backend/main.py.
def _install_stubs():
    fastapi = types.ModuleType("fastapi")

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

    fastapi.FastAPI = _FastAPI
    fastapi.Header = lambda default=None: default
    fastapi.Depends = lambda dep=None: dep
    fastapi.HTTPException = type("HTTPException", (), {"__init__": lambda self, *a, **k: None})
    fastapi.Request = type("Request", (), {})

    mw = types.ModuleType("fastapi.middleware")
    cors = types.ModuleType("fastapi.middleware.cors")
    cors.CORSMiddleware = type("CORSMiddleware", (), {"__init__": lambda self, *a, **k: None})
    mw.cors = cors

    responses = types.ModuleType("fastapi.responses")
    responses.JSONResponse = type("JSONResponse", (), {})

    pydantic = types.ModuleType("pydantic")
    pydantic.BaseModel = type("BaseModel", (), {})
    pydantic.Field = lambda *a, **k: None

    strawberry = types.ModuleType("strawberry")
    strawberry.type = lambda cls: cls
    strawberry.ID = lambda x: x
    strawberry.field = lambda f: f
    strawberry.Schema = lambda *a, **k: None
    strawberry.fastapi = types.ModuleType("strawberry.fastapi")
    strawberry.fastapi.GraphQLRouter = type(
        "GraphQLRouter", (), {"__init__": lambda self, *a, **k: None}
    )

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
    openai.types = types.ModuleType("openai.types")
    openai._models = types.ModuleType("openai._models")

    schema = types.ModuleType("schema")
    schema.schema = object()

    sys.modules.update(
        {
            "fastapi": fastapi,
            "fastapi.middleware": mw,
            "fastapi.middleware.cors": cors,
            "fastapi.responses": responses,
            "pydantic": pydantic,
            "pydantic.fields": types.ModuleType("pydantic.fields"),
            "strawberry": strawberry,
            "strawberry.fastapi": strawberry.fastapi,
            "psutil": psutil,
            "dotenv": dotenv,
            "requests": requests,
            "openai": openai,
            "schema": schema,
        }
    )


_install_stubs()

sys.path.insert(0, str(Path(__file__).parent))
import main  # noqa: E402

WINDOW = main._SCAN_RATE_WINDOW_SECONDS
IP = "ip:198.51.100.7"
KEY = "key:test-key"


@pytest.fixture
def clock(monkeypatch):
    """A settable stand-in for time.monotonic()."""
    now = [1000.0]
    monkeypatch.setattr(main.time, "monotonic", lambda: now[0])
    return now


def test_record_allows_and_charges_each_bucket(clock):
    limiter = main._SlidingWindowLimiter()

    assert limiter.record([IP, KEY], 2) == 0
    assert limiter._hits == {IP: [1000.0], KEY: [1000.0]}
    assert limiter.record([IP, KEY], 2) == 0

    # Both buckets are full: refuse, and record no third hit in either.
    assert limiter.record([IP, KEY], 2) == WINDOW
    assert limiter._hits == {IP: [1000.0, 1000.0], KEY: [1000.0, 1000.0]}


def test_record_empty_or_missing_input_is_allowed(clock):
    limiter = main._SlidingWindowLimiter()

    assert limiter.record([], 5) == 0
    assert limiter._hits == {}
    # No history for this bucket yet: the get() default must be enough.
    assert limiter.record([IP], 5) == 0


def test_record_zero_limit_is_disabled_instead_of_crashing(clock):
    limiter = main._SlidingWindowLimiter()

    # require_scan_rate_limit() treats 0 (or less) as disabled and never calls
    # record() with it, but record() itself must not index an empty hit list.
    assert limiter.record([IP], 0) == 0
    assert limiter._hits == {}


def test_record_returns_the_longest_retry_after(clock):
    limiter = main._SlidingWindowLimiter()

    assert limiter.record([IP], 1) == 0
    clock[0] = 1050.0
    assert limiter.record([KEY], 1) == 0
    clock[0] = 1100.0

    # IP has 100s left, KEY has 50s left: the caller must wait for KEY.
    assert limiter.record([IP, KEY], 1) == 3550
    assert limiter._hits[IP] == [1000.0]
    assert limiter._hits[KEY] == [1050.0]


def test_record_ignores_hits_older_than_the_window(clock):
    limiter = main._SlidingWindowLimiter()

    assert limiter.record([IP], 1) == 0
    clock[0] = 1000.0 + WINDOW + 0.5

    assert limiter.record([IP], 1) == 0
    assert limiter._hits[IP] == [1000.0 + WINDOW + 0.5]


def test_record_sweep_drops_fully_expired_buckets(clock):
    limiter = main._SlidingWindowLimiter()
    limiter._hits = {"ip:expired": [100.0], "ip:live": [200.0]}
    limiter._last_sweep = 0.0
    clock[0] = 3700.0  # cutoff is 100.0

    assert limiter.record([], 1) == 0
    assert set(limiter._hits) == {"ip:live"}


def test_record_refusal_does_not_charge_a_bucket_with_room(clock):
    limiter = main._SlidingWindowLimiter()

    assert limiter.record([IP], 1) == 0
    clock[0] = 1001.0
    assert limiter.record([IP, KEY], 1) == 3599

    # The refused request must not have used up KEY's allowance.
    clock[0] = 1002.0
    assert limiter.record([KEY], 1) == 0


def test_record_reads_the_clock_after_taking_the_lock(monkeypatch):
    """A request that waited for the lock must not use a stale timestamp.

    record() holds a lock because callers run in FastAPI's threadpool. If it
    reads the clock before waiting, two overlapping requests can be appended
    out of order (newer hit first), and Retry-After can exceed the window.
    """
    limiter = main._SlidingWindowLimiter()
    real_lock = limiter._lock
    lock_attempted = threading.Event()
    clock_read = threading.Event()
    released = threading.Event()
    worker = [None]

    class WatchedLock:
        def __enter__(self):
            lock_attempted.set()
            real_lock.acquire()
            return self

        def __exit__(self, *exc_info):
            real_lock.release()

    limiter._lock = WatchedLock()

    def fake_monotonic():
        if threading.current_thread() is worker[0]:
            clock_read.set()
            # Old code read this before waiting for the lock; new code reads
            # it only after acquiring it, when the other request is done.
            return 1010.0 if released.is_set() else 1000.0
        return 1010.0

    monkeypatch.setattr(main.time, "monotonic", fake_monotonic)

    result = {}

    def run():
        result["retry_after"] = limiter.record([IP], 1)

    worker[0] = threading.Thread(target=run, name="record-worker")
    real_lock.acquire()
    try:
        worker[0].start()
        for _ in range(1000):
            if clock_read.is_set() or lock_attempted.is_set():
                break
            time.sleep(0.001)
        # Another request filled this bucket at t=1005 just before the worker
        # got the lock. Its oldest hit is still inside the one-hour window.
        limiter._hits[IP] = [1005.0]
        released.set()
    finally:
        real_lock.release()

    worker[0].join(1)
    assert not worker[0].is_alive()
    assert 0 < result["retry_after"] <= WINDOW
