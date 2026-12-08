"""Telemetry must never break a scan.

If langfuse's configured endpoint is unreachable -- e.g. a stale
LANGFUSE_BASE_URL inherited from another app on the same machine -- the triage
layer must run untraced rather than crash the whole scan (regression: a full
scan died on `requests.exceptions.ConnectionError` to localhost:3000, 2026-09-07).
"""
import contextlib

import pytest
import triage

pytestmark = pytest.mark.skipif(
    not triage._HAS_LANGFUSE,
    reason="langfuse not installed in this env",
)


def _boom_client():
    class C:
        def start_as_current_observation(self, **_kw):
            raise ConnectionError("simulated: langfuse endpoint refused")
    return C()


def _flush_boom_client():
    """Span creation succeeds; the flush on span close raises -- this happens
    well after the LLM call already returned, so the scan result must stand."""
    class C:
        def start_as_current_observation(self, **_kw):
            @contextlib.contextmanager
            def cm():
                try:
                    yield "generation-obj"
                finally:
                    raise ConnectionError("simulated: langfuse flush refused")
            return cm()
    return C()


def test_triage_fails_open_when_langfuse_unreachable():
    orig = triage.get_client
    try:
        triage.get_client = _boom_client
        with triage._triage_observation(name="test", model="x", input=[]) as gen:
            assert gen is None, f"expected None when langfuse is down, got {gen!r}"
        # a None generation must not blow up the completion-mapping helper either
        triage._update_generation_from_completion(None, object(), model="x")
    finally:
        triage.get_client = orig


def test_triage_swallows_failed_span_flush():
    orig = triage.get_client
    try:
        triage.get_client = _flush_boom_client
        with triage._triage_observation(name="test", model="x", input=[]) as gen:
            assert gen == "generation-obj", f"expected a live span, got {gen!r}"
    finally:
        triage.get_client = orig
