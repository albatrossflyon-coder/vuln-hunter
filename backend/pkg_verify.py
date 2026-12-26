"""Minimal program entrypoint that calls judge_name.

This wires the standalone judge_name helper into the program,
exposing a check() function that can be called from the program.
No network/state/deps, no existing file changed.
"""

from backend.package_real import judge_name
from datetime import datetime, timedelta, timezone


def _now():
    """Return current datetime."""
    return datetime.now(timezone.utc)


def check(ecosystem, name, fetch, now=None):
    """Check a package name and return its status.

    Args:
        ecosystem: "pypi" or "npm"
        name: package name
        fetch: function that takes a URL and returns parsed JSON response
        now: optional datetime for current time (defaults to now)
    
    Returns:
        "new", "ok", or "unknown"
    """
    if now is None:
        now = _now()
    return judge_name(ecosystem, name, fetch, now)
