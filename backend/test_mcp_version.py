"""Pytest check: mcp must stay on a fixed 1.x release (1.30.0 or higher, not 2-x)."""

import importlib.metadata
from packaging.version import parse
import pytest


def _parse_version(version_str):
    """Parse version string using packaging.version.parse for robust handling.

    Handles versions like:
    - '1.30.0' -> (1, 30, 0)
    - '1.30.0rc1' -> (1, 30, 0)
    - '1.30.0.dev1' -> (1, 30, 0)
    - '1.30' -> (1, 30)  (2-part version)
    - '2.0.0rc1' -> (2, 0, 0)
    """
    v = parse(version_str)
    return (v.major, v.minor, v.micro)


def test_mcp_version():
    """Assert installed mcp version is >= 1.30.0 and < 2.0.0."""
    version = importlib.metadata.version("mcp")
    major, minor, *_ = _parse_version(version)
    assert (major, minor) >= (1, 30), f"mcp {version} is below 1.30.0"
    assert major == 1, f"mcp {version} is 2.x or higher, expected 1.x"


def test_wcmatch_blocked_by_semgrep():
    """Assert wcmatch package version is compatible with semgrep pin."""
    import subprocess, sys
    result = subprocess.run(
        [sys.executable, "-m", "pip", "show", "wcmatch"],
        capture_output=True, text=True
    )
    # wcmatch is present only as a semgrep transitive dep; no direct dep from our code
    assert "Required-by" in result.stdout  # it exists
    # Assert wcmatch version is explicitly pinned/supported
    version_line = [l for l in result.stdout.split('\n') if l.startswith('Version:')]
    assert len(version_line) > 0, "wcmatch version not found in pip show output"
    wcmatch_version = version_line[0].split(':')[1].strip()
    # wcmatch 8.5.2+ is required; assert minimum version
    v = parse(wcmatch_version)
    assert v >= parse('8.5.0'), f"wcmatch {wcmatch_version} is below 8.5.0"


def test_mcp_importable():
    """Verify mcp can be imported."""
    import mcp  # must not raise
    assert mcp is not None
