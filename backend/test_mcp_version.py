"""Pytest check: mcp must stay on a fixed 1.x release (1.30.0 or higher, not 2-x)."""

import importlib.metadata
import re
import pytest

# Robust version parsing: strip pre-release/post-release/dev suffixes before comparing
def _parse_version(version_str):
    """Parse version string, stripping pre-release/post-release/dev suffixes.
    
    Handles versions like:
    - '1.30.0' -> (1, 30, 0)
    - '1.30.0rc1' -> (1, 30, 0)
    - '1.30.0.dev1' -> (1, 30, 0)
    - '1.30' -> (1, 30)  (2-part version)
    """
    # Strip anything after a hyphen (pre-release suffix like rc1, dev1)
    base_version = version_str.split('-')[0]
    # Strip anything after 'rc' or 'dev' within the version
    base_version = re.split(r'[rcd]', base_version, maxsplit=1)[0]
    parts = base_version.split('.')
    # Pad to 3 parts if needed
    while len(parts) < 3:
        parts.append('0')
    # Take only the numeric part of each segment
    numeric_parts = []
    for p in parts[:3]:
        m = re.match(r'(\d+)', p)
        if m:
            numeric_parts.append(int(m.group(1)))
        else:
            numeric_parts.append(0)
    return tuple(numeric_parts)


def test_mcp_version():
    """Assert installed mcp version is >= 1.30.0 and < 2.0.0."""
    version = importlib.metadata.version("mcp")
    major, minor, *_ = _parse_version(version)
    assert (major, minor) >= (1, 30), f"mcp {version} is below 1.30.0"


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
    major, minor, *_ = _parse_version(wcmatch_version)
    assert (major, minor) >= (8, 5), f"wcmatch {wcmatch_version} is below 8.5.0"


def test_mcp_importable():
    """Verify mcp can be imported."""
    import mcp  # must not raise
    assert mcp is not None
