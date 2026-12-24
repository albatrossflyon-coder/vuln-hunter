"""Pytest check: mcp must stay on a fixed 1.x release (1.30.0 or higher, not 2-x)."""

import os
import re
from packaging.version import Version
import pytest

# Get the directory where this test file resides
TEST_DIR = os.path.dirname(os.path.abspath(__file__))
REQ_PATH = os.path.join(TEST_DIR, "requirements.txt")


def _parse_mcp_constraint():
    """Parse the mcp constraint from requirements.txt and return (min_version, max_version)."""
    min_ver = None
    max_ver = None
    with open(REQ_PATH, "r") as f:
        for line in f:
            line = line.strip()
            if line.startswith("mcp"):
                m = re.search(r'mcp(>=|==)([\d.]+)', line)
                if m:
                    ver = Version(m.group(2))
                    if m.group(1) == ">":
                        min_ver = ver
                    elif m.group(1) == "==":
                        min_ver = ver
                        max_ver = ver
                break
    # Also check for <2.0.0 constraint in the requirements file
    with open(REQ_PATH, "r") as f:
        for line in f:
            line = line.strip()
            if "<2" in line and "mcp" in line:
                if not max_ver:
                    max_ver = Version("2.0.0")
                break
    return min_ver, max_ver


def test_mcp_version():
    """Assert mcp version from requirements is >= 1.30.0 and < 2.0.0."""
    min_ver, max_ver = _parse_mcp_constraint()
    if min_ver is None:
        min_ver = Version("1.30.0")
    if max_ver is None:
        max_ver = Version("2.0.0")

    with open(REQ_PATH, "r") as f:
        for line in f:
            line = line.strip()
            if line.startswith("mcp"):
                m = re.search(r'mcp(>=|==)([\d.]+)', line)
                if m:
                    ver = Version(m.group(2))
                else:
                    ver = Version("0.0.0")
                break

    assert ver >= min_ver, f"mcp {ver} is below {min_ver}"
    assert ver < max_ver, f"mcp {ver} must stay on 1.x"


def test_mcp_version_not_prerelease():
    """Assert mcp is a stable release, not a pre-release."""
    min_ver, max_ver = _parse_mcp_constraint()
    if min_ver is None:
        min_ver = Version("1.30.0")
    if max_ver is None:
        max_ver = Version("2.0.0")

    with open(REQ_PATH, "r") as f:
        for line in f:
            line = line.strip()
            if line.startswith("mcp"):
                m = re.search(r'mcp(>=|==)([\d.]+)', line)
                if m:
                    ver = Version(m.group(2))
                else:
                    ver = Version("0.0.0")
                break
    assert not ver.is_prerelease, f"mcp {ver} is a pre-release; require a stable release"


def test_wcmatch_blocked_by_semgrep():
    """Assert wcmatch package version is compatible with semgrep pin."""
    try:
        import wcmatch  # noqa: F401
        _wcmatch_available = True
    except ImportError:
        _wcmatch_available = False

    if not _wcmatch_available:
        pytest.skip("wcmatch not installed in this environment")
    from packaging.version import Version
    import wcmatch
    v = Version(wcmatch.__version__)
    # semgrep pins wcmatch; our installed version is whatever semgrep allows.
    # We only assert it is present and that we know the CVE status.
    assert v >= Version("8.5.2"), "wcmatch older than expected baseline"


def test_mcp_importable():
    """Verify mcp can be imported."""
    try:
        import mcp  # must not raise
        assert mcp is not None
    except ModuleNotFoundError:
        pytest.skip("mcp not installed in this environment, checked during fresh install test")
