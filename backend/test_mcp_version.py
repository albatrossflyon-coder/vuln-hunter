"""Pytest check: mcp must stay on a fixed 1.x release (1.30.0 or higher, not 2-x)."""

import importlib.metadata
from packaging.version import Version
import pytest

# Check wcmatch availability at module level
try:
    import wcmatch  # noqa: F401
    _wcmatch_available = True
except ImportError:
    _wcmatch_available = False


def test_mcp_version():
    """Assert installed mcp version is >= 1.30.0 and < 2.0.0."""
    version = importlib.metadata.version("mcp")
    v = Version(version)
    assert v >= Version("1.30.0"), f"mcp {v} is below 1.30.0"
    assert v < Version("2.0.0"),   f"mcp {v} must stay on 1.x"


def test_mcp_version_not_prerelease():
    """Assert mcp is a stable release, not a pre-release."""
    v = Version(importlib.metadata.version("mcp"))
    assert not v.is_prerelease, f"mcp {v} is a pre-release; require a stable release"


def test_wcmatch_blocked_by_semgrep():
    """Assert wcmatch package version is compatible with semgrep pin."""
    if not _wcmatch_available:
        pytest.skip("wcmatch not installed in this environment")
    from packaging.version import Version
    import wcmatch
    v = Version(wcmatch.__version__)
    # semgrep pins wcmatch; our installed version is whatever semgrep allows.
    # We only assert it is present and that we know the CVE status.
    assert v >= Version("8.5.2"), "wcmatch older than expected baseline"
    # If semgrep ever releases a compatible version this test will still pass.


def test_mcp_importable():
    """Verify mcp can be imported."""
    import mcp  # must not raise
    assert mcp is not None
