"""Tests for backend.package_real - judge_name function."""
import pytest
from datetime import datetime, timedelta, timezone
from backend.package_real import judge_name


def _now():
    """Return a fixed current datetime for testing."""
    return datetime(2024, 1, 15, 12, 0, 0, tzinfo=timezone.utc)


@pytest.fixture
def fetch():
    """Mock fetch function that returns predefined JSON data."""
    def _fetch(url):
        import urllib.parse
        parsed = urllib.parse.urlparse(url)
        netloc = parsed.netloc
        path = parsed.path.strip("/")
        if netloc == "pypi.org":
            parts = path.split("/")
            if len(parts) >= 2 and parts[0] == "pypi":
                pkg_name = parts[1]
            else:
                pkg_name = ""
        elif "registry.npmjs.org" in netloc:
            pkg_name = path if path else ""
        else:
            pkg_name = ""
        
        if pkg_name == "valid-pkg":
            return {
                "info": {"name": pkg_name, "version": "1.0.0"},
                "releases": {
                    "1.0.0": [
                        {"upload_time_iso_8601": "2023-12-30T10:00:00Z"}
                    ]
                },
            }
        elif pkg_name == "future-pkg":
            return {
                "info": {"name": pkg_name, "version": "1.0.0"},
                "releases": {
                    "1.0.0": [
                        {"upload_time_iso_8601": "2024-01-30T10:00:00Z"}
                    ]
                },
            }
        elif pkg_name == "no-releases-pkg":
            return {
                "info": {"name": pkg_name, "version": "1.0.0"},
                "releases": {},
            }
        elif pkg_name == "multi-release-pkg":
            return {
                "info": {"name": pkg_name, "version": "2.0.0"},
                "releases": {
                    "1.0.0": [
                        {"upload_time_iso_8601": "2023-11-15T10:00:00Z"}
                    ],
                    "2.0.0": [
                        {"upload_time_iso_8601": "2023-12-30T10:00:00Z"}
                    ],
                },
            }
        elif pkg_name == "npm-valid-pkg":
            return {"time": {"created": "2023-12-30T10:00:00Z"}}
        elif pkg_name == "npm-future-pkg":
            return {"time": {"created": "2024-01-30T10:00:00Z"}}
        elif pkg_name == "npm-no-time-pkg":
            return {}
        else:
            return {}
    return _fetch


# PyPI: new package (within 30 days)
def test_pypi_new_within_30_days(fetch):
    result = judge_name("pypi", "valid-pkg", fetch, _now())
    assert result == "new"


# PyPI: future-dated package
def test_pypi_future_dated(fetch):
    result = judge_name("pypi", "future-pkg", fetch, _now())
    assert result == "unknown"


# PyPI: package with no releases
def test_pypi_no_releases(fetch):
    result = judge_name("pypi", "no-releases-pkg", fetch, _now())
    assert result == "unknown"


# PyPI: package with multiple releases (earliest selected)
def test_pypi_multi_release(fetch):
    result = judge_name("pypi", "multi-release-pkg", fetch, _now())
    assert result == "ok"


# npm: valid package (within 30 days)
def test_npm_new_within_30_days(fetch):
    result = judge_name("npm", "npm-valid-pkg", fetch, _now())
    assert result == "new"


# npm: future-dated package
def test_npm_future_dated(fetch):
    result = judge_name("npm", "npm-future-pkg", fetch, _now())
    assert result == "unknown"


# npm: package with no time info
def test_npm_no_time(fetch):
    result = judge_name("npm", "npm-no-time-pkg", fetch, _now())
    assert result == "unknown"


# judge_name returns "unknown" for exception cases
def test_judge_name_exception(fetch):
    result = judge_name("pypi", "nonexistent-pkg-xyz", fetch, _now())
    assert result == "unknown"
