import asyncio
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

BACKEND_DIR = Path(__file__).resolve().parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from package_real import judge_name
from test_scan_sarif import _load_main

NOW = datetime(2024, 1, 15, 12, 0, 0, tzinfo=timezone.utc)


def response(status, payload):
    text = payload if isinstance(payload, str) else json.dumps(payload)
    return lambda url: (status, text)


def pypi(*stamps):
    return response(200, {
        "releases": {
            str(index): [{"upload_time_iso_8601": stamp}]
            for index, stamp in enumerate(stamps)
        }
    })


def npm(stamp):
    return response(200, {"time": {"created": stamp}})


@pytest.mark.parametrize("ecosystem", ["pypi", "npm"])
def test_missing(ecosystem):
    assert judge_name(ecosystem, "absent-package", response(404, {}), NOW) == "missing"


@pytest.mark.parametrize("ecosystem", ["pypi", "npm"])
def test_new(ecosystem):
    stamp = (NOW - timedelta(days=10)).isoformat()
    fetch = pypi(stamp) if ecosystem == "pypi" else npm(stamp)
    assert judge_name(ecosystem, "recent-package", fetch, NOW) == "new"


@pytest.mark.parametrize("ecosystem", ["pypi", "npm"])
def test_ok_at_thirty_days(ecosystem):
    stamp = (NOW - timedelta(days=30)).isoformat()
    fetch = pypi(stamp) if ecosystem == "pypi" else npm(stamp)
    assert judge_name(ecosystem, "old-package", fetch, NOW) == "ok"


@pytest.mark.parametrize("ecosystem", ["pypi", "npm"])
@pytest.mark.parametrize("fetch", [
    response(500, {}),
    response(200, "not JSON"),
    response(200, {}),
])
def test_unknown(ecosystem, fetch):
    assert judge_name(ecosystem, "uncertain-package", fetch, NOW) == "unknown"


def test_pypi_uses_earliest_timestamp_from_every_release():
    older = "2023-12-16T12:00:00Z"
    later_but_string_min = "2023-12-16T12:00:00.000001Z"
    assert judge_name("pypi", "mixed-precision", pypi(later_but_string_min, older), NOW) == "ok"


@pytest.mark.parametrize("ecosystem", ["pypi", "npm"])
def test_future_timestamp_is_unknown(ecosystem):
    stamp = (NOW + timedelta(days=1)).isoformat()
    fetch = pypi(stamp) if ecosystem == "pypi" else npm(stamp)
    assert judge_name(ecosystem, "future-package", fetch, NOW) == "unknown"


def test_scoped_npm_404_is_unknown_and_name_is_escaped():
    calls = []

    def fetch(url):
        calls.append(url)
        return 404, "{}"

    assert judge_name("npm", "@team/tool", fetch, NOW) == "unknown"
    assert calls == ["https://registry.npmjs.org/@team%2Ftool"]


@pytest.mark.parametrize("ecosystem", ["pypi", "npm"])
def test_fetch_exception_is_unknown(ecosystem):
    def fetch(url):
        raise OSError("registry unavailable")

    assert judge_name(ecosystem, "package", fetch, NOW) == "unknown"


def test_program_entrypoint_calls_judge_name_with_injected_fetch():
    main, _ = _load_main()
    calls = []

    def fetch(url):
        calls.append(url)
        return 404, "{}"

    main._package_fetch = fetch
    request = main.PackageCheckRequest(ecosystem="pypi", name="absent-package")
    assert asyncio.run(main.package_check(request)) == {"status": "missing"}
    assert calls == ["https://pypi.org/pypi/absent-package/json"]
