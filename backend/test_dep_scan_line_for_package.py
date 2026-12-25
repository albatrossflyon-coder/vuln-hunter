"""Regression test for dep_scan._line_for_package.

A package name must end at a PEP 508 delimiter, so searching for "requests"
must not match "requests-oauthlib==1.3.1".
"""

from pathlib import Path

import pytest

from dep_scan import _line_for_package


def test_requests_does_not_match_requests_oauthlib(tmp_path: Path) -> None:
    req_file = tmp_path / "requirements.txt"
    req_file.write_text("requests-oauthlib==1.3.1\nrequests==2.28.0\n", encoding="utf-8")
    assert _line_for_package(req_file, "requests") == 2


@pytest.mark.parametrize(
    "line",
    [
        "requests==2.28.0",
        "requests>=2.0",
        "requests[security]==2.28.0",
        "requests; python_version >= '3.8'",
        "requests == 2.28.0",
        "requests",
    ],
)
def test_requests_matches_its_own_requirement_line(tmp_path: Path, line: str) -> None:
    req_file = tmp_path / "requirements.txt"
    req_file.write_text(line + "\n", encoding="utf-8")
    assert _line_for_package(req_file, "requests") == 1
