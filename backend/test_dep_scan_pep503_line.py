"""Card 5879: _line_for_package must normalize PEP 503 name separators.

pip-audit canonicalizes package names (PEP 503: [-_.] -> -, lowercase), so
"scikit_learn" in requirements.txt is reported as "scikit-learn". The line
lookup must normalize both sides or it silently falls back to line 1.
"""

from pathlib import Path

import pytest

from dep_scan import _line_for_package

REQUIREMENTS = "\n".join(
    [
        "# deps",
        "flask==3.0.0",
        "scikit_learn==1.4.0",
        "zope.interface==6.0",
        "requests-oauthlib==1.3.1",
    ]
) + "\n"


def _write_req(tmp_path: Path, content: str) -> Path:
    req_file = tmp_path / "requirements.txt"
    req_file.write_text(content, encoding="utf-8")
    return req_file


def test_underscore_written_name_matches_hyphenated_needle(tmp_path: Path) -> None:
    req_file = _write_req(tmp_path, REQUIREMENTS)
    assert _line_for_package(req_file, "scikit-learn") == 3


def test_dotted_written_name_matches_hyphenated_needle(tmp_path: Path) -> None:
    req_file = _write_req(tmp_path, REQUIREMENTS)
    assert _line_for_package(req_file, "zope-interface") == 4


def test_underscore_needle_matches_dotted_written_name(tmp_path: Path) -> None:
    req_file = _write_req(tmp_path, REQUIREMENTS)
    assert _line_for_package(req_file, "zope_interface") == 4


def test_plain_name_still_matches(tmp_path: Path) -> None:
    req_file = _write_req(tmp_path, REQUIREMENTS)
    assert _line_for_package(req_file, "flask") == 2


def test_underscore_needle_still_matches_underscore_written(tmp_path: Path) -> None:
    req_file = _write_req(tmp_path, REQUIREMENTS)
    assert _line_for_package(req_file, "scikit_learn") == 3


@pytest.mark.parametrize(
    "line",
    ["requests-oauthlib==1.3.1", "requests_oauthlib==1.3.1"],
)
def test_requests_does_not_match_oauthlib_variant(tmp_path: Path, line: str) -> None:
    req_file = _write_req(tmp_path, line + "\n")
    # No "requests" line, so the fallback is line 1.
    assert _line_for_package(req_file, "requests") == 1


def test_requests_matches_its_own_line_among_oauthlib_variant(tmp_path: Path) -> None:
    req_file = _write_req(tmp_path, "requests-oauthlib==1.3.1\nrequests==2.28.0\n")
    assert _line_for_package(req_file, "requests") == 2


def test_unlisted_transitive_dep_falls_back_to_one(tmp_path: Path) -> None:
    req_file = _write_req(tmp_path, REQUIREMENTS)
    assert _line_for_package(req_file, "urllib3") == 1
