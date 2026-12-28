"""Tests for checkup._mask_value().

The function is the one place that masks every saved finding field, so these
tests use finding-shaped JSON and cover each branch that changes the answer.
"""

from __future__ import annotations

import importlib
import json
import os
import re
import sys
import types

import pytest

sys.path.insert(0, os.path.dirname(__file__))

SECRET = "ghp_" + "A1b2C3d4E5f6"


def _stand_in_mask_secrets(text: str) -> str:
    """The small part of report.mask_secrets these tests depend on."""
    text = re.sub(
        r"(?i)\b(api[_-]?key|secret|token|password|passwd|pwd)(\s*[:=]\s*)(\S{6,})",
        lambda match: f"{match.group(1)}{match.group(2)}****",
        text,
    )
    return text.replace(SECRET, "***")


def _stub(name: str, **attributes) -> None:
    module = types.ModuleType(name)
    for key, value in attributes.items():
        setattr(module, key, value)
    sys.modules[name] = module


def _load_checkup():
    try:
        return importlib.import_module("checkup")
    except (ImportError, SyntaxError):
        # _mask_value only needs mask_secrets. This sandbox has no third-party
        # packages, and report.py has a 3.12-only f-string while this is 3.11.
        _stub("all_scanners", FULL_SCAN_SCANNERS=[])
        _stub("compare_reports", compare_findings=None, write_compare_report=None)
        _stub("report", mask_secrets=_stand_in_mask_secrets, write_report=None)
        return importlib.import_module("checkup")


checkup = _load_checkup()


def _finding() -> dict:
    return {
        "rule_id": "hardcoded-secret",
        "file": "config.py",
        "path": "config.py",
        "line": 12,
        "start_line": 12,
        "severity": "HIGH",
        "scanner": "gitleaks",
        "message": f"the key {SECRET} was committed",
        "matched_code": f'api_key = "{SECRET}"',
        "suggested_fix": f"remove {SECRET} and rotate it",
        "extra": {
            "nested": [{"token": SECRET}],
            "scanner_version": "1.2.3",
        },
    }


def test_normal_finding_is_masked_without_losing_shape():
    finding = _finding()

    masked = checkup._mask_value(finding)

    assert SECRET not in json.dumps(masked)
    assert masked["rule_id"] == finding["rule_id"]
    assert masked["line"] == finding["line"]
    assert masked["severity"] == finding["severity"]
    assert masked["extra"]["scanner_version"] == "1.2.3"
    assert isinstance(masked["extra"]["nested"], list)
    assert masked["extra"]["nested"][0]["token"] == "***"


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("", ""),
        ({}, {}),
        ([], []),
        ((), []),
        (None, None),
    ],
)
def test_empty_and_missing_values_keep_the_json_shape(value, expected):
    assert checkup._mask_value(value) == expected


def test_broken_values_are_returned_unchanged_instead_of_crashing():
    marker = object()
    broken = {"rule_id": None, "line": "not-a-number", "extra": marker}

    masked = checkup._mask_value(broken)

    assert masked["rule_id"] is None
    assert masked["line"] == "not-a-number"
    assert masked["extra"] is marker


def test_string_branch_masks_text():
    assert checkup._mask_value(SECRET) == "***"
    assert checkup._mask_value("no secret here") == "no secret here"


def test_dict_branch_masks_keys_and_nested_values():
    value = {f"token={SECRET}": {"password": SECRET}}

    masked = checkup._mask_value(value)

    assert SECRET not in json.dumps(masked)
    assert len(masked) == 1
    assert masked[next(iter(masked))]["password"] == "***"


def test_list_and_tuple_branch_masks_items_and_keeps_json_shape():
    masked = checkup._mask_value([SECRET, (SECRET, 7)])

    assert masked == ["***", ["***", 7]]


@pytest.mark.parametrize("value", [7, True, None])
def test_other_values_are_returned_unchanged(value):
    assert checkup._mask_value(value) is value


def test_masked_dict_keys_that_collide_do_not_drop_findings():
    finding = _finding()
    finding["extra"]["headers"] = {
        "token=first-secret": "header value",
        "token=second-secret": "cookie value",
    }

    masked = checkup._mask_value(finding)
    headers = masked["extra"]["headers"]

    assert len(headers) == 2, "two distinct keys must not become one entry"
    assert set(headers.values()) == {"header value", "cookie value"}
    assert "first-secret" not in json.dumps(masked)
    assert "second-secret" not in json.dumps(masked)
