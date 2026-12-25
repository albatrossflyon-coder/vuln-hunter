"""Tests for _as_string(), which normalizes Semgrep cwe/owasp metadata.

Card 2644: this function decides whether metadata reaches a Finding as a
joined string or as None, and no test named it before this file.
"""

from scanner import _as_string, _enrich_with_source


def test_community_rule_list_is_joined():
    assert _as_string(["CWE-79: XSS", "CWE-80: Y"]) == "CWE-79: XSS; CWE-80: Y"


def test_custom_rule_string_is_returned_unchanged():
    assert _as_string("CWE-89: SQL injection") == "CWE-89: SQL injection"


def test_missing_metadata_is_none():
    assert _as_string(None) is None


def test_empty_list_is_none():
    assert _as_string([]) is None


def test_empty_string_is_none():
    assert _as_string("") is None


def test_list_with_empty_entries_keeps_only_real_values():
    assert _as_string(["CWE-79: XSS", None, ""]) == "CWE-79: XSS"


def test_non_string_entries_are_stringified():
    assert _as_string(["CWE-79: XSS", 80]) == "CWE-79: XSS; 80"


def test_enrich_with_source_normalizes_real_semgrep_item(tmp_path):
    source = tmp_path / "vulnerable.py"
    source.write_text("query = 'select * from users'\n", encoding="utf-8")
    item = {
        "check_id": "custom.sql-injection",
        "path": str(source),
        "start": {"line": 1},
        "end": {"line": 1},
        "extra": {
            "message": "SQL injection",
            "severity": "ERROR",
            "metadata": {"cwe": ["CWE-89: SQLi"], "owasp": ["A03:2021"]},
        },
    }
    finding = _enrich_with_source(item)
    assert finding["cwe"] == "CWE-89: SQLi"
    assert finding["owasp"] == "A03:2021"
