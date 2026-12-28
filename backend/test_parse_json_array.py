"""Tests for _parse_json_array() in backend/business_logic.py (card 2202).

The only caller is review_file() in backend/business_logic.py. Its LLM prompt
asks for a raw JSON array of objects shaped like:
    {"start_line": int, "end_line": int, "quoted_code": "...",
     "concern": "...", "confidence": "low"|"medium"|"high"}
and review_file() drops non-dict items and items missing any of those keys.

The external imports of business_logic (scanner, triage and their packages)
are stubbed out so this test never calls an LLM, reads a live file, or needs
packages that are not installed here.

Card 3735: adds test_single_line_fence_with_language_tag_is_stripped which
covers the real-world case where an LLM replies with a single-line fenced
JSON array tagged with "json" (the language tag is glued to the opening
fence, no newline before the array); before the fix the leading language
tag survives the fence-strip and json.loads fails, silently dropping
every finding for that file.
"""

import importlib.util
import json
import sys
import types
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parent


def _load_business_logic():
    """Load business_logic.py with its non-stdlib dependencies stubbed."""
    saved = {name: sys.modules.get(name) for name in ("scanner", "triage")}
    stub_scanner = types.ModuleType("scanner")
    stub_scanner._is_never_read = lambda path: False
    stub_triage = types.ModuleType("triage")
    stub_triage.FALLBACK_PROVIDERS = []
    stub_triage.TRIAGE_MODEL = "test-model"
    stub_triage._call_with_retry = lambda *a, **kw: None
    stub_triage._llm_client = lambda: None
    sys.modules["scanner"] = stub_scanner
    sys.modules["triage"] = stub_triage

    spec = importlib.util.spec_from_file_location(
        "_vh_business_logic_under_test", BACKEND_DIR / "business_logic.py"
    )
    module = importlib.util.module_from_spec(spec)
    try:
        spec.loader.exec_module(module)
        return module
    finally:
        for name, old in saved.items():
            if old is None:
                sys.modules.pop(name, None)
            else:
                sys.modules[name] = old


business_logic = _load_business_logic()
_parse_json_array = business_logic._parse_json_array


def _finding(start_line=12, end_line=15, concern="Missing ownership check"):
    """One item in the exact shape review_file() expects from the LLM."""
    return {
        "start_line": start_line,
        "end_line": end_line,
        "quoted_code": "def delete_item(request, item_id):\n    Item.objects.filter(id=item_id).delete()",
        "concern": concern,
        "confidence": "high",
    }


def test_normal_case_raw_json_array():
    """Normal case: raw JSON array of real finding dicts, no code fences."""
    items = [_finding(), _finding(30, 32, "Admin route without role check")]
    result = _parse_json_array(json.dumps(items))
    assert result == items
    assert all("start_line" in item and "confidence" in item for item in result)


def test_empty_and_missing_input():
    """Empty or missing input: empty string, whitespace and '[]' give []."""
    assert _parse_json_array("") == []
    assert _parse_json_array("   \n\t  ") == []
    assert _parse_json_array("[]") == []


def test_broken_input():
    """Broken input: truncated or non-JSON text gives [] instead of crashing."""
    assert _parse_json_array('[{"start_line": 1, "concern": "unterminated') == []
    assert _parse_json_array("not valid json {{{") == []
    assert _parse_json_array(None) == []


def test_non_list_json_returns_empty():
    """Valid JSON that is not a list (the caller's answer contract) gives []."""
    assert _parse_json_array(json.dumps(_finding())) == []
    assert _parse_json_array('"just a string"') == []
    assert _parse_json_array("42") == []
    assert _parse_json_array("null") == []


def test_multiline_code_fence_is_stripped():
    """Branch: fenced ```json ... ``` (or plain ```) reply is unwrapped."""
    items = [_finding()]
    body = json.dumps(items)
    for text in ("```\n" + body + "\n```", "```json\n" + body + "\n```"):
        assert _parse_json_array(text) == items


def test_unclosed_code_fence_is_stripped():
    """Branch: leading fence with no closing fence still parses the array."""
    items = [_finding()]
    assert _parse_json_array("```\n" + json.dumps(items)) == items


def test_single_line_code_fence_is_stripped():
    """Branch: one-line fenced reply ```[...]``` must also be unwrapped."""
    items = [_finding()]
    body = json.dumps(items)
    assert _parse_json_array("```" + body + "```") == items


def test_single_line_fence_with_language_tag_is_stripped():
    """Branch: single-line ```json[...]``` (tag glued to the opening fence,
    no newline between tag and payload) must still be unwrapped -- the LLM
    replies with this exact shape (language tag on the same line as the
    array), and losing it drops every finding for that file."""
    items = [_finding()]
    body = json.dumps(items)
    result = _parse_json_array("```json" + body + "```")
    assert result == items, (
        "single-line ```json fence with language tag returned %r, expected the array" % (result,)
    )


if __name__ == "__main__":
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            fn()
    print("All tests passed!")
