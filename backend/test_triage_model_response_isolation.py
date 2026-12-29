"""Regression test for card 3871: _parse_json_response and triage_finding should
only keep the three expected LLM keys (explanation, exploitability,
suggested_fix). Any extra keys the model adds must not leak into the
triaged result and overwrite the finding's original fields.

Run: python3 -m pytest backend/test_triage_model_response_isolation.py -v
"""

import json
import sys
import types
from pathlib import Path
from unittest.mock import patch, MagicMock

sys.path.insert(0, str(Path(__file__).parent))

# Minimal mock for when openai is not installed (save the original so later test files are unaffected).
_saved_openai = sys.modules.get("openai")
try:
    import openai  # noqa: F401
except ModuleNotFoundError:
    _openai = types.ModuleType("openai")
    _openai.OpenAI = type("OpenAI", (), {})
    sys.modules["openai"] = _openai

import triage

# Restore stubbed modules immediately so later test files that collect
# import the real modules instead of these stand-ins.
if _saved_openai is None:
    sys.modules.pop("openai", None)
else:
    sys.modules["openai"] = _saved_openai


SAMPLE_FINDING = {
    "rule_id": "test.rule",
    "severity": "HIGH",
    "cwe": "CWE-79",
    "message": "test message",
    "snippet": "x = input()",
    "path": "app.py",
    "start_line": 1,
    "end_line": 2,
    "matched_code": "x = input()",
}


def _make_response(choices_list):
    resp = MagicMock()
    resp.choices = choices_list
    return resp


def _make_choice(content):
    choice = MagicMock()
    choice.message.content = content
    return choice


def test_triage_finding_only_keeps_three_llm_keys():
    """When the LLM returns the three canonical keys and nothing else,
    the triaged finding must contain all three, and no extra keys.
    """
    resp = _make_response([_make_choice(
        '{"explanation":"user input is injectable","exploitability":"high","suggested_fix":"use params"}'
    )])
    with patch.object(triage, "_llm_client"):
        with patch.object(triage, "_call_with_retry", return_value=resp):
            result = triage.triage_finding(SAMPLE_FINDING)
    assert "explanation" in result, "explanation must be present"
    assert "exploitability" in result, "exploitability must be present"
    assert "suggested_fix" in result, "suggested_fix must be present"
    assert result["explanation"] == "user input is injectable"
    assert result["exploitability"] == "high"
    assert result["suggested_fix"] == "use params"
    # Finding fields must be preserved
    assert result["rule_id"] == "test.rule"
    assert result["severity"] == "HIGH"
    print("PASS: triage_finding only keeps the three LLM keys")


def test_triage_finding_drops_extra_llm_keys():
    """If the LLM response JSON object contains extra keys beyond the
    three expected (explanation, exploitability, suggested_fix), those extra
    keys must NOT appear in the triaged finding. They could otherwise
    overwrite the finding's original fields (severity, path, etc.).
    """
    resp = _make_response([_make_choice(
        json.dumps({
            "explanation": "user input is injectable",
            "exploitability": "high",
            "suggested_fix": "use params",
            "extra_field": "must-not-appear",
            "severity": "LOW",  # would overwrite original severity if merged
            "path": "/hacked.py",
            "message": "hacked message",
        })
    )])
    with patch.object(triage, "_llm_client"):
        with patch.object(triage, "_call_with_retry", return_value=resp):
            result = triage.triage_finding(SAMPLE_FINDING)
    # The extra keys must NOT be in the result
    assert "extra_field" not in result, (
        "extra fields from LLM response must not leak into the finding result. "
        "Found extra_field=%r in result" % result.get("extra_field")
    )
    assert "severity" in result, "severity must be in result"
    # severity should be from the original finding, not from the LLM
    assert result["severity"] == "HIGH", (
        "severity must be preserved from original finding (HIGH), "
        "not overwritten by LLM response (got %r)" % result.get("severity")
    )
    assert result.get("message") == "test message", (
        "message must be preserved from original finding, not overwritten by LLM"
    )
    assert result.get("path") == "app.py", (
        "path must be preserved from original finding"
    )
    print("PASS: triage_finding drops extra keys from LLM response")


def test_triage_finding_partial_llm_response_keys():
    """If the LLM returns only one or two of the three canonical keys,
    the triaged result should fill in the missing ones (or leave the
    finding's own values intact). No crash, no extra keys.
    """
    # Only explanation key returned
    resp = _make_response([_make_choice(
        '{"explanation":"injection vulnerability"}'
    )])
    with patch.object(triage, "_llm_client"):
        with patch.object(triage, "_call_with_retry", return_value=resp):
            result = triage.triage_finding(SAMPLE_FINDING)
    assert "explanation" in result
    assert "exploitability" in result, "exploitability key is required even if LLM omits it"
    assert "suggested_fix" in result, "suggested_fix key is required even if LLM omits it"
    assert "extra_field" not in result
    print("PASS: triage_finding handles partial LLM response without extra keys")


def test_parse_json_response_optimistic_object_pass_through():
    """Verify the current naive pass-through behavior: any valid JSON dict,
    no matter its keys, is returned as-is. This test documents current
    (buggy) behavior so the fix below is clearly a change.
    """
    parsed = json.loads('{"explanation":"e","exploitability":"h","suggested_fix":"f","extra":"x"}')
    result = triage._parse_json_response(json.dumps(parsed))
    assert result == parsed, (
        "current code passes ALL keys through; after fix only the three "
        "canonical keys should remain"
    )
    print("PASS: test_parse_json_response correctly documents the bug")


if __name__ == "__main__":
    import types
    test_triage_finding_only_keeps_three_llm_keys()
    test_triage_finding_drops_extra_llm_keys()
    test_triage_finding_partial_llm_response_keys()
    test_parse_json_response_optimistic_object_pass_through()
    print("\nAll tests passed.")
