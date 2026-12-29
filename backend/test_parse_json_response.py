"""Tests for _parse_json_response() in triage.py (card 2181).

The only caller is triage_finding(), which sends the LLM reply content (or
"" when content is None) after .strip(). A good reply is a JSON object with
explanation / exploitability / suggested_fix, but the model sometimes wraps
it in ```json fences or sends something unparsable, so the parser has to
decide between the parsed object and an "unknown" fallback.

Run: python3 -m pytest backend/test_parse_json_response.py
"""

import json
import sys
import types
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

try:
    import openai  # noqa: F401
except ModuleNotFoundError:  # a backend requirement, but not installed on every box
    _openai = types.ModuleType("openai")
    _openai.OpenAI = type("OpenAI", (), {})
    sys.modules["openai"] = _openai

from triage import _parse_json_response  # noqa: E402


# Shaped like a real model reply: the three keys SYSTEM_PROMPT asks for.
REPLY = {
    "explanation": "User input reaches cursor.execute, so the query is injectable.",
    "exploitability": "high",
    "suggested_fix": "Use a parameterized query.",
}
REPLY_TEXT = json.dumps(REPLY)


def _fallback(text):
    """What the parser returns when it cannot get a JSON object out of text."""
    return {"explanation": text, "exploitability": "unknown", "suggested_fix": ""}


def test_plain_json_object_is_returned():
    assert _parse_json_response(REPLY_TEXT) == REPLY


def test_fenced_json_with_language_tag_is_unwrapped():
    text = "```json\n" + REPLY_TEXT + "\n```"
    assert _parse_json_response(text) == REPLY


def test_fenced_json_without_language_tag_is_unwrapped():
    text = "```\n" + REPLY_TEXT + "\n```"
    assert _parse_json_response(text) == REPLY


def test_fenced_json_without_closing_fence_is_unwrapped():
    text = "```json\n" + REPLY_TEXT
    assert _parse_json_response(text) == REPLY


def test_single_line_fence_falls_back():
    # No newline after the opening fence, so there is no fence line to drop.
    text = "```json " + REPLY_TEXT + "```"
    assert _parse_json_response(text) == _fallback(text)


def test_valid_json_that_is_not_an_object_falls_back():
    text = '["not", "our", "reply"]'
    assert _parse_json_response(text) == _fallback(text)


def test_broken_json_falls_back():
    text = '{"explanation": "cut off'
    assert _parse_json_response(text) == _fallback(text)


def test_empty_input_falls_back():
    assert _parse_json_response("") == _fallback("")


def test_whitespace_only_input_falls_back():
    text = "   \n\t"
    assert _parse_json_response(text) == _fallback(text)


def test_missing_input_falls_back():
    assert _parse_json_response(None) == _fallback("")
