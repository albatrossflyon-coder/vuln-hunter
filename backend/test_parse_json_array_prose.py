"""Regression test: findings must not be dropped when an LLM wraps its JSON
array in prose or in a markdown fence surrounded by prose.

Caller-reachable input: review_file() passes the raw model reply directly to
_parse_json_array(). A model can legitimately add a sentence before or after
the array, or mention the reviewed file in brackets, despite the prompt asking
for a raw array. Those replies must still yield the findings, not [].
"""
import json
import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).parent))

import business_logic

FINDING = {
    "start_line": 10,
    "end_line": 12,
    "quoted_code": "del doc",
    "concern": "missing ownership check",
    "confidence": "high",
}


def _reply(content):
    choice = SimpleNamespace(message=SimpleNamespace(content=content))
    return SimpleNamespace(choices=[choice])


def test_parse_json_array_prose_before_raw():
    text = "Analysis complete:\n" + json.dumps([FINDING])
    assert business_logic._parse_json_array(text) == [FINDING]


def test_parse_json_array_prose_after_raw():
    text = json.dumps([FINDING]) + "\nEnd of response."
    assert business_logic._parse_json_array(text) == [FINDING]


def test_parse_json_array_prose_around_fenced_reply_with_brackets():
    text = (
        "I checked [sample.py] and found one issue:\n"
        "```json\n" + json.dumps([FINDING]) + "\n```\n"
        "No further issues detected."
    )
    assert business_logic._parse_json_array(text) == [FINDING]


def test_review_file_keeps_findings_from_prose_wrapped_reply():
    with tempfile.TemporaryDirectory() as td:
        source = Path(td) / "sample.py"
        source.write_text(
            "def handler(user_id):\n    return delete(user_id)\n",
            encoding="utf-8",
        )
        reply = (
            "I checked [sample.py] and found one issue:\n"
            "```json\n" + json.dumps([FINDING]) + "\n```\n"
            "End of review."
        )
        with patch.object(business_logic, "_llm_client", return_value=object()), \
             patch.object(business_logic, "_call_with_retry", return_value=_reply(reply)):
            findings = business_logic.review_file(str(source))
        assert len(findings) == 1
        assert findings[0]["finding_type"] == "ai_reasoning"
        assert findings[0]["message"] == FINDING["concern"]
        assert findings[0]["path"] == str(source)


if __name__ == "__main__":
    tests = [
        test_parse_json_array_prose_before_raw,
        test_parse_json_array_prose_after_raw,
        test_parse_json_array_prose_around_fenced_reply_with_brackets,
        test_review_file_keeps_findings_from_prose_wrapped_reply,
    ]
    for test in tests:
        test()
        print("PASS:", test.__name__)
    print(f"{len(tests)} passed")


def test_a_citation_before_the_array_is_not_taken_for_it():
    text = "As noted in [1], here it is:\n" + json.dumps([FINDING])
    assert business_logic._parse_json_array(text) == [FINDING]
