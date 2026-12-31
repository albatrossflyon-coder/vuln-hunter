"""Card 5880: a customer's password must not be sent to the outside model.

A stand-in for the model (patched _call_with_retry) catches the user
message that triage_finding and business_logic.review_file build, and the
test asserts the made-up password "MadeUp-Winter-77" is not in it, while
line numbers and the rest of the code are still there.

Run: python3 -m pytest backend/test_no_secret_sent.py -v
"""

import json
import sys
import types
from pathlib import Path
from unittest.mock import patch, MagicMock

sys.path.insert(0, str(Path(__file__).parent))

# Minimal stand-ins so the modules import even without the real packages.
_saved_openai = sys.modules.get("openai")
try:
    import openai  # noqa: F401
except ModuleNotFoundError:
    _openai = types.ModuleType("openai")
    _openai.OpenAI = type("OpenAI", (), {})
    _openai.RateLimitError = type("RateLimitError", (Exception,), {})
    sys.modules["openai"] = _openai

import business_logic
import triage

if _saved_openai is None:
    sys.modules.pop("openai", None)
else:
    sys.modules["openai"] = _saved_openai

SECRET = "MadeUp-Winter-77"


def _make_response(content):
    resp = MagicMock()
    choice = MagicMock()
    choice.message.content = content
    resp.choices = [choice]
    return resp


def _finding():
    snippet = "\n".join(
        [
            "def get_conn():",
            "    db_password = %r" % SECRET,
            "    return db_password",
        ]
    )
    return {
        "rule_id": "test.db_password",
        "severity": "HIGH",
        "cwe": "CWE-798",
        "message": "hardcoded password found",
        "snippet": snippet,
        "path": "db.py",
        "start_line": 1,
        "end_line": 3,
    }


def test_triage_finding_masks_secret_in_user_message():
    captured = []

    def fake_call(client, **kwargs):
        for m in kwargs["messages"]:
            if m["role"] == "user":
                captured.append(m["content"])
        return _make_response(
            json.dumps(
                {
                    "explanation": "hardcoded password",
                    "exploitability": "high",
                    "suggested_fix": "use a secret store",
                }
            )
        )

    with patch("triage._llm_client", return_value=MagicMock()):
        with patch("triage._call_with_retry", side_effect=fake_call):
            result = triage.triage_finding(_finding())

    assert captured, "stand-in model never saw the user message"
    text = "\n".join(captured)
    assert SECRET not in text, "the customer's password went to the model:\n" + text
    assert "db_password" in text, "the label must stay so the model still sees the code"
    assert SECRET not in str(result) or SECRET in result.get("snippet", ""), (
        "the finding's own fields are preserved; the sent text is what is masked"
    )
    print("PASS: triage_finding user message is masked")


def test_business_logic_masks_secret_in_user_message(tmp_path):
    # tmp_path: any directory (pytest fixture here, plain Path under __main__)
    src = tmp_path / "handler.py"
    src.write_text(
        "def delete(order_id):\n"
        "    db_password = %r\n"
        "    conn = connect(db_password)\n"
        "    conn.delete(order_id)\n" % SECRET,
        encoding="utf-8",
    )

    captured = []

    def fake_call(client, **kwargs):
        for m in kwargs["messages"]:
            if m["role"] == "user":
                captured.append(m["content"])
        return _make_response(json.dumps([]))

    with patch("business_logic._llm_client", return_value=MagicMock()):
        with patch("business_logic._call_with_retry", side_effect=fake_call):
            result = business_logic.review_file(str(src))

    assert captured, "stand-in model never saw the user message"
    text = "\n".join(captured)
    assert SECRET not in text, "the customer's password went to the model:\n" + text
    # line numbers and the rest of the code are still there
    assert "2: " in text and "connect" in text and "order_id" in text
    assert result == []
    print("PASS: business_logic user message is masked, line numbers kept")


if __name__ == "__main__":
    import tempfile
    from pathlib import Path as _P

    test_triage_finding_masks_secret_in_user_message()
    with tempfile.TemporaryDirectory() as d:
        test_business_logic_masks_secret_in_user_message(_P(d))
    print("\nAll tests passed.")
