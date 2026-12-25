"""Regression tests for ignore_store fingerprint normalization (card 1682)."""
import ignore_store


def _finding(matched_code, rule_id="r", path="a.py", start_line=1):
    return {
        "rule_id": rule_id,
        "path": path,
        "matched_code": matched_code,
        "start_line": start_line,
    }


def test_distinct_findings_with_colon_space_do_not_collide():
    # Two different findings on the same rule/path/line used to normalize to
    # the same '"prod"}', so ignoring one silently hid the other.
    api_key = _finding('{"api_key": "prod"}')
    token = _finding('{"token": "prod"}')
    assert ignore_store._normalize(api_key["matched_code"]) != ignore_store._normalize(token["matched_code"])
    assert ignore_store.fingerprint(api_key) != ignore_store.fingerprint(token)


def test_saved_fingerprints_for_code_without_colon_space_do_not_change():
    # These are the values the pre-fix code produced. Ignore files already on
    # disk contain them, so they must keep matching after the fix.
    assert ignore_store.fingerprint(
        _finding("eval(user_input)", rule_id="python.lang.security.audit.eval", path="app.py")
    ) == "1b3523f4e27f9906"
    assert ignore_store.fingerprint(
        _finding("import os\nos.system(cmd)", rule_id="python.lang.security", path="app.py")
    ) == "449830943b1d7a0e"
    assert ignore_store.fingerprint(
        _finding("REDACTED", rule_id="gitleaks.aws-key", path="cfg.py", start_line=7)
    ) == "3a46777de95f3743"


def test_line_number_prefixes_are_still_stripped():
    assert ignore_store._normalize("12: eval(user_input)") == "eval(user_input)"
    assert ignore_store._normalize("  3: x = 1\ny = 2") == "x = 1\ny = 2"
    # A colon-space that is part of the code is not a line-number prefix.
    assert ignore_store._normalize("if cond: action()") == "if cond: action()"
    assert ignore_store._normalize('{"api_key": "prod"}') == '{"api_key": "prod"}'
