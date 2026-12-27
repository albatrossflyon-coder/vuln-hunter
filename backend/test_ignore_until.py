"""Card 3254: VH-IGNORE-UNTIL - an ignored finding can come back on a date.

add_ignore() gains an optional `until` param (YYYY-MM-DD). filter_ignored()
checks expiry: an entry whose `until` is before today no longer hides the
finding, so an ignored finding can come back on a date.
"""
import json

import ignore_store

FILENAME = ".vulnhunter-ignore.json"

FINDING = {
    "rule_id": "r1",
    "path": "app.py",
    "start_line": 3,
    "matched_code": "db.delete(resource_id)",
}


def _ignore(tmp_path, until):
    fp = ignore_store.fingerprint(dict(FINDING))
    ignore_store.add_ignore(str(tmp_path), fp, "r1", "app.py", "checked", until=until)


def test_ignore_with_future_until_still_hidden(tmp_path):
    _ignore(tmp_path, "2030-12-31")
    kept = ignore_store.filter_ignored(str(tmp_path), [dict(FINDING)])
    assert kept == [], "an ignore with a future until date keeps hiding the finding"


def test_ignore_with_past_until_comes_back(tmp_path):
    _ignore(tmp_path, "2020-01-01")
    kept = ignore_store.filter_ignored(str(tmp_path), [dict(FINDING)])
    assert kept == [dict(FINDING) | {"fingerprint": ignore_store.fingerprint(dict(FINDING))}], \
        "an ignored finding whose until date passed comes back"


def test_ignore_without_until_still_hidden(tmp_path):
    _ignore(tmp_path, "")
    kept = ignore_store.filter_ignored(str(tmp_path), [dict(FINDING)])
    assert kept == [], "an ignore with no until date hides the finding as before"


def test_damaged_until_date_keeps_hidden(tmp_path):
    fp = ignore_store.fingerprint(dict(FINDING))
    # manually write a damaged until date string into the ignore file
    store = tmp_path / FILENAME
    store.write_text(json.dumps({fp: {"rule_id": "r1", "path": "app.py", "until": "not-a-date"}}), encoding="utf-8")
    kept = ignore_store.filter_ignored(str(tmp_path), [dict(FINDING)])
    assert kept == [], "a damaged until date keeps the finding hidden"
