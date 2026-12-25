"""add_ignore() must not silently wipe an unreadable ignore file (card 2030)."""
import json

import ignore_store

FILENAME = ".vulnhunter-ignore.json"


def _write_three_entries(target):
    entries = {
        "fp-one": {"rule_id": "r1", "path": "a.py", "reason": "old one"},
        "fp-two": {"rule_id": "r2", "path": "b.py", "reason": "old two"},
        "fp-three": {"rule_id": "r3", "path": "c.py", "reason": "old three"},
    }
    (target / FILENAME).write_text(json.dumps(entries, indent=2), encoding="utf-8")


def test_add_ignore_keeps_a_broken_file_and_writes_a_good_one(tmp_path):
    # Broken file: keep the old bytes, start the new file with the new entry.
    _write_three_entries(tmp_path)
    store = tmp_path / FILENAME
    broken_text = store.read_text(encoding="utf-8")[:-1]  # no longer valid JSON
    store.write_text(broken_text, encoding="utf-8")

    ignore_store.add_ignore(str(tmp_path), "fp-new", "r-new", "new.py", "new reason")

    assert (tmp_path / (FILENAME + ".broken")).read_text(encoding="utf-8") == broken_text
    saved = json.loads(store.read_text(encoding="utf-8"))
    assert list(saved) == ["fp-new"]
    assert saved["fp-new"]["reason"] == "new reason"

    # Good file: the new entry is added and nothing is moved aside.
    good = tmp_path / "good"
    good.mkdir()
    _write_three_entries(good)

    ignore_store.add_ignore(str(good), "fp-new", "r-new", "new.py", "new reason")

    assert not (good / (FILENAME + ".broken")).exists()
    saved = json.loads((good / FILENAME).read_text(encoding="utf-8"))
    assert len(saved) == 4
    assert saved["fp-new"]["path"] == "new.py"
