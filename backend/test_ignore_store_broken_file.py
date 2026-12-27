"""add_ignore() must not silently wipe an unreadable ignore file (card 2030)."""
import json
import os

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

def test_add_ignore_handles_unreadable_store(tmp_path):
    """Card 2227 F3: add_ignore must not crash on unreadable ignore store."""
    
    FILENAME = ".vulnhunter-ignore.json"
    target = tmp_path
    store = tmp_path / FILENAME
    # Write a valid ignore store, then make it unreadable
    store.write_text(json.dumps({"fp1": {"rule_id": "r1", "path": "a.py"}}), encoding="utf-8")
    os.chmod(store, 0o000)
    
    try:
        # This must not crash; it should tolerate the unreadable store
        # similar to how load_ignored does.
        result = ignore_store.add_ignore(str(target), "fp-new", "r-new", "new.py", "new reason")
        # After moving the broken file, the new store should exist with the entry
        new_store = tmp_path / FILENAME
        assert new_store.exists(), "new store file should exist"
        saved = json.loads(new_store.read_text(encoding="utf-8"))
        assert "fp-new" in saved, "new fingerprint should be in store"
        # The broken file should have been moved beside the new one
        broken = tmp_path / (FILENAME + ".broken")
        assert broken.exists(), "broken file should exist beside new store"
    finally:
        # Restore permissions for cleanup
        os.chmod(store, 0o644)
        if broken.exists():
            broken.unlink()
