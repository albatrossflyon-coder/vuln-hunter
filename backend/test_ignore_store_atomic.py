"""Card 2130: an unreadable ignore store must be kept, never silently replaced."""
import json
import stat
from pathlib import Path

import ignore_store


def test_broken_store_is_kept_beside_the_new_one(tmp_path, capsys):
    ignore_store.add_ignore(str(tmp_path), "aaa", "r1", "a.py", "first")
    store = tmp_path / ignore_store.IGNORE_FILENAME
    store.write_text(store.read_text(encoding="utf-8")[:-3], encoding="utf-8")
    broken = store.read_bytes()

    ignore_store.add_ignore(str(tmp_path), "bbb", "r2", "b.py", "second")

    # The new entry is written, and the unreadable file it replaced is still
    # beside it with every older entry intact.
    assert json.loads(store.read_text(encoding="utf-8")) == {
        "bbb": {"rule_id": "r2", "path": "b.py", "reason": "second"}
    }
    backup = store.with_name(store.name + ".broken")
    assert backup.read_bytes() == broken
    assert len(capsys.readouterr().out.strip().splitlines()) == 1


def test_normal_add_and_remove_round_trip(tmp_path):
    ignore_store.add_ignore(str(tmp_path), "aaa", "r1", "a.py", "first")
    ignore_store.add_ignore(str(tmp_path), "bbb", "r2", "b.py", "second")
    assert ignore_store.load_ignored(str(tmp_path)) == {
        "aaa": {"rule_id": "r1", "path": "a.py", "reason": "first"},
        "bbb": {"rule_id": "r2", "path": "b.py", "reason": "second"},
    }

    assert ignore_store.remove_ignore(str(tmp_path), "aaa") is True
    assert ignore_store.load_ignored(str(tmp_path)) == {
        "bbb": {"rule_id": "r2", "path": "b.py", "reason": "second"}
    }
    assert ignore_store.remove_ignore(str(tmp_path), "missing") is False
    assert not (tmp_path / (ignore_store.IGNORE_FILENAME + ".broken")).exists()


def test_atomic_write_keeps_the_store_file_mode(tmp_path):
    """Card 2227 F1: mkstemp's 0600 must not replace the store's own mode."""
    ignore_store.add_ignore(str(tmp_path), "aaa", "r1", "a.py", "first")
    store = tmp_path / ignore_store.IGNORE_FILENAME
    store.chmod(0o640)

    ignore_store.add_ignore(str(tmp_path), "bbb", "r2", "b.py", "second")

    assert stat.S_IMODE(store.stat().st_mode) == 0o640


def test_unreadable_store_returns_empty_instead_of_crashing(tmp_path):
    """Card 2227 F2: an unreadable store is tolerated by load_ignored."""
    store = tmp_path / ignore_store.IGNORE_FILENAME
    store.write_text('{"aaa": {}}', encoding="utf-8")
    store.chmod(0o000)
    try:
        assert ignore_store.load_ignored(str(tmp_path)) == {}
    finally:
        store.chmod(0o644)


def test_store_vanishing_between_exists_and_read_returns_empty(tmp_path, monkeypatch):
    """Card 2227 F2: the exists()/read race also returns {} instead of raising."""
    store = tmp_path / ignore_store.IGNORE_FILENAME
    store.write_text("{}", encoding="utf-8")
    real_exists = Path.exists

    def flaky_exists(self):
        if self == store and real_exists(self):
            store.unlink()
            return True
        return real_exists(self)

    monkeypatch.setattr(Path, "exists", flaky_exists)

    assert ignore_store.load_ignored(str(tmp_path)) == {}
