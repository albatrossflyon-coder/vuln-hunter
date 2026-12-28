"""Tests for load_ignored() in ignore_store.py."""
import json
import os
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import ignore_store


def test_load_ignored_normal_case():
    """Normal case: valid .vulnhunter-ignore.json exists → returns parsed dict."""
    with tempfile.TemporaryDirectory() as tmp:
        ignore_file = os.path.join(tmp, ".vulnhunter-ignore.json")
        Path(ignore_file).write_text(json.dumps({"fp1": {"rule_id": "r1", "path": "a.py"}}))
        result = ignore_store.load_ignored(tmp)
        assert result == {"fp1": {"rule_id": "r1", "path": "a.py"}}, f"Expected parsed dict, got {result}"


def test_load_ignored_missing_input():
    """Missing input: no .vulnhunter-ignore.json → returns empty dict."""
    with tempfile.TemporaryDirectory() as tmp:
        result = ignore_store.load_ignored(tmp)
        assert result == {}, f"Expected {{}}, got {result}"


def test_load_ignored_broken_input():
    """Broken input: .vulnhunter-ignore.json has invalid JSON → returns empty dict."""
    with tempfile.TemporaryDirectory() as tmp:
        ignore_file = os.path.join(tmp, ".vulnhunter-ignore.json")
        Path(ignore_file).write_text("not valid json {{{")
        result = ignore_store.load_ignored(tmp)
        assert result == {}, f"Expected {{}}, got {result}"


def test_load_ignored_empty_file():
    """Empty .vulnhunter-ignore.json → returns empty dict (JSONDecodeError)."""
    with tempfile.TemporaryDirectory() as tmp:
        ignore_file = os.path.join(tmp, ".vulnhunter-ignore.json")
        Path(ignore_file).write_text("")
        result = ignore_store.load_ignored(tmp)
        assert result == {}, f"Expected {{}}, got {result}"


def test_load_ignored_non_dict_json():
    """Non-dict JSON (e.g. [], null, "string") violates return type and crashes callers → returns empty dict."""
    # Top-level array [] violates Dict[str, Dict[str, Any]] return contract
    with tempfile.TemporaryDirectory() as tmp:
        ignore_file = os.path.join(tmp, ".vulnhunter-ignore.json")
        Path(ignore_file).write_text("[]")
        result = ignore_store.load_ignored(tmp)
        assert result == {}, f"Expected {{}}, got {result}"

    # Top-level string "hello" violates return contract
    with tempfile.TemporaryDirectory() as tmp:
        ignore_file = os.path.join(tmp, ".vulnhunter-ignore.json")
        Path(ignore_file).write_text('"hello"')
        result = ignore_store.load_ignored(tmp)
        assert result == {}, f"Expected {{}}, got {result}"

    # Top-level null violates return contract
    with tempfile.TemporaryDirectory() as tmp:
        ignore_file = os.path.join(tmp, ".vulnhunter-ignore.json")
        Path(ignore_file).write_text("null")
        result = ignore_store.load_ignored(tmp)
        assert result == {}, f"Expected {{}}, got {result}"


def test_load_ignored_whitespace_only():
    """Whitespace-only .vulnhunter-ignore.json → returns empty dict."""
    with tempfile.TemporaryDirectory() as tmp:
        ignore_file = os.path.join(tmp, ".vulnhunter-ignore.json")
        Path(ignore_file).write_text("   \n  \t  ")
        result = ignore_store.load_ignored(tmp)
        assert result == {}, f"Expected {{}}, got {result}"


if __name__ == "__main__":
    import pytest
    pytest.main([__file__, "-v"])