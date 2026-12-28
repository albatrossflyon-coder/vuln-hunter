"""Tests for scanner._semgrep_executable() (card 2628).

The function takes no arguments: its real inputs are sys.executable,
sys.platform and whether a semgrep binary sits next to the interpreter.
Every test stands in a temporary folder for that interpreter and uses
monkeypatch for the two globals, so nothing here touches a real install.
"""
import sys
from pathlib import Path

from scanner import _semgrep_executable


def _fake_interpreter(tmp_path: Path, name: str = "python") -> Path:
    """Create a stand-in interpreter and return its path."""
    interpreter = tmp_path / "venv" / "bin" / name
    interpreter.parent.mkdir(parents=True)
    interpreter.write_text("")
    return interpreter


def test_normal_case_uses_semgrep_next_to_the_interpreter(tmp_path, monkeypatch):
    interpreter = _fake_interpreter(tmp_path)
    semgrep = interpreter.parent / "semgrep"
    semgrep.write_text("")
    monkeypatch.setattr(sys, "executable", str(interpreter))
    monkeypatch.setattr(sys, "platform", "linux")
    assert _semgrep_executable() == str(semgrep)


def test_windows_branch_uses_semgrep_exe(tmp_path, monkeypatch):
    interpreter = _fake_interpreter(tmp_path, "python.exe")
    semgrep = interpreter.parent / "semgrep.exe"
    semgrep.write_text("")
    monkeypatch.setattr(sys, "executable", str(interpreter))
    monkeypatch.setattr(sys, "platform", "win32")
    assert _semgrep_executable() == str(semgrep)


def test_windows_branch_ignores_the_posix_name(tmp_path, monkeypatch):
    interpreter = _fake_interpreter(tmp_path, "python.exe")
    (interpreter.parent / "semgrep").write_text("")
    monkeypatch.setattr(sys, "executable", str(interpreter))
    monkeypatch.setattr(sys, "platform", "win32")
    assert _semgrep_executable() == "semgrep"


def test_missing_semgrep_next_to_interpreter_falls_back_to_path(tmp_path, monkeypatch):
    interpreter = _fake_interpreter(tmp_path)
    monkeypatch.setattr(sys, "executable", str(interpreter))
    monkeypatch.setattr(sys, "platform", "linux")
    assert _semgrep_executable() == "semgrep"


def test_empty_interpreter_path_does_not_resolve_against_cwd(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "semgrep.exe").write_text("")
    monkeypatch.setattr(sys, "executable", "")
    monkeypatch.setattr(sys, "platform", "win32")
    assert _semgrep_executable() == "semgrep"


def test_missing_interpreter_path_falls_back_to_path(monkeypatch):
    # sys.executable is documented as possibly None when Python cannot
    # retrieve its own path; that must not crash the resolver.
    monkeypatch.setattr(sys, "executable", None)
    monkeypatch.setattr(sys, "platform", "linux")
    assert _semgrep_executable() == "semgrep"


def test_broken_interpreter_path_falls_back_to_path(tmp_path, monkeypatch):
    monkeypatch.setattr(sys, "executable", str(tmp_path / "not-a-python"))
    monkeypatch.setattr(sys, "platform", "linux")
    assert _semgrep_executable() == "semgrep"
