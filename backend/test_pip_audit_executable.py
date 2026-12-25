"""Tests for dep_scan._pip_audit_executable.

The function takes no arguments: its inputs are the running interpreter
(sys.executable), the platform (sys.platform), and PATH (shutil.which). Every
test below stands those in with temporary files, so no real pip-audit is
needed or run.
"""

import sys
from pathlib import Path

import pytest

from dep_scan import _pip_audit_executable


def _fake_interpreter(tmp_path: Path, name: str = "python") -> Path:
    exe = tmp_path / "venv" / "bin" / name
    exe.parent.mkdir(parents=True)
    exe.write_text("", encoding="utf-8")
    return exe


def _stand_in(monkeypatch: pytest.MonkeyPatch, exe: Path, platform: str, found: str | None) -> None:
    monkeypatch.setattr(sys, "executable", str(exe))
    monkeypatch.setattr(sys, "platform", platform)
    monkeypatch.setattr("dep_scan.shutil.which", lambda name: found)


def test_returns_pip_audit_next_to_interpreter(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    exe = _fake_interpreter(tmp_path)
    candidate = exe.parent / "pip-audit"
    candidate.write_text("#!/bin/sh\n", encoding="utf-8")
    _stand_in(monkeypatch, exe, "linux", "/path/should/not/win")

    assert _pip_audit_executable() == str(candidate)


def test_windows_interpreter_looks_for_exe_suffix(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    exe = _fake_interpreter(tmp_path, "python.exe")
    candidate = exe.parent / "pip-audit.exe"
    candidate.write_text("", encoding="utf-8")
    _stand_in(monkeypatch, exe, "win32", None)

    assert _pip_audit_executable() == str(candidate)


def test_missing_candidate_falls_back_to_path(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    exe = _fake_interpreter(tmp_path)
    _stand_in(monkeypatch, exe, "linux", "/opt/tools/pip-audit")

    assert _pip_audit_executable() == "/opt/tools/pip-audit"


def test_nothing_found_falls_back_to_bare_name(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    exe = _fake_interpreter(tmp_path)
    _stand_in(monkeypatch, exe, "linux", None)

    assert _pip_audit_executable() == "pip-audit"


def test_empty_executable_does_not_treat_cwd_as_interpreter_dir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Embedded interpreters can report sys.executable as "". Path("").parent
    # is ".", so the candidate must not be resolved against the process cwd.
    monkeypatch.chdir(tmp_path)
    (tmp_path / "pip-audit").write_text("#!/bin/sh\n", encoding="utf-8")
    monkeypatch.setattr(sys, "executable", "")
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr("dep_scan.shutil.which", lambda name: "/usr/local/bin/pip-audit")

    assert _pip_audit_executable() == "/usr/local/bin/pip-audit"


def test_directory_named_pip_audit_is_not_an_executable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A broken install can leave a directory where the console script belongs.
    exe = _fake_interpreter(tmp_path)
    (exe.parent / "pip-audit").mkdir()
    _stand_in(monkeypatch, exe, "linux", "/opt/tools/pip-audit")

    assert _pip_audit_executable() == "/opt/tools/pip-audit"
