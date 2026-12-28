"""Tests for trivy_scan._trivy_executable(), the resolver every trivy scan
command goes through. Stand-ins only: no trivy binary, no network, no real
install folders -- tmp_path and monkeypatched environment probes.
"""
import pytest

import trivy_scan


@pytest.fixture
def fake_home(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setattr(trivy_scan.Path, "home", classmethod(lambda cls: home))
    return home


def _put_go_trivy(home, name="trivy"):
    path = home / "go" / "bin" / name
    path.parent.mkdir(parents=True)
    path.write_text("stand-in", encoding="utf-8")
    return path


def test_path_hit_wins_over_go_install(monkeypatch, fake_home):
    on_path = fake_home / "bin" / "trivy"
    on_path.parent.mkdir()
    on_path.write_text("stand-in", encoding="utf-8")
    _put_go_trivy(fake_home)
    monkeypatch.setattr(trivy_scan.shutil, "which", lambda name: str(on_path))

    assert trivy_scan._trivy_executable() == str(on_path)


@pytest.mark.parametrize("which_result", [None, ""])
def test_empty_or_missing_which_falls_back_to_go_install(monkeypatch, fake_home, which_result):
    go_trivy = _put_go_trivy(fake_home)
    monkeypatch.setattr(trivy_scan.sys, "platform", "linux")
    monkeypatch.setattr(trivy_scan.shutil, "which", lambda name: which_result)

    assert trivy_scan._trivy_executable() == str(go_trivy)


@pytest.mark.parametrize("which_result", [None, ""])
def test_nothing_installed_falls_back_to_bare_name(monkeypatch, fake_home, which_result):
    monkeypatch.setattr(trivy_scan.sys, "platform", "linux")
    monkeypatch.setattr(trivy_scan.shutil, "which", lambda name: which_result)

    assert trivy_scan._trivy_executable() == "trivy"


def test_windows_go_install_uses_exe_suffix(monkeypatch, fake_home):
    go_trivy = _put_go_trivy(fake_home, "trivy.exe")
    monkeypatch.setattr(trivy_scan.sys, "platform", "win32")
    monkeypatch.setattr(trivy_scan.shutil, "which", lambda name: None)

    assert trivy_scan._trivy_executable() == str(go_trivy)


def test_windows_does_not_accept_extensionless_go_binary(monkeypatch, fake_home):
    _put_go_trivy(fake_home, "trivy")  # present, but not trivy.exe
    monkeypatch.setattr(trivy_scan.sys, "platform", "win32")
    monkeypatch.setattr(trivy_scan.shutil, "which", lambda name: None)

    assert trivy_scan._trivy_executable() == "trivy"


def test_a_directory_at_go_bin_is_not_an_executable(monkeypatch, fake_home):
    (fake_home / "go" / "bin" / "trivy").mkdir(parents=True)
    monkeypatch.setattr(trivy_scan.sys, "platform", "linux")
    monkeypatch.setattr(trivy_scan.shutil, "which", lambda name: None)

    assert trivy_scan._trivy_executable() == "trivy"
