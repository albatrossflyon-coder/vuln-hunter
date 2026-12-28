"""_resolve_folders must reject empty inputs with a clear message (card 2250)."""

import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, os.path.dirname(__file__))

import checkup


def test_empty_project_folder_rejected(tmp_path):
    out = tmp_path / "out"
    out.mkdir()
    with pytest.raises(ValueError, match="project folder is required"):
        checkup._resolve_folders("", str(out))


def test_empty_out_folder_rejected(tmp_path):
    proj = tmp_path / "proj"
    proj.mkdir()
    with pytest.raises(ValueError, match="output folder is required"):
        checkup._resolve_folders(str(proj), "")


def test_good_folders_still_resolve(tmp_path):
    proj = tmp_path / "proj"
    proj.mkdir()
    out = tmp_path / "out"
    p, o = checkup._resolve_folders(str(proj), str(out))
    assert p == proj.resolve()
    assert o == out.resolve()
