"""Test that gitleaks diff scan finds keys in range but not outside.

Two layers:
- No gitleaks binary required: assert run_diff_scan passes base_ref..HEAD to
  run_gitleaks_scan (the commit-range scoping this card is about).
- When gitleaks IS on PATH: live check that an in-range key is found and an
  out-of-range key is not.

Fails on the old code (10b2d80) because run_diff_scan ignored base_ref and
hardcoded _compute_commit_range, which produced an empty or wrong range.
"""
import hashlib
import subprocess
from pathlib import Path

import pytest

import all_scanners
import gitleaks


def _git_init(tmp_dir: Path) -> None:
    subprocess.run(["git", "init", "-q"], cwd=tmp_dir, capture_output=True)
    subprocess.run(["git", "config", "user.email", "test@test.com"], cwd=tmp_dir, capture_output=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=tmp_dir, capture_output=True)


def _git_write_and_commit(tmp_dir: Path, path: str, content: str, message: str) -> str:
    (tmp_dir / path).write_text(content)
    subprocess.run(["git", "add", path], cwd=tmp_dir, capture_output=True)
    subprocess.run(["git", "commit", "-q", "-m", message], cwd=tmp_dir, capture_output=True)
    return subprocess.run(["git", "rev-parse", "HEAD"], cwd=tmp_dir, capture_output=True, text=True).stdout.strip()


def _fake_key(seed: str) -> str:
    # Made at run time: random enough for gitleaks to notice, and no key sits in this file.
    return hashlib.sha1(seed.encode()).hexdigest()


def _git_rev(tmp_dir: Path, ref: str) -> str:
    return subprocess.run(["git", "rev-parse", ref], cwd=tmp_dir, capture_output=True, text=True).stdout.strip()


@pytest.fixture
def test_git_repo(tmp_path: Path) -> Path:
    _git_init(tmp_path)
    yield tmp_path


def test_diff_scan_passes_commit_range_to_gitleaks(tmp_path, monkeypatch: pytest.MonkeyPatch) -> None:
    """run_diff_scan must scope gitleaks to base_ref..HEAD, not HEAD..HEAD.

    Fails on old code: run_diff_scan either never called run_gitleaks_scan
    with a commit_range, or the range was derived from a commit-count
    heuristic instead of the caller's base_ref.
    """
    base_ref = "origin/master"
    captured: dict = {}

    def fake_gitleaks(repo_path, commit_range=None):
        captured["commit_range"] = commit_range
        return []

    monkeypatch.setattr(all_scanners, "run_gitleaks_scan", fake_gitleaks)
    monkeypatch.setattr(all_scanners, "run_scan", lambda *a, **k: [])
    monkeypatch.setattr(all_scanners, "triage_all", lambda f: f)
    monkeypatch.setattr(all_scanners, "run_pip_audit_scan", lambda p: [])
    monkeypatch.setattr(all_scanners, "run_trivy_scan", lambda p: [])

    all_scanners.run_diff_scan(str(tmp_path), ["requirements.txt"], base_ref=base_ref)

    assert captured.get("commit_range") == f"{base_ref}..HEAD", (
        f"expected commit_range {base_ref!r}..HEAD, got {captured.get('commit_range')!r}"
    )


def test_default_base_ref_checks_the_last_commit(tmp_path, monkeypatch: pytest.MonkeyPatch) -> None:
    """HEAD..HEAD is empty, so the default looks at the last commit."""
    captured: dict = {}

    def fake_gitleaks(repo_path, commit_range=None):
        captured["commit_range"] = commit_range
        return []

    monkeypatch.setattr(all_scanners, "run_gitleaks_scan", fake_gitleaks)
    monkeypatch.setattr(all_scanners, "run_scan", lambda *a, **k: [])
    monkeypatch.setattr(all_scanners, "triage_all", lambda f: f)
    monkeypatch.setattr(all_scanners, "run_pip_audit_scan", lambda p: [])
    monkeypatch.setattr(all_scanners, "run_trivy_scan", lambda p: [])

    all_scanners.run_diff_scan(str(tmp_path), [])

    assert captured.get("commit_range") == "-1 HEAD"


def test_diff_scan_finds_key_in_range_not_outside(test_git_repo: Path) -> None:
    """Live gitleaks check (skipped when gitleaks not on PATH): a key added
    inside base..HEAD is found; one added before base is not."""
    if gitleaks._gitleaks_executable() is None:
        pytest.skip("gitleaks not on PATH -- live in-range check unavailable")

    # Commit OUTSIDE the range: fake key, then capture base hash
    base = _git_write_and_commit(
        test_git_repo, "old.txt", f'api_key = "{_fake_key("old")}"\n', "old secret"
    )

    # Commit INSIDE the range: a different fake key
    _git_write_and_commit(
        test_git_repo, "new.txt", f'api_key = "{_fake_key("new")}"\n', "new secret"
    )

    findings = gitleaks.run_gitleaks_scan(str(test_git_repo), commit_range=f"{base}..HEAD")

    matched_files = [f["path"] for f in findings]
    new_file = str((test_git_repo / "new.txt").resolve())
    old_file = str((test_git_repo / "old.txt").resolve())

    assert new_file in matched_files, f"new.txt (in range) should be found, got {matched_files}"
    assert old_file not in matched_files, f"old.txt (out of range) should NOT be found, got {matched_files}"
    for f in findings:
        assert "REDACTED" in f.get("matched_code", ""), (
            f"secret value must be redacted, got {f.get('matched_code')!r}"
        )


def test_semgrep_still_scans_only_the_changed_files(tmp_path, monkeypatch) -> None:
    seen = {}
    monkeypatch.setattr(all_scanners, "run_gitleaks_scan", lambda *a, **k: [])
    monkeypatch.setattr(all_scanners, "run_scan", lambda repo, files=None: seen.update(files=files) or [])
    monkeypatch.setattr(all_scanners, "triage_all", lambda f: f)
    all_scanners.run_diff_scan(str(tmp_path), ["a.py"], base_ref="main")
    assert seen["files"] == ["a.py"]
    assert all_scanners.diff_scanners_invoked(["a.py"]) == ["semgrep", "gitleaks"]


@pytest.mark.parametrize("ref", ["--output=owned.txt", "main --all", "", "-1"])
def test_a_base_ref_cannot_carry_git_options(test_git_repo, ref) -> None:
    import scanner
    _git_write_and_commit(test_git_repo, "a.txt", "a", "a")
    with pytest.raises(RuntimeError):
        scanner.get_changed_files(str(test_git_repo), ref)
    assert not (test_git_repo / "owned.txt").exists()
