"""Test that run_pip_audit_scan works without venv (using --disable-pip --no-deps)."""
import subprocess
import tempfile
from pathlib import Path
from unittest import mock

from dep_scan import run_pip_audit_scan


def test_run_pip_audit_scan_uses_disable_pip_flags(tmp_path: Path) -> None:
    """Verify that pip-audit is called with --disable-pip --no-deps flags."""
    (tmp_path / "requirements.txt").write_text("urllib3==1.26.4\n", encoding="utf-8")
    
    # Mock subprocess.run to capture the command
    captured_cmd = None
    
    def fake_run(cmd, **kwargs):
        nonlocal captured_cmd
        captured_cmd = cmd
        # Return a valid JSON response
        return mock.Mock(stdout='{"dependencies": []}', stderr='', returncode=0)
    
    with mock.patch('dep_scan.run', side_effect=fake_run):
        with mock.patch('dep_scan._is_self_scan', return_value=False):
            findings = run_pip_audit_scan(str(tmp_path))
    
    assert findings == []
    assert captured_cmd is not None, "run() was not called"
    # The fault: without --disable-pip --no-deps, pip-audit tries to create a venv
    # and fails on systems without python3-venv. With these flags it works.
    assert "--disable-pip" in captured_cmd, f"Expected --disable-pip in cmd: {captured_cmd}"
    assert "--no-deps" in captured_cmd, f"Expected --no-deps in cmd: {captured_cmd}"
