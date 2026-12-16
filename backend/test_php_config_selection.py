"""Test PHP config selection in scanner.run_scan.

Run directly: python test_php_config_selection.py
Tests that p/php is included when PHP files exist, excluded when they don't.
"""

import subprocess
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch, MagicMock

# Support running directly (python test_php_config_selection.py) and via pytest/unittest
try:
    from . import scanner
except ImportError:
    import scanner


def _mock_semgrep_result(returncode=0, stdout='{"results": []}'):
    """Create a mock subprocess.CompletedProcess for semgrep."""
    mock = MagicMock(spec=subprocess.CompletedProcess)
    mock.returncode = returncode
    mock.stdout = stdout
    mock.stderr = ""
    return mock


def test_php_config_included_when_php_files_exist():
    """When target contains *.php files, p/php should be in the semgrep configs."""
    with tempfile.TemporaryDirectory() as tmpdir:
        repo = Path(tmpdir)
        # Create a PHP file with unsanitized eval of $_GET
        php_file = repo / "vuln.php"
        php_file.write_text('<?php eval($_GET["cmd"]); ?>\n', encoding="utf-8")

        captured_configs = []

        def capture_cmd(*args, **kwargs):
            # Find --config arguments
            cmd = args[0] if args else kwargs.get("args", [])
            configs = []
            i = 0
            while i < len(cmd):
                if cmd[i] == "--config" and i + 1 < len(cmd):
                    configs.append(cmd[i + 1])
                i += 1
            captured_configs.extend(configs)
            return _mock_semgrep_result()

        with patch("subprocess.run", side_effect=capture_cmd):
            scanner.run_scan(str(repo))

        assert "p/php" in captured_configs, f"Expected p/php in configs, got {captured_configs}"
        print("PASS: p/php included when PHP files exist")


def test_php_config_excluded_when_no_php_files():
    """When target has no *.php files, p/php should NOT be in the semgrep configs."""
    with tempfile.TemporaryDirectory() as tmpdir:
        repo = Path(tmpdir)
        # Create only Python files
        py_file = repo / "safe.py"
        py_file.write_text('print("hello")\n', encoding="utf-8")

        captured_configs = []

        def capture_cmd(*args, **kwargs):
            cmd = args[0] if args else kwargs.get("args", [])
            configs = []
            i = 0
            while i < len(cmd):
                if cmd[i] == "--config" and i + 1 < len(cmd):
                    configs.append(cmd[i + 1])
                i += 1
            captured_configs.extend(configs)
            return _mock_semgrep_result()

        with patch("subprocess.run", side_effect=capture_cmd):
            scanner.run_scan(str(repo))

        assert "p/php" not in captured_configs, f"Did not expect p/php in configs, got {captured_configs}"
        print("PASS: p/php excluded when no PHP files exist")


def test_explicit_configs_not_modified():
    """When caller explicitly provides configs, PHP detection should not modify them."""
    with tempfile.TemporaryDirectory() as tmpdir:
        repo = Path(tmpdir)
        php_file = repo / "vuln.php"
        php_file.write_text('<?php eval($_GET["cmd"]); ?>\n', encoding="utf-8")

        captured_configs = []

        def capture_cmd(*args, **kwargs):
            cmd = args[0] if args else kwargs.get("args", [])
            configs = []
            i = 0
            while i < len(cmd):
                if cmd[i] == "--config" and i + 1 < len(cmd):
                    configs.append(cmd[i + 1])
                i += 1
            captured_configs.extend(configs)
            return _mock_semgrep_result()

        with patch("subprocess.run", side_effect=capture_cmd):
            scanner.run_scan(str(repo), configs=["p/security-audit"])

        assert captured_configs == ["p/security-audit"], f"Expected only explicit config, got {captured_configs}"
        print("PASS: explicit configs not modified by PHP detection")


def test_diff_scan_with_php_files():
    """Diff scan with changed PHP files should include p/php."""
    with tempfile.TemporaryDirectory() as tmpdir:
        repo = Path(tmpdir)
        # Create a PHP file
        php_file = repo / "vuln.php"
        php_file.write_text('<?php eval($_GET["cmd"]); ?>\n', encoding="utf-8")

        captured_configs = []

        def capture_cmd(*args, **kwargs):
            cmd = args[0] if args else kwargs.get("args", [])
            configs = []
            i = 0
            while i < len(cmd):
                if cmd[i] == "--config" and i + 1 < len(cmd):
                    configs.append(cmd[i + 1])
                i += 1
            captured_configs.extend(configs)
            return _mock_semgrep_result()

        with patch("subprocess.run", side_effect=capture_cmd):
            scanner.run_scan(str(repo), files=[str(php_file)])

        assert "p/php" in captured_configs, f"Expected p/php in configs for diff scan, got {captured_configs}"
        print("PASS: p/php included in diff scan when PHP files changed")


def test_diff_scan_without_php_files():
    """Diff scan with only non-PHP files should not include p/php."""
    with tempfile.TemporaryDirectory() as tmpdir:
        repo = Path(tmpdir)
        py_file = repo / "safe.py"
        py_file.write_text('print("hello")\n', encoding="utf-8")

        captured_configs = []

        def capture_cmd(*args, **kwargs):
            cmd = args[0] if args else kwargs.get("args", [])
            configs = []
            i = 0
            while i < len(cmd):
                if cmd[i] == "--config" and i + 1 < len(cmd):
                    configs.append(cmd[i + 1])
                i += 1
            captured_configs.extend(configs)
            return _mock_semgrep_result()

        with patch("subprocess.run", side_effect=capture_cmd):
            scanner.run_scan(str(repo), files=[str(py_file)])

        assert "p/php" not in captured_configs, f"Did not expect p/php in configs, got {captured_configs}"
        print("PASS: p/php excluded in diff scan when no PHP files changed")


def test_diff_scan_excludes_never_read_and_excluded_dir_php_files():
    """Diff scan with only never-read or excluded-dir PHP files should not include p/php."""
    with tempfile.TemporaryDirectory() as tmpdir:
        repo = Path(tmpdir)
        nm_php = repo / "node_modules" / "pkg" / "ignored.php"
        nm_php.parent.mkdir(parents=True)
        nm_php.write_text('<?php echo 1; ?>\n', encoding="utf-8")
        env_php = repo / ".env.php"
        env_php.write_text('<?php echo 2; ?>\n', encoding="utf-8")

        captured_configs = []

        def capture_cmd(*args, **kwargs):
            cmd = args[0] if args else kwargs.get("args", [])
            configs = []
            i = 0
            while i < len(cmd):
                if cmd[i] == "--config" and i + 1 < len(cmd):
                    configs.append(cmd[i + 1])
                i += 1
            captured_configs.extend(configs)
            return _mock_semgrep_result()

        with patch("subprocess.run", side_effect=capture_cmd):
            scanner.run_scan(str(repo), files=[str(nm_php), str(env_php)])

        assert "p/php" not in captured_configs, f"Did not expect p/php for never-read PHP files, got {captured_configs}"
        print("PASS: p/php excluded in diff scan when only never-read/excluded PHP files changed")


if __name__ == "__main__":
    test_php_config_included_when_php_files_exist()
    test_php_config_excluded_when_no_php_files()
    test_explicit_configs_not_modified()
    test_diff_scan_with_php_files()
    test_diff_scan_without_php_files()
    test_diff_scan_excludes_never_read_and_excluded_dir_php_files()
    print("\nAll PHP config selection tests passed!")
