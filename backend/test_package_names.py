"""Tests for read_package_names from backend/package_names."""

import sys
from pathlib import Path
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from backend.package_names import read_package_names


def test_basic_requirements_and_package_json():
    """Test with requirements.txt, package.json, broken package.json, and node_modules."""
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp = Path(tmpdir)
        
        # Create requirements.txt
        req_file = tmp / "requirements.txt"
        req_file.write_text("requests>=2.0\nflask==1.1\n", encoding="utf-8")
        
        # Create package.json
        pkg_file = tmp / "package.json"
        pkg_file.write_text(
            '{"dependencies": {"lodash": "4.17.0", "react": "17.0.0"}, '
            '"devDependencies": {"test": "1.0.0"}}\n',
            encoding="utf-8"
        )
        
        # Create a broken package.json
        broken_pkg = tmp / "broken_package.json"
        broken_pkg.write_text("this is not valid json {{{\n", encoding="utf-8")
        
        # Create node_modules folder (should be skipped)
        node_modules = tmp / "node_modules"
        node_modules.mkdir()
        inner_req = node_modules / "requirements.txt"
        inner_req.write_text("express\n", encoding="utf-8")
        
        result = read_package_names(tmp)
        
        # Should find requests (pypi, line 1) and flask (pypi, line 2)
        pypi_packages = [r for r in result if r["ecosystem"] == "pypi"]
        assert len(pypi_packages) >= 2, f"Expected at least 2 pypi packages, got {len(pypi_packages)}"
        
        # Should find lodash and react (npm, dependencies) and test (npm, devDependencies)
        npm_packages = [r for r in result if r["ecosystem"] == "npm"]
        npm_names = [r["name"] for r in npm_packages]
        assert "lodash" in npm_names, f"Expected 'lodash' in {npm_names}"
        assert "react" in npm_names, f"Expected 'react' in {npm_names}"
        assert "test" in npm_names, f"Expected 'test' in {npm_names}"
        
        # Should NOT find express from node_modules
        assert "express" not in npm_names, f"Expected 'express' NOT in {npm_names}"
        
        # Check line numbers
        requests_entry = [r for r in pypi_packages if r["name"] == "requests"][0]
        flask_entry = [r for r in pypi_packages if r["name"] == "flask"][0]
        assert requests_entry["line"] == 1
        assert flask_entry["line"] == 2


def test_extras_and_markers_cut_off():
    """Test that extras and markers are cut off: requests[socks]>=2 ; python_version>"3" gives requests."""
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp = Path(tmpdir)
        (tmp / "requirements.txt").write_text('requests[socks]>=2 ; python_version>"3"\n', encoding="utf-8")
        result = read_package_names(tmp)
        assert len(result) == 1, f"Expected 1 result, got {len(result)}"
        assert result[0]["name"] == "requests", f"Expected 'requests', got {result[0]['name']}"
        assert result[0]["line"] == 1


def test_skip_invalid_versions_in_package_json():
    """Test package.json skips packages with invalid version prefixes."""
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp = Path(tmpdir)
        pkg_file = tmp / "package.json"
        pkg_file.write_text(
            '{"dependencies": '
            '{"normal-package": "1.0.0", '
            '"file-package": "file:../local", '
            '"link-package": "link:https://", '
            '"workspace-package": "workspace:*", '
            '"git-package": "git+https://", '
            '"http-package": "http://example.com"}, '
            '"devDependencies": {"normal-dev": "2.0.0"}}',
            encoding="utf-8"
        )
        result = read_package_names(tmp)
        npm_packages = [r for r in result if r["ecosystem"] == "npm"]
        npm_names = [r["name"] for r in npm_packages]
        assert "normal-package" in npm_names
        assert "normal-dev" in npm_names
        assert "file-package" not in npm_names
        assert "link-package" not in npm_names
        assert "workspace-package" not in npm_names
        assert "git-package" not in npm_names
        assert "http-package" not in npm_names


def test_broken_package_json_gives_nothing():
    """Test that a broken package.json gives nothing for that file and never raises."""
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp = Path(tmpdir)
        broken_pkg = tmp / "broken_package.json"
        broken_pkg.write_text("this is not valid json {{{\n", encoding="utf-8")
        
        good_pkg = tmp / "package.json"
        good_pkg.write_text(
            '{"dependencies": {"good-pkg": "1.0.0"}, "devDependencies": {}}',
            encoding="utf-8"
        )
        
        result = read_package_names(tmp)
        npm_packages = [r for r in result if r["ecosystem"] == "npm"]
        npm_names = [r["name"] for r in npm_packages]
        assert "good-pkg" in npm_names


def test_skip_comments_and_empty_lines():
    """Test that comments and empty lines are skipped in requirements files."""
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp = Path(tmpdir)
        (tmp / "requirements.txt").write_text(
            "# This is a comment\n\nrequests>=2.0\n\n# Another comment\nflask==1.1\n",
            encoding="utf-8"
        )
        result = read_package_names(tmp)
        pypi_packages = [r for r in result if r["ecosystem"] == "pypi"]
        npm_names = [r["name"] for r in pypi_packages]
        assert "requests" in npm_names
        assert "flask" in npm_names


def test_skip_directory_folders():
    """Test that node_modules, .git, .venv, venv are skipped."""
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp = Path(tmpdir)
        
        # Create requirements.txt at root
        req_file = tmp / "requirements.txt"
        req_file.write_text("requests>=2.0\n", encoding="utf-8")
        
        # Create node_modules with requirements.txt inside
        node_modules = tmp / "node_modules"
        node_modules.mkdir()
        inner_req = node_modules / "requirements.txt"
        inner_req.write_text("express\n", encoding="utf-8")
        
        # Create .venv with requirements.txt inside
        venv = tmp / ".venv"
        venv.mkdir()
        inner_venv_req = venv / "requirements.txt"
        inner_venv_req.write_text("numpy\n", encoding="utf-8")
        
        result = read_package_names(tmp)
        
        # Should only have requests, not express or numpy
        names = [r["name"] for r in result]
        assert "requests" in names
        assert "express" not in names
        assert "numpy" not in names


if __name__ == "__main__":
    test_basic_requirements_and_package_json()
    print("PASS: test_basic_requirements_and_package_json")
    test_extras_and_markers_cut_off()
    print("PASS: test_extras_and_markers_cut_off")
    test_skip_invalid_versions_in_package_json()
    print("PASS: test_skip_invalid_versions_in_package_json")
    test_broken_package_json_gives_nothing()
    print("PASS: test_broken_package_json_gives_nothing")
    test_skip_comments_and_empty_lines()
    print("PASS: test_skip_comments_and_empty_lines")
    test_skip_directory_folders()
    print("PASS: test_skip_directory_folders")
    print("\nALL TESTS PASSED!")
