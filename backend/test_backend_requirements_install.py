"""Regression tests for card 1598: installable requirements and a complete image.

backend/requirements.txt asked for mcp>=1.30.0,<2 while semgrep hard-pins
mcp==1.29.0, so a fresh install could not resolve. vuln-hunter only calls
semgrep as a command, so semgrep now lives in its own pipx environment and the
backend requirements resolve on their own.
"""

import shutil
import subprocess
import sys
from pathlib import Path

TEST_DIR = Path(__file__).resolve().parent
REQ_PATH = TEST_DIR / "requirements.txt"
DOCKERFILE_PATH = TEST_DIR / "Dockerfile"


def _create_venv(venv):
    """Create a venv with pip, using uv when the system Python lacks ensurepip."""
    made = subprocess.run(
        [sys.executable, "-m", "venv", str(venv)], capture_output=True, timeout=120
    )
    if made.returncode == 0:
        return
    shutil.rmtree(venv, ignore_errors=True)
    if shutil.which("uv"):
        subprocess.run(["uv", "venv", "--seed", str(venv)], check=True, timeout=120)
        return
    raise AssertionError(
        "cannot create a venv with pip: " + made.stderr.decode(errors="replace")
    )


def test_backend_requirements_install_in_clean_environment(tmp_path):
    """Assert that backend/requirements.txt installs into a fresh venv.

    This test catches the semgrep/mcp version conflict: if semgrep were still
    in requirements.txt, pip would fail to resolve the dependency tree because
    semgrep hard-pins an older mcp than requirements asks for.
    """
    venv = tmp_path / "venv"
    _create_venv(venv)
    python = venv / ("Scripts/python.exe" if sys.platform == "win32" else "bin/python")
    subprocess.run(
        [
            str(python),
            "-m",
            "pip",
            "install",
            "-r",
            str(REQ_PATH),
        ],
        check=True,
        timeout=900,
    )


def test_dockerfile_keeps_scanners_and_isolates_semgrep():
    """The image must keep gitleaks/trivy and install semgrep on its own."""
    text = DOCKERFILE_PATH.read_text(encoding="utf-8")
    lines = [line.strip() for line in text.splitlines()]

    # gitleaks and trivy are Go binaries, not PyPI packages: keep installing them.
    assert any("gitleaks/gitleaks" in line and "-b /usr/local/bin" in line for line in lines), (
        "Dockerfile must install gitleaks into /usr/local/bin"
    )
    assert any("aquasecurity/trivy" in line and "-b /usr/local/bin" in line for line in lines), (
        "Dockerfile must install trivy into /usr/local/bin"
    )

    # semgrep is installed by pipx, with the version spec quoted: an unquoted
    # ">=1.90.0" would be shell redirection into a file named =1.90.0.
    assert 'pipx install "semgrep>=1.90.0"' in text
    assert "pipx install --no-cache-dir" not in text  # pipx has no such option
    assert "pipx install semgrep" not in text  # unquoted spec

    # pipx puts the semgrep shim in PIPX_BIN_DIR, so it must be on PATH.
    assert "\nENV PIPX_BIN_DIR=/usr/local/bin" in text
    assert text.index("PIPX_BIN_DIR=/usr/local/bin") < text.index('pipx install "semgrep'), (
        "PIPX_BIN_DIR must be set before pipx install"
    )

    # The backend itself is still installed from its requirements file.
    assert "pip install --no-cache-dir -r requirements.txt" in text

    # apt keeps its lists in /var/lib/apt/lists.
    assert "rm -rf /var/lib/apt/lists/*" in text
    assert "apt-lists" not in text

    # semgrep must not come back into the pip requirements: that is what made
    # the dependency list unresolvable.
    requirement_lines = [
        line.split("#", 1)[0].strip() for line in REQ_PATH.read_text(encoding="utf-8").splitlines()
    ]
    assert not any(line.lower().startswith("semgrep") for line in requirement_lines)
