"""Conftest for vuln-hunter proof tests.

Automatically sets VH_SEMGREP_BIN to the semgrep binary path,
so tests can be run via `pytest` without manual env var overrides.
"""

import os
import shutil
from pathlib import Path

REPO_ROOT = Path(__file__).parent  # backend/
SEMGREP_BIN = os.environ.get("VH_SEMGREP_BIN") or shutil.which("semgrep")

if SEMGREP_BIN:
    os.environ["VH_SEMGREP_BIN"] = SEMGREP_BIN
else:
    print("WARNING: VH_SEMGREP_BIN not set and semgrep not found on PATH")
