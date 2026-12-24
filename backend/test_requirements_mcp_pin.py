"""Standalone regression check: mcp must stay on a fixed 1.x release.

Run directly: python test_requirements_mcp_pin.py
No pytest dependency -- same pattern as test_dep_scan.py.

Why this exists: semgrep hard-pins mcp==1.29.0, which has 5 known CVEs fixed
in 1.30.0. backend/uv.overrides.txt is what makes `uv pip install` ignore that
pin, so both files must agree or a fresh install silently reintroduces them.
"""

from pathlib import Path

from packaging.requirements import Requirement
from packaging.version import Version

BACKEND = Path(__file__).resolve().parent


def _mcp_spec(path: Path) -> Requirement:
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        req = Requirement(line)
        if req.name.lower() == "mcp":
            return req
    raise AssertionError(f"no mcp requirement in {path}")


for name in ("requirements.txt", "uv.overrides.txt"):
    req = _mcp_spec(BACKEND / name)
    assert req.specifier.contains(Version("1.30.0")), f"{name}: 1.30.0 must be allowed"
    assert not req.specifier.contains(Version("1.29.0")), f"{name}: vulnerable 1.29.0 must be excluded"
    assert not req.specifier.contains(Version("2.0.0")), f"{name}: mcp 2.x is not supported"

# The documented install command must actually apply the override.
readme = (BACKEND.parent / "README.md").read_text(encoding="utf-8")
assert "--overrides uv.overrides.txt" in readme, "README install command must pass the override"

print("test_requirements_mcp_pin: all checks passed (mcp fixed 1.x, override documented)")
