"""Proof script for Card 1568: vuln-hunter GitHub Action.

Runs the CI scan script locally on backend/test_sample, checks the SARIF
file content, verifies both exit codes (pass with clean code, fail with
vulnerable code), and validates the composite action metadata. No API key
needed - uses semgrep only.

Usage (run from the repo root):
    python backend/test_github_action_proof.py
"""

import atexit
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).parent.parent  # repo root
VH_CI = REPO_ROOT / "backend" / "vh_ci.py"
ACTION_DIR = REPO_ROOT / ".github" / "actions" / "vuln-hunter"
ACTION_YML = ACTION_DIR / "action.yml"

# Short list of actions this composite action is allowed to reference.
KNOWN_ACTIONS = {
    "actions/setup-python@v5",
    "github/codeql-action/upload-sarif@v3",
}

VULN_FILE = str(REPO_ROOT / "backend" / "test_sample" / "vulnerable.py")
CLEAN_FILE = str(REPO_ROOT / "backend" / "test_sample" / "clean.py")


def _get_semgrep_bin():
    """Get semgrep binary path from environment."""
    return os.environ.get("VH_SEMGREP_BIN", "")


def run_vh_ci(vuln_or_clean, fail_on="warning", sarif_out=None):
    """Run vh_ci.py and return (exit_code, sarif_doc, stdout, stderr)."""
    files = [VULN_FILE] if vuln_or_clean == "vuln" else [CLEAN_FILE]
    if sarif_out is None:
        tmp_dir = tempfile.mkdtemp(prefix="vh-proof-")
        atexit.register(shutil.rmtree, tmp_dir, ignore_errors=True)
        sarif_out = str(Path(tmp_dir) / "results.sarif")
    cmd = [
        sys.executable, str(VH_CI),
        "--repo-path", str(REPO_ROOT),
        "--files", *files,
        "--fail-on", fail_on,
        "--sarif-out", sarif_out,
    ]
    env = os.environ.copy()
    env["VH_SEMGREP_BIN"] = _get_semgrep_bin()
    result = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=300)
    try:
        with open(sarif_out, encoding="utf-8") as fh:
            sarif_doc = json.load(fh)
    except (OSError, json.JSONDecodeError):
        sarif_doc = None
    return result.returncode, sarif_doc, result.stdout, result.stderr


def secret_not_in_output(stdout, stderr, sarif_doc):
    """Verify that no found secret value appears in any output."""
    secret_patterns = ["sk-"]
    all_text = stdout + (stderr or "")
    if sarif_doc:
        all_text += json.dumps(sarif_doc)
    for pat in secret_patterns:
        if pat in all_text:
            return False
    return True


# action.yml metadata helpers ##################################################

def action_yaml_text():
    return ACTION_YML.read_text(encoding="utf-8")


def uses_references(text):
    """Every `uses:` value in action.yml, in file order."""
    pattern = r"^\s*-?\s*uses:\s*(\S+)\s*$"
    return [m.group(1) for m in re.finditer(pattern, text, re.MULTILINE)]


def input_block(text, name):
    """Lines belonging to a top-level input, without the input key itself."""
    block = []
    inside = False
    for line in text.splitlines():
        if re.match(rf"^  {re.escape(name)}:\s*$", line):
            inside = True
            continue
        if inside:
            if line.strip() and not line.startswith("    "):
                break
            block.append(line)
    return "\n".join(block)


# pytest-discovered tests #####################################################

# Test A: Vulnerable code should FAIL (exit 1)
def test_action_proof_vuln():
    """Vulnerable code should fail with exit 1 when fail-on warning."""
    exit_code_a, sarif_a, stdout_a, stderr_a = run_vh_ci("vuln", fail_on="warning")
    print(f"Test A (vulnerable + fail-on warning): exit_code={exit_code_a}")

    if exit_code_a != 1:
        print(f"FAIL: expected exit 1, got {exit_code_a}", file=sys.stderr)
        sys.exit(1)

    # Verify SARIF is valid JSON 2.1.0
    assert sarif_a is not None, "SARIF could not be parsed"
    assert sarif_a.get("$schema", "").startswith("https://"), "Missing schema"
    assert sarif_a.get("version") == "2.1.0", f"Wrong SARIF version: {sarif_a.get('version')}"
    results = sarif_a["runs"][0]["results"]
    assert len(results) >= 1, f"Expected at least 1 finding, got {len(results)}"

    # Verify findings have correct levels (error/warning; no 'note' only)
    levels = [r.get("level", "note") for r in results]
    assert "error" in levels, f"Expected at least one 'error' level finding, got {levels}"

    # Never print a found secret - check outputs are clean
    assert secret_not_in_output(stdout_a, stderr_a, sarif_a), "Secret value detected in output!"

    # Verify each result has required fields
    for r in results:
        assert "ruleId" in r, "Missing ruleId in result"
        assert "level" in r, "Missing level in result"
        assert "locations" in r, "Missing locations in result"
        # SARIF must not include snippet/matched_code that contains secret
        props = r.get("properties", {})
        assert "matched_code" not in props, "SARIF result contains matched_code!"
        assert "snippet" not in props, "SARIF result contains snippet!"


# Test B: Clean code should PASS (exit 0)
def test_action_proof_clean():
    """Clean code should pass with exit 0 when fail-on warning."""
    exit_code_b, sarif_b, stdout_b, stderr_b = run_vh_ci("clean", fail_on="warning")
    print(f"Test B (clean + fail-on warning): exit_code={exit_code_b}")

    if exit_code_b != 0:
        print(f"FAIL: expected exit 0, got {exit_code_b}", file=sys.stderr)
        print(f"  stdout: {stdout_b[:200]}", file=sys.stderr)
        print(f"  stderr: {stderr_b[:200]}", file=sys.stderr)
        if sarif_b:
            print(f"  SARIF: {json.dumps(sarif_b, indent=2)[:500]}", file=sys.stderr)
        sys.exit(1)

    # Verify SARIF has no results
    assert sarif_b is not None
    results_b = sarif_b["runs"][0]["results"]
    assert len(results_b) == 0, f"Expected 0 findings for clean code, got {len(results_b)}"


# Test C: vulnerable + fail-on error should still fail
def test_action_proof_vuln_error():
    """Vulnerable code should fail with exit 1 when fail-on error."""
    exit_code_c, _, _, _ = run_vh_ci("vuln", fail_on="error")
    print(f"Test C (vulnerable + fail-on error): exit_code={exit_code_c}")
    # With 2 ERROR-level findings, fail-on error should still fail
    assert exit_code_c == 1, f"Expected exit 1 for fail-on error with ERROR findings, got {exit_code_c}"


# Test D: clean + fail-on note should pass
def test_action_proof_clean_note():
    """Clean code should pass with exit 0 when fail-on note."""
    exit_code_d, _, _, _ = run_vh_ci("clean", fail_on="note")
    print(f"Test D (clean + fail-on note): exit_code={exit_code_d}")
    assert exit_code_d == 0, "Expected exit 0 for clean + fail-on note"


# Test E: action.yml only references known actions
def test_action_metadata_uses_known_actions():
    """Every uses: line must be a known, existing action reference."""
    uses = uses_references(action_yaml_text())
    assert uses, "action.yml has no uses: lines"
    unknown = sorted({u for u in uses if u not in KNOWN_ACTIONS})
    assert not unknown, f"unknown action reference(s): {unknown}"
    assert "github/codeql-action/upload-sarif@v3" in uses, (
        "SARIF upload must use github/codeql-action/upload-sarif@v3"
    )


# Test F: fail-on input is a plain composite-action input
def test_action_metadata_fail_on_input_is_valid():
    """fail-on must not use type/options and must document the real values."""
    block = input_block(action_yaml_text(), "fail-on")
    assert block, "fail-on input not found in action.yml"
    assert "type:" not in block, f"fail-on input must not declare type:\n{block}"
    assert "options:" not in block, f"fail-on input must not declare options:\n{block}"
    assert 'default: "warning"' in block, f"unexpected fail-on default:\n{block}"
    assert "note | warning | error" in block, (
        f"fail-on description must list note | warning | error:\n{block}"
    )


# Test G: scanner script resolves from the action's own folder
def test_action_metadata_script_path_resolves_from_action_folder():
    """The action must run vh_ci.py from $GITHUB_ACTION_PATH, not the customer checkout."""
    text = action_yaml_text()
    assert "$GITHUB_ACTION_PATH/../../../backend/vh_ci.py" in text, (
        "action.yml must run vh_ci.py from $GITHUB_ACTION_PATH/../../../backend/vh_ci.py"
    )
    assert "$REPO_PATH/backend/vh_ci.py" not in text, (
        "action.yml must not run vh_ci.py from the customer checkout"
    )
    resolved = (ACTION_DIR / "../../../backend/vh_ci.py").resolve()
    assert resolved == VH_CI.resolve(), f"{resolved} != {VH_CI.resolve()}"
    assert resolved.is_file(), f"script not found from action folder: {resolved}"


# Test H: invalid fail-on is rejected by vh_ci.py, not by the YAML
def test_action_proof_rejects_invalid_fail_on():
    """vh_ci.py must refuse a fail-on value outside note | warning | error."""
    cmd = [
        sys.executable, str(VH_CI),
        "--repo-path", str(REPO_ROOT),
        "--fail-on", "MEDIUM",
        "--sarif-out", os.devnull,
    ]
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    assert result.returncode == 2, (
        f"Expected argparse exit 2 for invalid fail-on, got {result.returncode}: {result.stderr}"
    )
    assert "invalid choice" in result.stderr.lower(), result.stderr


# Detached-checkout integration proof ##########################################
#
# actions/checkout gives the job a detached HEAD and a remote-tracking
# origin/<base> ref, not a local branch named <base>. These tests build a bare
# repository with main plus feature branches, clone it the way checkout does
# (only origin/main fetched), and run the real shell block from action.yml.

CLEAN_SOURCE = (REPO_ROOT / "backend" / "test_sample" / "clean.py").read_text(encoding="utf-8")
VULN_SOURCE = (REPO_ROOT / "backend" / "test_sample" / "vulnerable.py").read_text(encoding="utf-8")


def _git(cwd, *args, check=True):
    result = subprocess.run(
        ["git", *args], cwd=str(cwd), capture_output=True, text=True, timeout=120
    )
    if check and result.returncode != 0:
        raise AssertionError(
            f"git {' '.join(args)} failed ({result.returncode}): {result.stderr}"
        )
    return result


def action_scan_shell():
    """The shell block of the scan step in action.yml, de-indented."""
    text = action_yaml_text()
    marker = "        SARIF_OUT="
    idx = text.index(marker)
    run_start = text.rindex("      run: |\n", 0, idx)
    run_end = text.index("      shell: bash", idx)
    block = text[run_start + len("      run: |\n"):run_end]
    lines = []
    for line in block.splitlines():
        if line.startswith("        "):
            lines.append(line[8:])
        elif not line.strip():
            lines.append("")
        else:
            lines.append(line)
    script = "\n".join(lines)
    assert "GITHUB_ACTION_PATH" in script, "scan shell must use GITHUB_ACTION_PATH"
    return script


def build_pr_fixture(tmp_path):
    """Bare origin with main plus bad, clean and no-change branches."""
    bare = tmp_path / "origin.git"
    _git(tmp_path, "init", "-q", "--bare", "-b", "main", str(bare))
    seed = tmp_path / "seed"
    _git(tmp_path, "init", "-q", "-b", "main", str(seed))
    _git(seed, "config", "user.email", "proof@example.test")
    _git(seed, "config", "user.name", "proof")
    (seed / "clean.py").write_text(CLEAN_SOURCE, encoding="utf-8")
    (seed / "known_vulnerable.py").write_text(VULN_SOURCE, encoding="utf-8")
    _git(seed, "add", "-A")
    _git(seed, "commit", "-q", "-m", "base")
    _git(seed, "remote", "add", "origin", str(bare))
    _git(seed, "push", "-q", "origin", "main")
    main_sha = _git(seed, "rev-parse", "HEAD").stdout.strip()

    _git(seed, "checkout", "-q", "-b", "bad", main_sha)
    (seed / "vulnerable.py").write_text(VULN_SOURCE, encoding="utf-8")
    _git(seed, "add", "-A")
    _git(seed, "commit", "-q", "-m", "add a vulnerable file")
    _git(seed, "push", "-q", "origin", "bad")

    _git(seed, "checkout", "-q", "-b", "clean", main_sha)
    (seed / "clean.py").write_text(
        CLEAN_SOURCE + "\n\ndef extra_helper():\n    return 1\n", encoding="utf-8"
    )
    _git(seed, "add", "-A")
    _git(seed, "commit", "-q", "-m", "harmless clean change")
    _git(seed, "push", "-q", "origin", "clean")
    return bare


def checkout_like_github(bare, ref, dest):
    """Clone with only origin/main fetched, then detached HEAD at ref."""
    _git(dest.parent, "clone", "-q", "--single-branch", "--branch", "main", str(bare), str(dest))
    if ref == "main":
        _git(dest, "checkout", "-q", "--detach", "origin/main")
    else:
        _git(dest, "fetch", "-q", "origin", ref)
        _git(dest, "checkout", "-q", "--detach", "FETCH_HEAD")
    _git(dest, "branch", "-D", "main")
    remotes = _git(dest, "for-each-ref", "--format=%(refname)", "refs/remotes").stdout.split()
    real_remotes = [r for r in remotes if r != "refs/remotes/origin/HEAD"]
    assert real_remotes == ["refs/remotes/origin/main"], f"unexpected remote refs: {remotes}"
    assert _git(dest, "rev-parse", "--verify", "main", check=False).returncode != 0, (
        "local main must not exist, like actions/checkout"
    )


def run_action_scan(checkout, base_ref="", fail_on="warning", input_base_ref=""):
    """Run action.yml's scan shell with the same variables the action gets."""
    sarif_path = checkout / "vuln-hunter.sarif"
    if sarif_path.exists():
        sarif_path.unlink()
    env = os.environ.copy()
    env.update({
        "GITHUB_ACTION_PATH": str(ACTION_DIR),
        "GITHUB_WORKSPACE": str(checkout),
        "REPO_PATH": str(checkout),
        "BASE_REF": base_ref,
        "INPUT_BASE_REF": input_base_ref,
        "FAIL_ON": fail_on,
    })
    result = subprocess.run(
        ["bash", "-c", action_scan_shell()],
        env=env, capture_output=True, text=True, timeout=300,
    )
    sarif_doc = None
    if sarif_path.exists():
        sarif_doc = json.loads(sarif_path.read_text(encoding="utf-8"))
    return result, sarif_doc


def test_action_shell_fails_on_vulnerable_changed_file(tmp_path):
    """Detached checkout, only origin/main: a bad changed file must exit 1 with SARIF."""
    bare = build_pr_fixture(tmp_path)
    checkout = tmp_path / "bad-checkout"
    checkout_like_github(bare, "bad", checkout)
    result, sarif_doc = run_action_scan(checkout, base_ref="main")
    output = result.stdout + result.stderr
    assert "Cannot find base ref" not in output, output
    assert result.returncode == 1, f"expected exit 1, got {result.returncode}: {output}"
    assert sarif_doc is not None, "SARIF file was not written"
    assert len(sarif_doc["runs"][0]["results"]) >= 1, "expected at least one finding"


def test_action_shell_passes_on_clean_changed_file(tmp_path):
    """Detached checkout, only origin/main: a clean changed file must exit 0."""
    bare = build_pr_fixture(tmp_path)
    checkout = tmp_path / "clean-checkout"
    checkout_like_github(bare, "clean", checkout)
    result, sarif_doc = run_action_scan(checkout, base_ref="main")
    output = result.stdout + result.stderr
    assert result.returncode == 0, f"expected exit 0, got {result.returncode}: {output}"
    assert sarif_doc is not None, "SARIF file was not written"
    assert sarif_doc["runs"][0]["results"] == [], "expected no findings for clean code"


def test_action_shell_passes_when_no_files_changed(tmp_path):
    """Detached checkout at main: an empty changed-file list must pass and say so."""
    bare = build_pr_fixture(tmp_path)
    checkout = tmp_path / "nochange-checkout"
    checkout_like_github(bare, "main", checkout)
    result, sarif_doc = run_action_scan(checkout, base_ref="main")
    output = result.stdout + result.stderr
    assert result.returncode == 0, f"expected exit 0, got {result.returncode}: {output}"
    assert "No changed files" in output, output
    assert sarif_doc is not None, "SARIF file was not written"
    assert sarif_doc["runs"][0]["results"] == [], "expected no findings"


def test_action_shell_reports_missing_base_ref(tmp_path):
    """A base ref that cannot be resolved must fail clearly instead of running a bogus diff."""
    bare = build_pr_fixture(tmp_path)
    checkout = tmp_path / "missing-checkout"
    checkout_like_github(bare, "main", checkout)
    result, _ = run_action_scan(checkout, base_ref="does-not-exist")
    output = result.stdout + result.stderr
    assert result.returncode == 2, f"expected exit 2, got {result.returncode}: {output}"
    assert "Cannot find base ref origin/does-not-exist" in output, output


# Test I: SARIF upload only runs when the scan actually wrote the file
def test_action_metadata_upload_is_guarded_by_sarif_file():
    """A scan error leaves no SARIF file, so upload must be gated on hashFiles."""
    text = action_yaml_text()
    start = text.index("- name: Upload SARIF to Code Scanning")
    tail = text[start:]
    next_step = tail.find("\n    - ", 1)
    block = tail if next_step == -1 else tail[:next_step]
    assert "hashFiles('vuln-hunter.sarif')" in block, (
        f"upload step must be guarded by hashFiles for the SARIF output:\n{block}"
    )
    assert "if: always()\n" not in block, (
        f"upload step must not run unconditionally:\n{block}"
    )
