"""Wraps semgrep as the ground-truth detection layer.

Deliberately not an LLM freeform vulnerability hunt — semgrep finds real,
rule-matched issues; the LLM layer (triage.py) only explains/prioritizes/
suggests fixes for findings that actually exist, grounded in the real code.
"""

import fnmatch
import json
import subprocess
import sys
import os
from pathlib import Path
from typing import Any, Dict, List

RULES_DIR = Path(__file__).parent / "rules"
DEFAULT_CONFIGS = [str(RULES_DIR / "custom-python-security.yml"), str(RULES_DIR / "custom-nodejs-security.yml"), "p/security-audit", "p/secrets"]
PHP_CONFIG = "p/php"

# Never read the *contents* of these, regardless of .gitignore state — the whole
# point of this tool is to avoid credentials ever reaching a snippet or the LLM.
NEVER_READ_PATTERNS = [
    ".env", ".env.*", "*.pem", "*.key", "*.pfx", "*.p12",
    "id_rsa", "id_rsa.pub", "id_ed25519", "id_ed25519.pub",
    "credentials.json", "secrets.json", "secrets.yml", "secrets.yaml",
    ".npmrc", ".git-credentials", "known_hosts",
]

# Vendor/build directories to skip entirely — checked against path *components*,
# not just the filename, since NEVER_READ_PATTERNS alone never matches a file
# merely because it lives inside one of these (path.name is the leaf, not the dir).
EXCLUDE_DIRS = {"node_modules", ".venv", "venv", "dist", "build", "__pycache__", ".git"}


def _has_php_files(target_path: str) -> bool:
    """Check if target_path contains any *.php files (recursively)."""
    root = Path(target_path)
    if not root.exists():
        return False
    for php_file in root.rglob("*.php"):
        if php_file.is_file() and not _is_never_read(php_file, root):
            return True
    return False


def _is_never_read(path: Path, project_folder: Path | None = None) -> bool:
    if any(fnmatch.fnmatch(path.name, pattern) for pattern in NEVER_READ_PATTERNS):
        return True
    # Only check EXCLUDE_DIRS that are within the project root
    if project_folder is not None:
        try:
            relative = path.relative_to(project_folder)
            parts = list(relative.parts)
        except ValueError:
            # Path is outside the project root, check all parts
            parts = list(path.parts)
    else:
        parts = list(path.parts)
    return any(part in EXCLUDE_DIRS for part in parts)


def _semgrep_executable() -> str:
    """Resolve semgrep.exe next to the current interpreter (works inside a venv)."""
    if not sys.executable:
        return "semgrep"  # sys.executable can be "" or None; Path(None) would raise
    candidate = Path(sys.executable).parent / ("semgrep.exe" if sys.platform == "win32" else "semgrep")
    return str(candidate) if candidate.exists() else "semgrep"


def get_changed_files(repo_path: str, base_ref: str = "HEAD") -> List[str]:
    """Files changed vs base_ref (a branch, tag, or commit SHA), as absolute paths.

    base_ref="HEAD" diffs against the last commit (i.e. uncommitted changes).
    Use a branch name (e.g. "main") to diff a feature branch for PR-style scans.

    `git diff` alone only reports changes to already-tracked files -- brand new,
    never-`git add`ed files are invisible to it by design. Since "scan what I'm
    about to commit" is the main use case, untracked files are unioned in too.
    """
    # base_ref comes from API callers: "--output=FILE" would make git write a file,
    # and a space would add options to gitleaks' --log-opts.
    if not base_ref or base_ref.startswith("-") or any(c.isspace() for c in base_ref):
        raise RuntimeError(f"'{base_ref}' is not a valid git ref")

    repo_root = Path(repo_path).resolve()

    # Use -z with --relative to get null-byte separated output that properly handles
    # accented filenames like café.py and filenames with spaces, without quote wrapping.
    # Combined -z --relative gives us null-byte separation WITH relative paths.
    diff_cmd = ["git", "-C", str(repo_root), "diff", "--name-only", "--diff-filter=ACMR", "-z", "--relative", base_ref]
    diff_result = subprocess.run(diff_cmd, stdin=subprocess.DEVNULL, capture_output=True, timeout=30)

    if diff_result.returncode != 0:
        raise RuntimeError(f"git diff failed (is this a git repo? is '{base_ref}' a valid ref?): {diff_result.stderr[:500]}")

    # Parse null-byte separated output - paths are already relative to repo_root thanks to --relative
    if diff_result.stdout:
        raw = diff_result.stdout
        # Handle both bytes and string output
        if isinstance(raw, bytes):
            parts = raw.split(b"\x00")
            diff_names = [p.decode("utf-8", errors="replace") for p in parts if p]
        else:
            diff_names = [n for n in raw.split("\x00") if n]
    else:
        diff_names = []

    # Also get untracked files with -z
    untracked_cmd = ["git", "-C", str(repo_root), "ls-files", "--others", "--exclude-standard", "-z"]
    untracked_result = subprocess.run(untracked_cmd, stdin=subprocess.DEVNULL, capture_output=True, timeout=30)

    if untracked_result.stdout:
        raw = untracked_result.stdout
        if isinstance(raw, bytes):
            parts = raw.split(b"\x00")
            untracked_names = [p.decode("utf-8", errors="replace") for p in parts if p]
        else:
            untracked_names = [n for n in raw.split("\x00") if n]
    else:
        untracked_names = []

    # Paths from -z --relative are already relative to repo_root, and
    # ls-files run with -C repo_root reports from repo_root too.
    all_names = sorted(set(diff_names) | set(untracked_names))

    # Fallback: if diff against HEAD gives nothing (already committed),
    # also check the last commit (HEAD~1). Use -z --relative for same
    # null-byte handling and relative paths.
    if base_ref == "HEAD" and not all_names:
        prev_cmd = ["git", "-C", str(repo_root), "diff", "--name-only", "--diff-filter=ACMR", "-z", "--relative", "HEAD~1"]
        prev_result = subprocess.run(prev_cmd, stdin=subprocess.DEVNULL, capture_output=True, timeout=30)
        if prev_result.returncode == 0 and prev_result.stdout:
            raw = prev_result.stdout
            if isinstance(raw, bytes):
                parts = raw.split(b"\x00")
                prev_names = [p.decode("utf-8", errors="replace") for p in parts if p]
            else:
                prev_names = [n for n in raw.split("\x00") if n]
            all_names = sorted(set(all_names) | set(prev_names))

    root = Path(repo_path)
    changed = []
    for line in all_names:
        # Do NOT strip - a filename may start or end with a space
        if not line:
            continue
        full_path = root / line
        if full_path.exists():  # skip deleted files, nothing to scan
            changed.append(str(full_path))
    return changed


def run_scan(target_path: str, configs: List[str] | None = None, files: List[str] | None = None) -> List[Dict[str, Any]]:
    """Run semgrep against target_path (or, if `files` is given, only those specific
    files — used for diff-only scans), return parsed findings with real code context.

    Sensitive files (NEVER_READ_PATTERNS) are excluded from the semgrep target
    selection itself, so their content is never read or matched in the first
    place — not just filtered out of the results afterward.
    """
    if files is not None and len(files) == 0:
        return []  # diff-only scan with zero changed files -> nothing to scan, not "scan everything"

    if configs is None:
        configs = list(DEFAULT_CONFIGS)
        if _has_php_files(target_path):
            configs.append(PHP_CONFIG)
    cmd = [_semgrep_executable(), "scan"]
    for config in configs:
        cmd += ["--config", config]
    for pattern in NEVER_READ_PATTERNS:
        cmd += ["--exclude", pattern]
    for dirname in EXCLUDE_DIRS:
        # EXCLUDE_DIRS was only ever used to filter results after the fact --
        # semgrep still crawled these directories on every full-repo scan.
        # Real cause of a "near-zero CPU, no progress" hang on repos with
        # large vendor/generated dirs (found live on kungfu-systems/kungfu).
        cmd += ["--exclude", dirname]
    cmd += files if files is not None else [target_path]
    internal_timeout = os.getenv("SEMGREP_INTERNAL_TIMEOUT", "30")
    cmd += ["--json", "--quiet", "--timeout", str(internal_timeout)]

    # stdin=DEVNULL: semgrep must never block waiting on stdin when spawned
    # from an MCP server, which may leave its own stdin in an odd state.
    proc_timeout = int(os.getenv("SEMGREP_PROCESS_TIMEOUT", "1800"))
    try:
        result = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=proc_timeout)
    except subprocess.TimeoutExpired as e:
        # semgrep timed out; attempt to parse any partial JSON it emitted and
        # return those findings rather than silently truncating. Also append a
        # synthetic finding to make the timeout explicit to the caller/UI.
        partial_stdout = getattr(e, "stdout", None)
        payload = None
        if partial_stdout:
            try:
                payload = json.loads(partial_stdout)
            except Exception:
                payload = None

        findings = []
        if payload and "results" in payload:
            for item in payload.get("results", []):
                if _is_never_read(Path(item["path"]), Path(target_path)):
                    continue
                findings.append(_enrich_with_source(item, target_path))

        findings.extend(_incomplete_findings(payload, target_path))
        findings.append(failed_scanner_finding(target_path, "semgrep",
            f"semgrep process exceeded the {proc_timeout}s timeout; partial results only"))

        return findings
    if result.returncode not in (0, 1):  # semgrep exits 1 when findings exist
        raise RuntimeError(f"semgrep failed: {result.stderr[:2000]}")

    payload = json.loads(result.stdout)
    findings = []
    for item in payload.get("results", []):
        # Defense in depth: skip even if something slipped past --exclude above.
        if _is_never_read(Path(item["path"]), Path(target_path)):
            continue
        findings.append(_enrich_with_source(item, target_path))
    findings.extend(_incomplete_findings(payload, target_path))
    return findings


def _enrich_with_source(item: Dict[str, Any], target_path: str | None = None) -> Dict[str, Any]:
    """Attach the real source snippet around the finding so triage is grounded in it."""
    path = Path(item["path"])
    start_line = item["start"]["line"]
    end_line = item["end"]["line"]

    snippet = ""
    matched_code = ""
    if path.is_file() and not _is_never_read(path, target_path):
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        context_start = max(0, start_line - 4)
        context_end = min(len(lines), end_line + 3)
        snippet = "\n".join(
            f"{i + 1}: {lines[i]}" for i in range(context_start, context_end)
        )
        # Just the matched lines, no padding — used for fingerprinting so that
        # unrelated edits near (not in) the vulnerable code don't change identity.
        matched_code = "\n".join(lines[max(0, start_line - 1) : end_line])

    return {
        "rule_id": item["check_id"],
        "path": str(path),
        "start_line": start_line,
        "end_line": end_line,
        "message": item["extra"]["message"],
        "severity": item["extra"].get("severity", "UNKNOWN"),
        "cwe": _as_string(item["extra"].get("metadata", {}).get("cwe")),
        "owasp": _as_string(item["extra"].get("metadata", {}).get("owasp")),
        "snippet": snippet,
        "matched_code": matched_code,
    }


def _as_string(value: Any) -> str | None:
    """Semgrep community rules return cwe/owasp as lists; custom rules return strings. Normalize."""
    if value is None:
        return None
    if isinstance(value, list):
        parts = [str(v) for v in value if v is not None]
        return "; ".join(part for part in parts if part) or None
    text = str(value)
    return text or None


def failed_scanner_finding(repo_path: str, name: str, error: str) -> Dict[str, Any]:
    return {"rule_id": f"scanner-failed.{name}", "path": str(Path(repo_path).resolve()),
            "start_line": 1, "end_line": 1,
            "message": f"{name} did not finish, so this scan is NOT complete.",
            "severity": "HIGH", "cwe": None, "owasp": None, "snippet": name,
            "matched_code": name, "explanation": error, "exploitability": "unknown",
            "suggested_fix": f"Fix what stopped {name} and scan again.",
            "finding_type": "scanner_failed"}

def _incomplete_findings(payload: Any, project: str) -> List[Dict[str, Any]]:
    if not isinstance(payload, dict) or not isinstance(payload.get("errors"), list):
        return []
    root = Path(project).resolve()
    errors = []
    for entry in payload["errors"]:
        if not isinstance(entry, dict) or entry.get("level") != "error":
            continue
        raw = entry.get("path")
        if not isinstance(raw, (str, dict)) or not raw:
            continue
        if isinstance(raw, dict):
            raw = raw.get("relative") or raw.get("uri") or raw.get("path")
        if not isinstance(raw, str) or not raw:
            continue
        path = Path(raw)
        try:
            address = path.resolve().relative_to(root).as_posix() if path.is_absolute() else path.as_posix()
        except (ValueError, OSError):
            address = path.name
        kind = entry.get("kind") or entry.get("type") or entry.get("message") or "unknown error"
        errors.append((address, str(kind)))
    if not errors:
        return []
    names = list(dict.fromkeys(path for path, _ in errors))
    return [{"rule_id": "scanner-incomplete.semgrep", "path": str(root), "start_line": 1, "end_line": 1,
             "message": f"semgrep scan is NOT complete: {len(names)} file(s) had errors: {', '.join(names[:10])}",
             "severity": "MEDIUM", "cwe": None, "owasp": None, "snippet": "", "matched_code": "",
             "explanation": "; ".join(dict.fromkeys(kind for _, kind in errors)),
             "finding_type": "scanner_failed"}]
