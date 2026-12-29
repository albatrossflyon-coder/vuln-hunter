"""Persistent per-repo suppression list, so a finding marked "safe, don't flag
again" doesn't resurface on every re-scan. Stored as a small JSON file at the
root of the scanned target, analogous to a lockfile - not a database, since
this needs zero setup and travels with the repo if committed.
Fingerprint is content-based (rule + path + normalized matched code), not
line-number-based, so it survives unrelated edits shifting line numbers.
"""
import hashlib
import json
import os
import re
import stat
import shutil
import tempfile
from pathlib import Path
from typing import Any, Dict, List

IGNORE_FILENAME = ".vulnhunter-ignore.json"


def fingerprint(finding: Dict[str, Any]) -> str:
    """Identity based on the exact matched vulnerable code only - not the
    padded display snippet - so edits *near* (not in) the finding don't
    change its identity. Falls back to `snippet` for older callers/tests
    that don't have `matched_code`.
    """
    code = finding.get("matched_code") or finding.get("snippet", "")
    rule_id = finding.get("rule_id", "")
    path = finding.get("path", "")
    if (
        rule_id.startswith("gitleaks.")
        or finding.get("finding_type") == "secret_leak"
        or str(code).strip().upper() == "REDACTED"
    ) and finding.get("start_line") is not None:
        basis = f"{rule_id}|{path}|{finding['start_line']}|{_normalize(code)}"
    else:
        basis = f"{rule_id}|{path}|{_normalize(code)}"
    return hashlib.sha256(basis.encode("utf-8")).hexdigest()[:16]


def _normalize(code: str) -> str:
    """Strip 'N: ' line-number prefixes (if present) and surrounding whitespace
    per line, so cosmetic reformatting doesn't change the fingerprint.
    """
    lines = []
    for line in code.splitlines():
        lines.append(re.sub(r"^\s*\d+:\s", "", line).strip())
    return "\n".join(lines)


def _store_path(repo_path: str) -> Path:
    p = Path(repo_path)
    root = p if p.is_dir() else p.parent
    return root / IGNORE_FILENAME


def _keep_broken_store(store: Path) -> None:
    """Keep an unreadable store beside itself, so the entries it still holds
    are not lost when a later write replaces it. Best effort only: when the
    store cannot be read or copied (permissions, or it vanished meanwhile),
    load_ignored must still return an empty list instead of raising.
    """
    backup = store.with_name(store.name + ".broken")
    try:
        if backup.exists() and backup.read_bytes() == store.read_bytes():
            return
    except OSError:
        pass
    try:
        shutil.copy2(store, backup)
    except OSError:
        return
    print(f"warning: {store.name} could not be read; kept a copy at {backup.name}")


def _write_ignored(repo_path: str, ignored: Dict[str, Dict[str, Any]]) -> None:
    """Write the store atomically: a stop in the middle leaves the old file."""
    store = _store_path(repo_path)
    fd, tmp = tempfile.mkstemp(dir=store.parent, prefix=store.name + ".", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(ignored, indent=2))
            fh.flush()
            os.fsync(fh.fileno())
        try:
            os.chmod(tmp, stat.S_IMODE(store.stat().st_mode))
        except OSError:
            # No previous store (or it vanished): keep mkstemp's private mode.
            pass
        os.replace(tmp, store)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def load_ignored(repo_path: str) -> Dict[str, Dict[str, Any]]:
    store = _store_path(repo_path)
    if not store.exists():
        return {}
    try:
        ignored = json.loads(store.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        _keep_broken_store(store)
        return {}
    # Non-dict JSON (e.g. [], null, "") would violate the return type and crash callers
    if not isinstance(ignored, dict):
        _keep_broken_store(store)
        return {}
    return ignored


def add_ignore(repo_path: str, fingerprint_id: str, rule_id: str = "", path: str = "", reason: str = "") -> str:
    ignored = load_ignored(repo_path)
    ignored[fingerprint_id] = {"rule_id": rule_id, "path": path, "reason": reason}
    _write_ignored(repo_path, ignored)
    return fingerprint_id


def remove_ignore(repo_path: str, fingerprint_id: str) -> bool:
    ignored = load_ignored(repo_path)
    if fingerprint_id not in ignored:
        return False
    del ignored[fingerprint_id]
    _write_ignored(repo_path, ignored)
    return True


def filter_ignored(repo_path: str, findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Attach a stable `fingerprint` to every finding, and drop the ones already ignored."""
    ignored = load_ignored(repo_path)
    kept = []
    for f in findings:
        fp = fingerprint(f)
        f["fingerprint"] = fp
        if fp not in ignored:
            kept.append(f)
    return kept
