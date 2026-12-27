"""Persistent per-repo suppression list, so a finding marked "safe, don't flag
again" doesn't resurface on every re-scan. Stored as a small JSON file at the
root of the scanned target, analogous to a lockfile — not a database, since
this needs zero setup and travels with the repo if committed.

Fingerprint is content-based (rule + path + normalized matched code), not
line-number-based, so it survives unrelated edits shifting line numbers.
"""

import hashlib
import json
import os
import re
import stat
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

IGNORE_FILENAME = ".vulnhunter-ignore.json"


def fingerprint(finding: Dict[str, Any]) -> str:
    """Identity based on the exact matched vulnerable code only — not the
    padded display snippet — so edits *near* (not in) the finding don't
    change its identity. Falls back to `snippet` for older callers/tests
    that don't have `matched_code`."""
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
    per line, so cosmetic reformatting doesn't change the fingerprint."""
    lines = []
    for line in code.splitlines():
        lines.append(re.sub(r"^\s*\d+:\s", "", line).strip())
    return "\n".join(lines)


def _store_path(repo_path: str) -> Path:
    p = Path(repo_path)
    root = p if p.is_dir() else p.parent
    return root / IGNORE_FILENAME


def load_ignored(repo_path: str) -> Dict[str, Dict[str, Any]]:
    store = _store_path(repo_path)
    if not store.exists():
        return {}
    try:
        data = json.loads(store.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        # Unreadable (permissions), vanished between exists() and read, or
        # broken JSON: none of these may take down the caller.
        return {}
    if not isinstance(data, dict):
        return {}
    return data


def _validate_until(until: str) -> None:
    """Validate the `until` parameter. Must be empty string or a valid YYYY-MM-DD date.
    Raises ValueError if invalid, before anything is written.
    """
    if until == "":
        return  # valid: no expiry
    try:
        datetime.strptime(until, "%Y-%m-%d")
    except (ValueError, TypeError):
        raise ValueError(f"Invalid until date: {until!r}. Must be empty string or YYYY-MM-DD.")


def add_ignore(
    repo_path: str,
    fingerprint_id: str,
    rule_id: str = "",
    path: str = "",
    reason: str = "",
    until: str = "",
) -> str:
    until = until or ""
    _validate_until(until)
    store = _store_path(repo_path)
    ignored = load_ignored(repo_path)
    if store.exists():
        try:
            parsed = json.loads(store.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            parsed = None
        if not isinstance(parsed, dict):
            broken = store.with_name(store.name + ".broken")
            store.rename(broken)
            print(f"{store} did not hold a JSON object; moved it to {broken}")
            ignored = {}
    # Build the entry, including until only when given
    entry: Dict[str, Any] = {"rule_id": rule_id, "path": path, "reason": reason}
    if until:
        entry["until"] = until
    ignored[fingerprint_id] = entry
    tmp = store.with_name(store.name + ".tmp")
    tmp.write_text(json.dumps(ignored, indent=2), encoding="utf-8")
    try:
        os.chmod(tmp, stat.S_IMODE(store.stat().st_mode))
    except OSError:
        # No previous store (or it vanished): keep the temp file's own mode.
        pass
    os.replace(tmp, store)
    return fingerprint_id


def remove_ignore(repo_path: str, fingerprint_id: str) -> bool:
    ignored = load_ignored(repo_path)
    if fingerprint_id not in ignored:
        return False
    del ignored[fingerprint_id]
    _store_path(repo_path).write_text(json.dumps(ignored, indent=2), encoding="utf-8")
    return True


def filter_ignored(repo_path: str, findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Attach a stable `fingerprint` to every finding, and drop the ones already ignored.
    An entry whose `until` is before today (UTC) no longer hides the finding.
    An entry with no `until`, or one that is damaged in the file, keeps hiding as today.
    """
    ignored = load_ignored(repo_path)
    kept = []
    today = datetime.now(timezone.utc).date()
    for f in findings:
        fp = fingerprint(f)
        f["fingerprint"] = fp
        if fp not in ignored:
            kept.append(f)
        else:
            entry = ignored[fp]
            until_str = entry.get("until", "") if isinstance(entry, dict) else ""
            if until_str:
                try:
                    until_date = datetime.strptime(until_str, "%Y-%m-%d").date()
                    if until_date < today:
                        # until date has passed, so don't hide this finding
                        kept.append(f)
                        continue
                except (ValueError, TypeError):
                    # Damaged until date - keep hiding as today
                    kept.append(f)
                    continue
            # No until date, or until date is in the future, or damaged -> hide
            pass
    return kept
