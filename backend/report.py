"""Generate a self-contained HTML customer report from saved scan results.

Card 1552: one clean HTML report a paying customer can read. For each
finding: what is wrong in plain words, how bad it is and why, the file and
line, the fix, and proof. Proof has exactly two states only:

  * "Fixed, checked again on DATE at commit X" -- only when a second scan no
    longer finds that finding (never claim fixed without that second scan).
  * "Still open".

Top of the page: counts by severity, what was scanned, and what was NOT
checked. Any key or password found is masked. Everything taken from the
customer's code is HTML-escaped. No new packages, no model call -- it reads
only what the scan pipeline already saves.
"""

from __future__ import annotations

import hashlib
import html
import re
from collections import Counter, defaultdict, deque
from pathlib import Path
from typing import Any, Iterable, Optional

# A key/password/token value looks like:  api_key = "abc123"  or  password=abc123
_SECRET_RE = re.compile(
    r"(?i)\b(api[_-]?key|secret|token|password|passwd|pwd|access[_-]?key)\b(\s*[:=]\s*)(['\"]?)([^'\"]{1,})\3"
)

_SECRET_ENV_RE = re.compile(r"(?i)\b(api[_-]?key|secret|token|password|passwd|pwd)\b(\s*[:=]\s*)(\S{6,})")

# JSON key-value pairs like "password": "value" or "secret": 'value'
_JSON_SECRET_RE = re.compile(
    r'(?i)("(?:api[_-]?key|secret|token|password|passwd|pwd|access[_-]?key)"\s*:\s*)(?:"[^"]*"|\'[^\']*\')'
)

# Web addresses with user:pass@host like http://user:pass@host
_URL_CRED_RE = re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://)[^/\s:@]*(?::[^@\s/]+)?@")

# Authorization: Bearer token
_AUTH_BEARER_RE = re.compile(r"(?i)Authorization\s*:\s*Bearer\s+\S+")

# DB_PASSWORD=value, GITHUB_TOKEN=value, AWS_SECRET_ACCESS_KEY=value style
_SERVICE_PASS_RE = re.compile(
    r"(?i)\b([A-Z0-9_]*(?:SECRET_KEY|SECRET_ACCESS_KEY|PASSWORD|PASSWD|SECRET|TOKEN|API_KEY|ACCESS_KEY))\s*[:=]\s*(\S+)"
)

# Bare token patterns (ghp_, github_pat_, AKIA, sk-, xox)
BARE_KEY_PATTERNS = [
    r'ghp_[a-zA-Z0-9]+',
    r'github_pat_[a-zA-Z0-9_-]+',
    r'AKIA[a-zA-Z0-9]+',
    r'sk-[a-zA-Z0-9]+',
    r'xox[padb]-[a-zA-Z0-9-]+',
]


_SEV_MAP = {"ERROR": "HIGH", "WARNING": "MEDIUM"}

_SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}

# Human descriptions of each scanner, for the "what was scanned" section.
_SCANNER_LABELS = {
    "semgrep": "Static code analysis (semgrep)",
    "gitleaks": "Secrets committed to git history (gitleaks)",
    "pip-audit": "Known CVEs in Python dependencies (pip-audit)",
    "trivy": "Known CVEs in dependency lockfiles (trivy)",
    "ai-reasoning": "AI business-logic review (ai-reasoning)",
}


_KNOWN_SCANNERS = ("semgrep", "gitleaks", "pip-audit", "trivy", "ai-reasoning")


def _severity(f: dict[str, Any]) -> str:
    """One canonical severity for both counting and display."""
    raw = str(f.get("severity", "INFO") or "INFO").upper()
    return _SEV_MAP.get(raw, raw)


def _is_gitleaks(f: dict[str, Any]) -> bool:
    if str(f.get("scanner", "") or "").strip().lower() == "gitleaks":
        return True
    rule_id = str(f.get("rule_id", "") or "").strip().lower()
    return rule_id == "gitleaks" or rule_id.startswith("gitleaks.")


def _finding_scanner(f: dict[str, Any]) -> str:
    """Scanner that produced *f*, if it can be told from the saved fields."""
    scanner = str(f.get("scanner", "") or "").strip().lower()
    if scanner:
        return scanner
    rule_id = str(f.get("rule_id", "") or "").strip().lower()
    if rule_id.startswith("scanner-failed."):
        failed = rule_id.split(".", 1)[1].strip()
        if failed:
            return failed
    for name in _KNOWN_SCANNERS:
        if rule_id == name or rule_id.startswith(name + "."):
            return name
    # semgrep rule ids are check ids with no scanner prefix
    return "semgrep"


def mask_secrets(text: str) -> str:
    """Mask any key, password or token value found in *text* so a real secret
    never appears in full in the report. Keeps the label for readability."""
    if not text:
        return ""
    out = text

    # Mask JSON key-value pairs like "password": "value"
    out = _JSON_SECRET_RE.sub(lambda m: f'{m.group(1)}"***"', out)

    # Mask web addresses with user:pass@host
    out = _URL_CRED_RE.sub(lambda m: f"{m.group(1)}***@", out)

    # Mask Authorization: Bearer token
    out = _AUTH_BEARER_RE.sub("Authorization: Bearer ***", out)

    # Mask DB_PASSWORD=value style
    out = _SERVICE_PASS_RE.sub(lambda m: f"{m.group(1)}=***", out)

    # Mask bare token patterns
    for pattern in BARE_KEY_PATTERNS:
        out = re.sub(pattern, "***", out)

    # Original secret regex - API keys, passwords, tokens in source code
    out = _SECRET_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}{m.group(3)}****", out)

    # Env-var style: API_KEY=value or SECRET=value
    out = _SECRET_ENV_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}****", out)

    return out


def _escape(text: str) -> str:
    return html.escape(str(text or ""), quote=True)


def _clean(text: str) -> str:
    """Mask secrets, then escape -- the order the card requires (mask first so
    escaping cannot change a value we still need to recognise)."""
    return _escape(mask_secrets(str(text or "")))


def finding_key(f: dict[str, Any]) -> str:
    """Identity of a finding across two scans: rule + file + the normalised
    matched code, so the same vulnerability matches between a before and an
    after scan even if the line number moved.

    For gitleaks findings, use the exact matched_code without normalization
    so that different secrets don't incorrectly match the same key. When the
    code is only the word REDACTED (as gitleaks --redact makes it) the line
    number is part of the key too, so three REDACTED secrets in one file stay
    three findings. A gitleaks finding also carries its commit id in the
    key when there is one.
    """
    code = f.get("matched_code") or f.get("snippet") or ""
    rule_id = f.get("rule_id") or ""
    is_gitleaks = _is_gitleaks(f)
    if is_gitleaks:
        norm = code if code else ""
    else:
        norm = "\n".join(line.strip() for line in str(code).splitlines())
    path = f.get("file") or f.get("path") or ""
    parts = [str(rule_id), str(path), str(norm)]
    if is_gitleaks or str(code).strip().upper() == "REDACTED":
        line = f.get("start_line")
        if line is None or line == "":
            line = f.get("line")
        parts.append("" if line is None else str(line))
        if is_gitleaks and f.get("commit"):
            parts.append(str(f["commit"]))
    return hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()


def _sort_key(f: dict[str, Any]) -> tuple[int, str]:
    return (
        _SEVERITY_ORDER.get(_severity(f), 99),
        str(f.get("rule_id") or ""),
        str(f.get("file") or f.get("path") or ""),
        str(f.get("line") or f.get("start_line") or ""),
    )


def _why(f: dict[str, Any]) -> str:
    """Plain-words reason the finding matters (what could go wrong)."""
    sev = _severity(f)
    base = {
        "CRITICAL": "This can be exploited directly and would let an attacker take over or fully compromise the application.",
        "HIGH": "This could be exploitable and may expose data or let an attacker run code.",
        "MEDIUM": "This weakens the application's defences and could be exploited under the right conditions.",
        "LOW": "This is a minor weakness that is hard to exploit but is still worth fixing.",
        "INFO": "This is informational; it does not directly expose the application on its own.",
    }.get(sev, "Severity could not be determined.")
    extra = ""
    for key in ("explanation", "ai_reasoning"):
        value = f.get(key)
        if isinstance(value, str) and value.strip():
            extra = value.strip()
            break
    if extra:
        return f"{base} {extra}"
    return base


def _fix(f: dict[str, Any]) -> str:
    """The suggested fix, from whichever field the scan saved it in."""
    for key in ("suggested_fix", "explanation", "ai_reasoning"):
        val = f.get(key)
        if val:
            text = str(val).strip()
            if text:
                return text
    return ""


def _short_path(path: Any, repo_path: str) -> str:
    """Path inside the scanned repo, so our own folder names never reach a customer."""
    p = str(path or "").replace("\\", "/")
    root = str(repo_path or "").replace("\\", "/").rstrip("/")
    if root and p.lower() == root.lower():
        return ""
    if root and p.lower().startswith(root.lower() + "/"):
        return p[len(root) + 1:]
    return p


# Words found in a rule name -> a heading the owner of the shop understands. First match wins.
# A word counts only as whole parts of the rule name: the name is split at every
# sign that is not a letter or a number, and a list entry with dashes or
# underscores must stand there as the same parts in a row.
_SPLIT_RE = re.compile(r"[^a-z0-9]+")
# A rule whose last part is a package advisory id (CVE-..., GHSA-..., PYSEC-...)
_ADVISORY_RE = re.compile(r"^(cve|ghsa|pysec)-[0-9a-z]+(?:-[0-9a-z]+)+$", re.IGNORECASE)

_PLAIN_TITLES = (
    (("sql", "sqli", "sqlalchemy"), "A visitor can change the database question"),
    (("eval", "exec-detected", "code-injection"), "A visitor's text is run as program code"),
    (("child-process", "child_process", "subprocess", "command", "shell", "os-system"), "A visitor can run commands on the server"),
    (("secret", "secrets", "gitleaks", "password", "passwords", "api-key", "token", "tokens", "credential", "credentials"), "A password or key is written in the code"),
    (("xss", "innerhtml", "direct-response-write", "render-template-string", "raw-html"), "A visitor can put their own script on the page"),
    (("debug",), "Debug mode is left on"),
    (("bad_host", "bad-host", "bind", "0-0-0-0"), "The program answers to the whole internet"),
    (("path-traversal", "sendfile", "path-join"), "A visitor can reach files they should not"),
    (("ssrf",), "A visitor can make the server open any address"),
    (("pickle", "deserial", "deserialization", "yaml-load"), "Data from outside is loaded in an unsafe way"),
    (("csrf",), "Forms can be sent from another site in a user's name"),
    (("md5", "sha1", "weak-hash", "weak-crypt"), "Old, weak encryption is used"),
)


def _plain_title(rule_id: Any) -> str:
    """Heading in plain words. An unknown rule falls back to its own last name, made readable."""
    full = str(rule_id or "").lower()
    last = full.rsplit(".", 1)[-1]

    # A rule whose last part looks like CVE-2021-108, GHSA-xxxx-xxxx-xxxx or
    # PYSEC-2021-108 is a known hole in an installed package.
    m = _ADVISORY_RE.fullmatch(last)
    if m:
        prefix = m.group(1).upper()
        # The rest is everything after the first hyphen in the matched string
        rest = m.group(0)[len(prefix) + 1:].upper()
        return f"An installed package has a known security hole ({prefix}-{rest})"

    for part in (last, full):
        parts = [p for p in _SPLIT_RE.split(part) if p]
        for words, title in _PLAIN_TITLES:
            for word in words:
                word_parts = [p for p in _SPLIT_RE.split(word) if p]
                n = len(word_parts)
                for i in range(len(parts) - n + 1):
                    if parts[i:i + n] == word_parts:
                        return title
    return last.replace("-", " ").replace("_", " ").strip().capitalize() or "Something to look at"


def generate_report_html(
    before_findings: Iterable[dict[str, Any]],
    after_findings: Iterable[dict[str, Any]],
    repo_path: str,
    after_scan_id: str,
    after_commit: str,
    after_date: str,
    scanners_ran: Iterable[str],
    not_checked: Optional[Iterable[str]] = None,
    after_scan_status: str = "COMPLETED",
) -> str:
    """Return a complete self-contained HTML report string.

    Issue 3: 'Fixed, checked again' only when second scan is COMPLETED and scanner was in scanners_ran.
    Issue 4: after_date and after_commit taken from scan row data.
    """
    before = list(before_findings or [])
    after = list(after_findings or [])
    scanners_ran = list(scanners_ran or [])

    # Match findings one for one, the same way compare_findings does, so two
    # equal findings in one file are counted as two here too, never collapsed
    # into one. Each entry carries its own status.
    after_left = Counter(finding_key(f) for f in after)
    after_by_key: dict[str, deque] = defaultdict(deque)
    for f in after:
        after_by_key[finding_key(f)].append(f)

    entries: list[tuple[dict[str, Any], str]] = []
    for f in before:
        key = finding_key(f)
        if after_left.get(key, 0):
            after_left[key] -= 1
            entries.append((after_by_key[key].popleft(), "open"))
        elif (
            after_scan_status == "COMPLETED"
            and _finding_scanner(f) in scanners_ran
        ):
            entries.append((f, "fixed"))
        else:
            entries.append((f, "not_checked"))
    for remaining in after_by_key.values():
        for f in remaining:
            entries.append((f, "open"))
    ordered = sorted(entries, key=lambda item: _sort_key(item[0]))

    # severity -> [still open, fixed]
    counts: dict[str, list[int]] = {}
    for f, status in ordered:
        counts.setdefault(_severity(f), [0, 0])[1 if status == "fixed" else 0] += 1

    if not_checked is None:
        not_checked = [s for s in _SCANNER_LABELS if s not in scanners_ran]
    not_checked = list(not_checked)

    parts: list[str] = []
    parts.append("<!DOCTYPE html>")
    parts.append('<html lang="en"><head><meta charset="utf-8">')
    parts.append("<title>Security Findings Report</title>")
    parts.append(
        "<style>"
        "body{font-family:system-ui,-apple-system,'Segoe UI',Roboto,sans-serif;margin:24px;color:#111;max-width:960px;}"
        "h1{font-size:22px;margin:0 0 4px;}h2{font-size:17px;margin:24px 0 8px;}"
        "h3{font-size:15px;margin:20px 0 4px;}"
        ".meta{color:#555;font-size:13px;margin-bottom:16px;}"
        "table{border-collapse:collapse;width:100%;margin:8px 0;}"
        "th,td{border:1px solid #ccc;padding:4px 8px;text-align:left;font-size:13px;}"
        "th{background:#f4f4f4;}"
        ".badge{display:inline-block;padding:1px 7px;border-radius:9px;font-size:11px;color:#fff;font-weight:600;}"
        ".b-critical{background:#b00020;}.b-high{background:#d97706;}.b-medium{background:#c79100;}"
        ".b-low{background:#15803d;}.b-info{background:#64748b;}"
        ".fixed{color:#166534;font-weight:600;}.open{color:#b45309;font-weight:600;}"
        "pre{background:#f4f4f4;padding:8px;border-radius:6px;font-size:12px;overflow:auto;white-space:pre-wrap;word-wrap:break-word;}"
        ".loc{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;color:#333;}"
        ".not-checked{color:#b45309;}.rule{color:#666;font-size:12px;border-bottom:1px solid #e5e5e5;padding-bottom:14px;}"
        "</style></head><body>"
    )

    parts.append("<h1>Security Findings Report</h1>")
    parts.append(
        f'<div class="meta">Generated: {_escape(after_date)} UTC'
        f" &nbsp;|&nbsp; Scan: {_escape(after_scan_id)}"
        f" &nbsp;|&nbsp; Commit: {_escape(after_commit)}"
        f" &nbsp;|&nbsp; Repository: {_escape(str(repo_path or "").replace(chr(92), "/").rstrip("/").rsplit("/", 1)[-1])}</div>"
    )

    parts.append("<h2>Severity summary</h2>")
    parts.append("<table><tr><th>Severity</th><th>Still open</th><th>Fixed</th></tr>")
    for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
        n = counts.get(sev)
        if n:
            parts.append(
                f'<tr><td><span class="badge b-{sev.lower()}">{sev}</span></td><td>{n[0]}</td><td>{n[1]}</td></tr>'
            )
    extra_sev = sorted(k for k in counts if k not in _SEVERITY_ORDER)
    for sev in extra_sev:
        parts.append(f'<tr><td>{_escape(sev)}</td><td>{counts[sev][0]}</td><td>{counts[sev][1]}</td></tr>')
    fixed = sum(n[1] for n in counts.values())
    parts.append(f"<tr><td><b>Total</b></td><td><b>{len(ordered) - fixed}</b></td><td><b>{fixed}</b></td></tr></table>")

    parts.append("<h2>What was scanned</h2>")
    if scanners_ran:
        parts.append("<ul>")
        for s in scanners_ran:
            parts.append(f"<li>{_escape(_SCANNER_LABELS.get(s, s))}</li>")
        parts.append("</ul>")
    else:
        parts.append("<p>No scanners were recorded for this scan.</p>")

    parts.append("<h2>What was NOT checked</h2>")
    if not_checked:
        parts.append('<ul class="not-checked">')
        for s in not_checked:
            parts.append(f"<li>Not run: {_escape(_SCANNER_LABELS.get(s, s))}</li>")
        parts.append("</ul>")
    else:
        parts.append("<p>All configured scanners ran for this report.</p>")
    parts.append(
        "<p>This report covers the checks listed above only. It does not cover "
        "running-system behaviour, infrastructure or cloud configuration, or "
        "third-party services unless a scanner above explicitly does so.</p>"
    )

    parts.append("<h2>Findings</h2>")
    if not ordered:
        parts.append("<p>No findings were recorded. Nothing to fix.</p>")
        parts.append("</body></html>")
        return "\n".join(parts)

    for number, (f, status) in enumerate(ordered, 1):
        sev = _severity(f)
        rule = _escape(f.get("rule_id", "unknown-rule"))
        message = _clean(f.get("message", ""))
        why = _clean(_why(f))
        file_path = _escape(_short_path(f.get("file") or f.get("path"), repo_path))
        line = f.get("line", f.get("start_line"))
        loc = f"{file_path}:{line}" if line not in (None, "") else file_path
        fix = _clean(_fix(f))
        # Issue 3: For gitleaks findings, never print the matched code at all
        rule_id = f.get("rule_id", "")
        if _is_gitleaks(f):
            snippet = ""
        else:
            snippet = _clean(f.get("snippet") or f.get("matched_code") or "")

        # Fixed, checked again only when the finding is gone from the after scan
        # and its scanner ran the second time; otherwise "Still open, not checked
        # again." for a gone finding and "Still open." for a present one.
        if status == "fixed":
            proof = (
                f'<span class="fixed">Fixed, checked again on {_escape(after_date)} '
                f"at commit {_escape(after_commit)}.</span>"
            )
        elif status == "not_checked":
            proof = '<span class="open">Still open, not checked again.</span>'
        else:
            proof = '<span class="open">Still open.</span>'

        parts.append(
            f'<h3>{number}. {_escape(_plain_title(f.get("rule_id")))} <span class="badge b-{sev.lower()}">{sev}</span></h3>'
        )
        if message:
            parts.append(f"<p><b>What is wrong:</b> {message}</p>")
        parts.append(f"<p><b>How bad and why:</b> {why}</p>")
        parts.append(f'<p><b>Where:</b> <span class="loc">{loc}</span></p>')
        if fix:
            parts.append(f"<p><b>The fix:</b> {fix}</p>")
        if snippet:
            label = "Code found in the first scan" if status == "fixed" else "Proof (code found)"
            parts.append(f"<p><b>{label}:</b></p><pre>{snippet}</pre>")
        parts.append(f"<p><b>Status:</b> {proof}</p>")
        parts.append(f'<p class="rule">Rule for your developer: {rule}</p>')

    parts.append("</body></html>")
    return "\n".join(parts)


def write_report(
    before_findings: Iterable[dict[str, Any]],
    after_findings: Iterable[dict[str, Any]],
    repo_path: str,
    after_scan_id: str,
    after_commit: str,
    after_date: str,
    scanners_ran: Iterable[str],
    out_path: str,
    not_checked: Optional[Iterable[str]] = None,
    after_scan_status: str = "COMPLETED",
) -> str:
    """Render the report to *out_path* (creating parent dirs) and return the
    absolute path written.

    Refuses to write a report for a scan that is not COMPLETED.
    """
    if str(after_scan_status or "").upper() != "COMPLETED":
        raise ValueError(
            f"cannot write a report for scan {after_scan_id}: "
            f"status is {after_scan_status!r}, not COMPLETED"
        )
    text = generate_report_html(
        before_findings, after_findings, repo_path, after_scan_id,
        after_commit, after_date, scanners_ran, not_checked,
        after_scan_status=after_scan_status,
    )
    path = Path(str(out_path)).expanduser()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return str(path.resolve())
