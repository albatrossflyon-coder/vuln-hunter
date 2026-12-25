<p align="center">
  <img src="assets/banner.png" alt="vuln-hunter" width="100%"/>
</p>
<p align="center"><sub>Golden Eagle photo: <a href="https://commons.wikimedia.org/wiki/File:Golden_Eagle_in_flight_-_5.jpg">Tony Hisgett</a>, CC BY 2.0</sub></p>

AI-assisted security code reviewer, built on a hybrid architecture: **Semgrep does detection, Claude does triage.** Claude never invents a finding Semgrep didn't already flag.

## Live Demo

- **[Scan a public repo](https://frontend-beta-eight-46.vercel.app)** — password-gated, drop in a GitHub URL
- **[Operations Center dashboard](https://frontend-beta-eight-46.vercel.app/dashboard)** — live scan telemetry, gauges, event log

---

## Tech Stack

<div align="center">

| 🔌 AI & Protocols | 💻 Languages |
|:---:|:---:|
| <br><img src="https://img.shields.io/badge/Z.AI-6C5CE7?style=for-the-badge" /> <img src="https://img.shields.io/badge/Groq-F55036?style=for-the-badge" /> <img src="https://img.shields.io/badge/MCP-Model_Context_Protocol-000000?style=for-the-badge" /> <img src="https://img.shields.io/badge/GraphQL-E10098?style=for-the-badge&logo=graphql&logoColor=white" /><br> | <br><img src="https://img.shields.io/badge/Python-3776AB?style=for-the-badge&logo=python&logoColor=white" /> <img src="https://img.shields.io/badge/TypeScript-3178C6?style=for-the-badge&logo=typescript&logoColor=white" /><br> |

| 🌐 Web & Backend Frameworks | ☁️ Cloud & Hosting |
|:---:|:---:|
| <br><img src="https://img.shields.io/badge/FastAPI-009688?style=for-the-badge&logo=fastapi&logoColor=white" /> <img src="https://img.shields.io/badge/Next.js-000000?style=for-the-badge&logo=nextdotjs&logoColor=white" /> <img src="https://img.shields.io/badge/React-61DAFB?style=for-the-badge&logo=react&logoColor=black" /> <img src="https://img.shields.io/badge/Tailwind_CSS-06B6D4?style=for-the-badge&logo=tailwindcss&logoColor=white" /><br> | <br><img src="https://img.shields.io/badge/Vercel-000000?style=for-the-badge&logo=vercel&logoColor=white" /> <img src="https://img.shields.io/badge/Render-46E3B7?style=for-the-badge&logo=render&logoColor=white" /><br> |

| 🔒 Security & Scanning | 🧰 Dev Tools |
|:---:|:---:|
| <br><img src="https://img.shields.io/badge/Semgrep-4B32C3?style=for-the-badge&logo=semgrep&logoColor=white" /> <img src="https://img.shields.io/badge/Gitleaks-FBBF24?style=for-the-badge" /> <img src="https://img.shields.io/badge/pip--audit-3776AB?style=for-the-badge&logo=python&logoColor=white" /> <img src="https://img.shields.io/badge/Trivy-1904DA?style=for-the-badge" /><br> | <br><img src="https://img.shields.io/badge/pytest-0A9EDC?style=for-the-badge&logo=pytest&logoColor=white" /> <img src="https://img.shields.io/badge/Rich-FAE742?style=for-the-badge" /> <img src="https://img.shields.io/badge/Textual-000000?style=for-the-badge" /><br> |

</div>

---

## Why hybrid, not pure-LLM

Asking an LLM to freely hunt for vulnerabilities produces too many false positives and false negatives to be credible — that's the classic failure mode of "AI security tools." vuln-hunter splits the job instead:

- **Semgrep** (a real, widely-used static analysis engine) does detection against known rule patterns — the ground truth.
- **Claude** is strictly downstream of that: it explains *why* a matched finding is risky in context, rates exploitability, and suggests a concrete fix. It does not go looking for problems Semgrep didn't already surface.

The one deliberate exception is the **business-logic reasoning pass** (below) — and even that is kept honestly separate and clearly labeled, never mixed in with rule-confirmed findings.

---

## What's Included

### Detection — `scanner.py`
Wraps `semgrep scan`, enriches every finding with the real source snippet around the match. Community rule packs (`p/security-audit`, `p/secrets`) alone missed common raw-Python patterns entirely — three custom rules (`rules/custom-python-security.yml`) close that gap: SQL injection via string concatenation into `cursor.execute()`, shell injection via `os.system()`, and hardcoded secrets by variable-name heuristic. Verified against a planted 4-vulnerability fixture: 1/4 caught with community packs alone → 4/4 with custom rules, 0 false positives on a matched clean file.

### Triage — `triage.py`
Claude explains, rates exploitability, and suggests a fix for each finding Semgrep already flagged — system-prompt-constrained so it can't wander off and invent new ones.

### Business-logic reasoning pass — `business_logic.py`
The most novel piece: a second Claude pass that reasons about *intent* — missing authorization/ownership checks, the kind of bug that's structurally invisible to pattern-matching. Every finding from this pass is tagged `finding_type: "ai_reasoning"` (vs `"rule_confirmed"` from the Semgrep path) and shown with a distinct badge in the frontend — never silently blended in. Verified against three fixtures: a real IDOR bug with zero ownership check (caught, 2/2, high confidence), the identical function shape *with* a real ownership check added (correctly zero findings — proof it's reasoning about the actual check, not the function name), and an unrelated clean fixture (zero manufactured noise).

**This pass found a real bug in vuln-hunter's own code**: no ownership check on the `/ignore` and `/scan` endpoints, plus the ignore-list leaking suppressed-finding info to any caller. Investigating *why* that mattered surfaced a separate, more serious issue — **the server was bound to `0.0.0.0`** (every network interface) instead of localhost, meaning anyone on the same network could have reached those unauthenticated endpoints. Fixed: defaults to `127.0.0.1` now, override via `API_HOST`.

### Git-history secret scanning — `gitleaks.py`
Wraps gitleaks to catch secrets committed at any point in history, not just the current working tree — `NEVER_READ_PATTERNS` in `scanner.py` only guards the present checkout, so a key committed once and later "removed" is still exposed in every clone. `--redact` confirmed to mask the secret inside gitleaks itself, before the finding is even built. Whole-repo scans only (`scan_repo`, not `scan_diff` — see Known Limitations).

### Dependency CVE scanning — `dep_scan.py` (Python) + `trivy_scan.py` (everything else)
Semgrep sees the code you wrote; these see the code you imported. `dep_scan.py` wraps PyPA's own `pip-audit` against `requirements.txt` (PyPI Advisory DB + OSV). `trivy_scan.py` wraps Aqua Security's `trivy` for every other ecosystem a real target repo actually uses — Rust/Cargo, npm/yarn, Go modules, Ruby, Java, and more — plus it independently double-checks Python too. Both are deterministic (a known CVE with a known fix version doesn't need an LLM to explain it) so neither goes through `triage.py`. On `scan_diff`, both only re-run when a lockfile they actually read is among the changed files.

### MCP server — `mcp_server.py`
Exposes `scan_repo`, `scan_diff`, `ignore_finding`, and `list_ignored` as MCP tools, registered globally so any Claude Code session can call them directly — not just this repo. Verified end to end with real Anthropic API calls against a planted vulnerability fixture, not just imported and assumed working.

Both this and the REST API below call one shared function (`all_scanners.py`) to decide which scanners actually run, rather than each maintaining its own list — gitleaks and pip-audit were added to the REST API on 2026-07-24, one day after this MCP server was first created, and never got mirrored over here until 2026-08-03. `all_scanners.py` exists specifically so that class of drift can't happen again: a new scanner only ever needs adding in one place.

### SARIF 2.1.0 output
The format GitHub's Security tab and most CI tooling consume. Output is validated against the real official schema (`schemastore.org/sarif-2.1.0.json`) with `jsonschema`, not eyeballed.

### Suppression / ignore list
Persistent per-repo `.vulnhunter-ignore.json`, fingerprinted on the exact matched code (not line numbers, not the padded display snippet) so marking a finding safe survives unrelated nearby edits.

### Diff-only scanning
Scans only files changed vs. a ref instead of the whole repo — practical for CI/PR use. Unions `git diff` with `git ls-files --others --exclude-standard` so brand-new, never-`git add`-ed files aren't invisible to it.

### Comparing two saved scans - `compare_reports.py`
A customer who fixed things should be able to see what changed without reading a second long report. `compare_reports.py` reads two saved finding lists (the JSON lists a full scan writes) and writes one HTML page in the same plain-word style as `report.py`: three numbers at the top (Fixed, Still open, New), then the three lists, worst first.

Matching reuses `report.finding_key`, which is rule id, file and normalised code with no line number. A finding that only moved to another line therefore stays "Still open" instead of becoming one Fixed plus one New. Equal findings in the same file are matched one for one and counted as separate findings.

If a scanner found something before but gave no result the second time, its findings are not called fixed. The page shows a yellow "not checked again" line with the scanner name. Pass the scanners that ran the second time with `--ran`, repeated or comma separated; without it, the page says that the disappeared findings were not checked.

```
python backend/compare_reports.py before.json after.json out.html --ran semgrep,gitleaks
```

The column names it understands are `rule_id`, `file` or `path`, `line` or `start_line`, `severity`, `message`, `matched_code` or `snippet`, `suggested_fix` or `explanation` or `ai_reasoning`, and `scanner`. It runs no scanner and sends nothing anywhere.

### GitHub Action - `vuln-hunter`

A composite GitHub Action (`.github/actions/vuln-hunter/action.yml`) runs vuln-hunter on every PR using semgrep only - no API key needed - and uploads the SARIF results to GitHub Code Scanning.

Use it from another repository:

```yaml
name: vuln-hunter
on: pull_request

permissions:
  contents: read
  security-events: write

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: albatrossflyon-coder/vuln-hunter/.github/actions/vuln-hunter@master
        with:
          fail-on: warning   # note | warning | error
```

`fetch-depth: 0` gives the action the full history it needs to diff the pull request against its base ref. The action resolves `origin/<base-ref>` and diffs from its merge base with the checked-out commit. `security-events: write` lets it upload SARIF to GitHub Code Scanning, and `contents: read` is enough to read the checkout.

Steps:
1. `setup-python` installs Python 3.12.
2. `pip install semgrep` installs the scanner binary.
3. `vh_ci.py` runs semgrep on the changed files (via `BASE_REF`) or all files, maps semgrep severity to a SARIF level, and exits 1 if any finding is at or above `--fail-on`. It is resolved from the action's own folder, so the customer repository does not need a copy of the scanner.
4. `github/codeql-action/upload-sarif@v3` uploads the SARIF to GitHub Code Scanning.

Run the proof locally (from the repo root, with semgrep on `PATH` or `VH_SEMGREP_BIN` set):

```
python -m pytest backend/test_github_action_proof.py -v
```

The proof script scans `backend/test_sample/vulnerable.py` (expect exit 1, SARIF 2.1.0 with error+warning findings) and `backend/test_sample/clean.py` (expect exit 0, empty SARIF), asserts no secret value leaks into stdout/stderr/SARIF, and checks `action.yml` itself: every `uses:` line is a known action, `fail-on` has no `type`/`options`, and the scanner script path resolves from the action folder.


### Never-read guarantee for credentials
`.env`, `*.pem`, `*.key`, `id_rsa`, `credentials.json`, and similar are excluded at three layers — passed as `--exclude` to Semgrep itself (confirmed via Semgrep's own scanned-paths list, not just trusted), a defensive filter on returned findings, and again at the source-snippet read call site. Regression-tested with fake credential fixtures in a temp dir.

### Frontend
Next.js 16 + Tailwind 4 dashboard — repo-path input, scan button, findings list with exploitability-colored badges, expandable per-finding detail (source snippet, explanation, markdown-rendered fix, CWE/OWASP).

---

## Quick Start

### Requirements & Supported Platforms

- **Python**: Supported on Python 3.10 through 3.13 (Python 3.11 or 3.12 recommended). Python 3.14 lacks prebuilt Semgrep wheels and is currently unsupported.
- **Windows**: Semgrep requires Linux or WSL (Windows Subsystem for Linux). On Windows, run vuln-hunter inside WSL (e.g. Ubuntu on WSL2) rather than native Command Prompt or PowerShell, as Semgrep does not provide prebuilt Windows wheels for modern Python versions.
- **Linux & macOS**: Supported natively.

```bash
# Backend dependencies (uv and the overrides file ensure mcp stays at 1.30.0)
cd backend
uv pip install -r requirements.txt --overrides uv.overrides.txt

# Semgrep is installed separately via pipx (or a dedicated venv) so that its
# mcp==1.29.0 pin does not conflict with the backend's mcp>=1.30.0,<2 requirement.
# If using pipx:
#   pipx install semgrep
# If using a venv:
#   python -m venv venv
#   . venv/bin/activate
#   pip install semgrep
python main.py          # binds to 127.0.0.1:8001 by default

# gitleaks and trivy are separate binaries, not pip packages, resolved via
# PATH -- install with whatever package manager you actually have. Examples:
#   gitleaks: winget install Gitleaks.Gitleaks   (or: brew install gitleaks)
#   trivy:    GOEXPERIMENT=jsonv2 go install github.com/aquasecurity/trivy/cmd/trivy@latest
# (trivy needs GOEXPERIMENT=jsonv2 as of this writing -- its latest release
# depends on Go's encoding/json/v2, which is still experimental. Both
# scanners degrade gracefully to "supplementary scan skipped" if their
# binary isn't found on PATH, so the rest of vuln-hunter still works
# without them.)

# Frontend (separate terminal)
cd frontend
npm install
npm run dev
```

The API is local-only by default — it can scan arbitrary filesystem paths and has no authentication, so it must never be reachable from the network without adding auth first.

---

## Install for Claude Code

Once the backend dependencies above are installed, register it as an MCP server so any Claude Code session can call `scan_repo`, `scan_diff`, `ignore_finding`, and `list_ignored` directly, without you having to run the API separately:

```bash
claude mcp add vuln-hunter -- /path/to/vuln-hunter/backend/venv/Scripts/python.exe /path/to/vuln-hunter/backend/mcp_server.py
```

(On macOS/Linux, use `venv/bin/python` instead of `venv/Scripts/python.exe`.)

Then just ask Claude Code to scan a repo or a diff — it'll call the tool directly. To have Claude Code set this up for you from scratch (clone, install deps, register the MCP server), just tell it:

> "Clone https://github.com/albatrossflyon-coder/vuln-hunter, install its backend dependencies in a venv, and register it as an MCP server named vuln-hunter."

---

## Known Limitations

- `scan_diff` never runs the gitleaks history scan — a whole-git-history secret check doesn't map onto "just this diff" (an old secret from 5 commits back has nothing to do with what changed now); catching secrets introduced by the diff itself specifically would need gitleaks scoped to the commit range, not built yet
- Only Python has custom rules written/tested so far (community packs cover other languages, but with the same blind spots noted above)
- `wcmatch` (pulled in by semgrep) is stuck at 8.5.2: semgrep requires `wcmatch~=8.3`, so the CVE-2026-132276 (fixed 11.2) and CVE-2026-141598 (fixed 13.0.0) ReDoS fixes cannot be installed without dropping or overriding semgrep. Semgrep does pass file paths from the scanned repo to wcmatch's GLOBSTAR matching, so a maliciously named path can stall a scan.
- Automated installation test suite in `scripts/fresh-install-test.sh`; manual smoke tests in `backend/` (`test_*.py`)
- Live demo frontend deployed to Vercel (see Live Demo above); backend runs locally or self-hosted to scan local filesystems without transmitting code off-machine
- `deep_review` (the business-logic pass) is API-only right now; no frontend toggle for it yet, and the diff-scan endpoint has no dedicated UI either

---

## License

Not yet licensed — all rights reserved by default until a license is chosen.

## Author

Chris Brown  
[Albatross AI](https://albatrossai.online)  
[Portfolio](https://chrisbrown-dev.vercel.app)
