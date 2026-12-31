"""Second, separate AI reasoning pass for business-logic/access-control issues
that pattern-based static analysis structurally cannot express -- e.g. a
delete/update action that never checks the caller actually owns the resource.
Semgrep's rules match syntax patterns; this reasons about intent, which is
exactly the class of bug rule-matching can't catch (and exactly the class of
bug that's easiest for an LLM to hallucinate about if not constrained hard).

Kept strictly separate from scanner.py's rule-confirmed findings and tagged
"ai_reasoning" everywhere, specifically so nothing here is ever presented with
the same confidence as a real rule match. This is the price of catching a
class of bug rules can't see: it can be wrong, and must say so honestly.
"""

import json
import logging
import os
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Dict, List

from scanner import _is_never_read
from triage import FALLBACK_PROVIDERS, TRIAGE_MODEL, _call_with_retry, _llm_client
from report import mask_secrets

logger = logging.getLogger(__name__)

# Bounded concurrency, same reasoning as triage.py's MAX_CONCURRENT_TRIAGE
# (including the 5 -> 3 drop after the Groq TPM ceiling was hit 2026-08-10):
# review_files used to call review_file() one file at a time -- on a diff
# with many changed files that was pure serial API latency with no progress
# feedback, easily adding up to hours and looking exactly like a hang.
MAX_CONCURRENT_REVIEWS = 3

SYSTEM_PROMPT = """You are doing a business-logic / access-control security \
review of ONE file, as a second pass that complements automated pattern-based \
scanning already done separately. That automated scanning already checked for \
known vulnerability patterns (injection, hardcoded secrets, unsafe eval, etc.) \
-- your job is different and narrower: look ONLY for missing authorization/
ownership checks, broken access control, or logic that trusts input it \
shouldn't, where understanding intent (not pattern-matching) is required.

Examples of what you're looking for: a delete/update/read handler that acts \
on a resource ID from the caller without verifying the caller owns or may \
access that specific resource; an admin-only action reachable without an \
admin/role check; validation performed on one code path but not another that \
reaches the same sensitive operation.

CRITICAL RULES -- breaking any of these makes your output useless:
1. Only flag something you can ground in code ACTUALLY PRESENT in the file below.
   Quote the exact lines. Do not describe a concern without a quote.
2. If the authorization check might happen elsewhere (middleware, a decorator, \
   a base class you can't see the body of), that is NOT a finding. Do not emit \
   an item for it -- not even one phrased as "uncertain," "worth noting," or \
   "might be missing." Uncertainty about code you cannot see is not evidence \
   it's absent, and is never itself something to report.
3. Only emit an item when a required check is ABSENT in code you CAN see --
   not "no validation shown," not "doesn't check X" unless X is specifically \
   the authorization/ownership check this pass looks for. If your only \
   observation is a hedge ("I can't tell," "this doesn't validate...", "it's \
   uncertain whether...") rather than a concrete absence, it does not belong \
   in the output, no matter how useful it feels to mention.
4. If nothing in the file clears the bar above, return exactly: []
   An empty result is the correct, common, default outcome -- most files have
   nothing to report here, and inventing a finding to seem useful is worse
   than reporting none.
5. Every finding needs an honest confidence level -- this is reasoning about
   intent, not a rule match, so never claim certainty a pattern-matcher would.

Respond with ONLY a raw JSON array (no markdown fences), each item exactly:
{"start_line": int, "end_line": int, "quoted_code": "...", "concern": "...", "confidence": "low"|"medium"|"high"}"""


def review_file(file_path: str, model: str = TRIAGE_MODEL, project_folder: Path | None = None) -> List[Dict[str, Any]]:
    path = Path(file_path)
    if not path.exists() or not path.is_file():
        return []
    if _is_never_read(path, project_folder):
        return []

    content = path.read_text(encoding="utf-8", errors="replace")
    numbered = "\n".join(f"{i + 1}: {line}" for i, line in enumerate(content.splitlines()))
    # Card 5880: mask any real secret in the file text before it leaves this
    # machine. This is the single place the model text is built, so both the
    # primary call and the retry below stay masked. Line numbers stay in place.
    numbered = mask_secrets(numbered)

    # ponytail: see triage.py's triage_finding for why this needs a bound --
    # same blocking-pool-of-concurrent-calls shape, same fix.
    try:
        client = _llm_client()
    except Exception:
        client = None

    if client is None and not any(os.getenv(p["api_key_env"]) for p in FALLBACK_PROVIDERS):
        return []

    response = None
    try:
        response = _call_with_retry(
            client,
            model=model,
            max_tokens=1200,
            temperature=0,
            timeout=60.0,
            messages=[
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": f"File: {path.name}\n\n{numbered}"},
            ],
        )

        # If first response is None or has no choices, retry once
        if response is None or not response.choices:
            response = _call_with_retry(
                client,
                model=model,
                max_tokens=1200,
                temperature=0,
                timeout=60.0,
                messages=[
                    {"role": "system", "content": SYSTEM_PROMPT},
                    {"role": "user", "content": f"File: {path.name}\n\n{numbered}"},
                ],
            )
    except Exception as exc:
        logger.warning("business logic LLM call failed for %s: %s", path, exc)
        return []

    # If still no valid response, return empty -- one file's LLM failure
    # must never discard findings from other files.
    if response is None or not response.choices:
        return []

    text = (response.choices[0].message.content or "").strip()
    items = _parse_json_array(text)

    findings = []
    for item in items:
        if not isinstance(item, dict):
            continue
        if not all(k in item for k in ("start_line", "end_line", "quoted_code", "concern", "confidence")):
            continue  # drop malformed items rather than guess at missing fields
        findings.append({
            "finding_type": "ai_reasoning",
            "rule_id": "ai-reasoning.business-logic",
            "path": str(path),
            "start_line": item["start_line"],
            "end_line": item["end_line"],
            "matched_code": item["quoted_code"],
            "snippet": item["quoted_code"],
            "message": item["concern"],
            "severity": "REVIEW",
            "cwe": None,
            "owasp": None,
            "explanation": item["concern"],
            "exploitability": item["confidence"],
            "suggested_fix": "",
        })
    return findings


def _parse_json_array(text: str) -> List[Dict[str, Any]]:
    if text is None:
        return []
    stripped = text.strip()
    if stripped.startswith("```"):
        stripped = stripped.split("\n", 1)[1] if "\n" in stripped else stripped[3:]
        # A model can glue the language tag to a single-line fence
        # (```json[...]```); drop it so the payload starts at the array.
        if stripped[:1].isalpha():
            stripped = stripped.lstrip("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ").lstrip()
        if stripped.endswith("```"):
            stripped = stripped.rsplit("```", 1)[0]
        stripped = stripped.strip()
    try:
        parsed = json.loads(stripped)
        return parsed if isinstance(parsed, list) else []
    except json.JSONDecodeError:
        # Models sometimes wrap the array in prose or an unfenced code block
        # despite instructions. Locate an embedded JSON array so findings are
        # not silently dropped.
        decoder = json.JSONDecoder()
        for start, char in enumerate(stripped):
            if char != "[":
                continue
            try:
                parsed, _ = decoder.raw_decode(stripped, start)
            except json.JSONDecodeError:
                continue
            # Skip lists of anything else, such as a "[1]" citation in the prose.
            if parsed and all(isinstance(item, dict) for item in parsed):
                return parsed
        return []


def review_files(file_paths: List[str]) -> List[Dict[str, Any]]:
    if not file_paths:
        return []
    # For a scan of a list of files the project folder is the common root.
    try:
        resolved = [str(Path(f).resolve()) for f in file_paths]
        project_folder = Path(os.path.commonpath(resolved))
    except ValueError:
        # If no common path, use the parent of the first file as fallback
        project_folder = Path(file_paths[0]).resolve().parent
    filtered_files = [f for f in file_paths if not _is_never_read(Path(f), project_folder)]
    with ThreadPoolExecutor(max_workers=MAX_CONCURRENT_REVIEWS) as pool:
        results = pool.map(lambda f: review_file(f, project_folder=project_folder), filtered_files)
        return [finding for file_findings in results for finding in file_findings]
