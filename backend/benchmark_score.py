"""score(expected_csv_text, findings) – count hits and false alarms against a labelled test list.

The CSV layout (OWASP Benchmark):  test name, category, real vulnerability, cwe
The first line starting with '#' is a header.

A finding hits a test when the file name of its ``path`` without the ending
equals the test name **and** the number in its ``cwe`` equals the cwe number.

Returns a dict with tp, fp, fn, tn, tpr, fpr, score (tpr minus fpr), and
by_category with the same seven for each category.

Two findings on one test count once.  A rate with nothing to divide by is 0.0.
"""


import re
from pathlib import Path


def _cwe_number(cwe_label: str) -> int:
    """Extract the numeric part from a CWE label like 'CWE-123' or 'cwe:123'."""
    m = re.search(r"\d+", str(cwe_label))
    return int(m.group()) if m else -1


def _basename_without_suffix(path: str) -> str:
    """Last component of *path* without its known source-code suffixes."""
    name = Path(path).name
    for suffix in (".py", ".js", ".ts", ".jsx", ".tsx", ".sarif", ".json"):
        if name.lower().endswith(suffix):
            name = name[: -len(suffix)]
            break
    return name


def score(expected_csv_text: str, findings: list) -> dict:
    # ------------------------------------------------------------------ #
    # 1. Parse the CSV                                                    #
    # ------------------------------------------------------------------ #
    lines = expected_csv_text.splitlines()

    # Separate header (first line starting with '#') from data rows
    header_line_idx = None
    for i, line in enumerate(lines):
        if line.startswith("#"):
            header_line_idx = i
            break

    if header_line_idx is not None:
        data_lines = lines[header_line_idx + 1 :]
    else:
        data_lines = lines

    # Parse CSV rows: test_name, category, real_vulnerability (True/False), cwe
    expected = []  # list of (test_name, category, real_vulnerability, cwe_number)
    for line in data_lines:
        line = line.strip()
        if not line:
            continue
        parts = [p.strip() for p in line.split(",", 3)]
        if len(parts) < 4:
            continue
        test_name, category, real_vuln_str, cwe_str = parts
        real_vuln = real_vuln_str.lower() == "true"
        cwe_num = _cwe_number(cwe_str)
        expected.append((test_name, category, real_vuln, cwe_num))

    # Build lookup structures
    # For each (test_name, cwe_number) we store the category and whether it's a real vulnerability
    expected_by_key = {}  # (test_name, cwe_num) -> (category, real_vulnerability)
    categories = set()
    for test_name, category, real_vuln, cwe_num in expected:
        expected_by_key[(test_name, cwe_num)] = (category, real_vuln)
        categories.add(category)

    # ------------------------------------------------------------------ #
    # 2. Match findings against expected tests                              #
    # ------------------------------------------------------------------ #
    # Track which tests have been hit (to enforce "two findings on one test count once")
    hit_keys = set()  # set of (test_name, cwe_num) that have been counted

    for finding in findings:
        path = finding.get("path", "")
        cwe = finding.get("cwe", "")
        fname = _basename_without_suffix(path)
        cwe_num = _cwe_number(cwe)

        # Try to match against all expected tests
        for test_name, category, real_vuln, cwe_num_expected in expected:
            if fname == test_name and cwe_num == cwe_num_expected:
                key = (test_name, cwe_num_expected)
                if key not in hit_keys:
                    hit_keys.add(key)
                # Only count first match per finding (but we already guard with hit_keys)
                break  # one match per finding is enough; break to avoid double-counting same test

    # ------------------------------------------------------------------ #
    # 3. Compute tp, fp, fn, tn                                           #
    # ------------------------------------------------------------------ #
    tp = 0  # true positive: finding matches a test with real_vuln=True
    fp = 0  # false positive: finding matches a test with real_vuln=False
    fn = 0  # false negative: test with real_vuln=True and no matching finding
    tn = 0  # true negative: test with real_vuln=False and no matching finding

    for (test_name, cwe_num_expected), (category, real_vuln) in expected_by_key.items():
        key = (test_name, cwe_num_expected)
        if key in hit_keys:
            if real_vuln:
                tp += 1
            else:
                fp += 1
        else:
            if real_vuln:
                fn += 1
            else:
                tn += 1

    # ------------------------------------------------------------------ #
    # 4. Compute rates                                                     #
    # ------------------------------------------------------------------ #
    # TPR = true positive rate = tp / (tp + fn), 0.0 if denominator is 0
    # FPR = false positive rate = fp / (fp + tn), 0.0 if denominator is 0
    tpr_denom = tp + fn
    fpr_denom = fp + tn
    tpr = tp / tpr_denom if tpr_denom > 0 else 0.0
    fpr = fp / fpr_denom if fpr_denom > 0 else 0.0

    score_val = tpr - fpr

    # ------------------------------------------------------------------ #
    # 5. by_category                                                       #
    # ------------------------------------------------------------------ #
    by_category = {}
    for cat in sorted(categories):
        # Collect per-category tp, fp, fn, tn
        cat_tp = cat_fp = cat_fn = cat_tn = 0
        for (test_name, cwe_num_expected), (category, real_vuln) in expected_by_key.items():
            if category != cat:
                continue
            key = (test_name, cwe_num_expected)
            if key in hit_keys:
                if real_vuln:
                    cat_tp += 1
                else:
                    cat_fp += 1
            else:
                if real_vuln:
                    cat_fn += 1
                else:
                    cat_tn += 1
        cat_tpr = cat_tp / (cat_tp + cat_fn) if (cat_tp + cat_fn) > 0 else 0.0
        cat_fpr = cat_fp / (cat_fp + cat_tn) if (cat_fp + cat_tn) > 0 else 0.0
        cat_score = cat_tpr - cat_fpr
        by_category[cat] = {
            "tp": cat_tp,
            "fp": cat_fp,
            "fn": cat_fn,
            "tn": cat_tn,
            "tpr": cat_tpr,
            "fpr": cat_fpr,
            "score": cat_score,
        }

    # ------------------------------------------------------------------ #
    # 6. Return                                                            #
    # ------------------------------------------------------------------ #
    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "tpr": tpr,
        "fpr": fpr,
        "score": score_val,
        "by_category": by_category,
    }
