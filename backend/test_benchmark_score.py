"""Small self-contained test for backend/benchmark_score.py.

6 made-up lines in 2 categories and 5 findings (one double, one with the wrong cwe)
gives exactly the numbers worked out by hand, and an empty list gives zeros.
"""

from backend.benchmark_score import score


def test_basic_score():
    """Test with 6 test cases in 2 categories and 5 findings.

    CSV layout (first line is # header):
      test_name,category,real vulnerability,cwe
      T1,CatA,True,CWE-101
      T2,CatA,True,CWE-102
      T3,CatA,False,CWE-103
      T4,CatB,True,CWE-201
      T5,CatB,False,CWE-202
      T6,CatB,False,CWE-203

    Findings (5):
      F1: path=T1.py, cwe=CWE-101   -> hits T1 (real vuln) => TP
      F2: path=T1.py, cwe=CWE-101   -> double of F1, counts once
      F3: path=T3.py, cwe=CWE-104   -> wrong CWE, no hit
      F4: path=T4.py, cwe=CWE-201   -> hits T4 (real vuln) => TP
      F5: path=T5.py, cwe=CWE-202   -> hits T5 (real vuln=False) => FP

    Expected: tp=2, fp=1, fn=1, tn=2
      TPR = 2/3, FPR = 1/3, score = 1/3
    by_category: CatA: tp=1 fp=0 fn=1 tn=1 -> tpr=0.5 fpr=0.0 score=0.5
                 CatB: tp=1 fp=1 fn=0 tn=1 -> tpr=1.0 fpr=0.5 score=0.5
    """

    csv_text = """# test_name,category,real vulnerability,cwe
T1,CatA,True,CWE-101
T2,CatA,True,CWE-102
T3,CatA,False,CWE-103
T4,CatB,True,CWE-201
T5,CatB,False,CWE-202
T6,CatB,False,CWE-203
"""

    findings = [
        {"path": "T1.py", "cwe": "CWE-101"},   # hits T1
        {"path": "T1.py", "cwe": "CWE-101"},   # double of F1
        {"path": "T3.py", "cwe": "CWE-104"},   # wrong CWE, no hit
        {"path": "T4.py", "cwe": "CWE-201"},   # hits T4
        {"path": "T5.py", "cwe": "CWE-202"},   # hits T5 (FP: real vuln=False)
    ]

    result = score(csv_text, findings)

    assert result["tp"] == 2, f"Expected tp=2, got {result['tp']}"
    assert result["fp"] == 1, f"Expected fp=1, got {result['fp']}"
    assert result["fn"] == 1, f"Expected fn=1, got {result['fn']}"
    assert result["tn"] == 2, f"Expected tn=2, got {result['tn']}"
    assert abs(result["tpr"] - 2/3) < 0.001, f"Expected tpr≈0.667, got {result['tpr']}"
    assert abs(result["fpr"] - 1/3) < 0.001, f"Expected fpr≈0.333, got {result['fpr']}"
    assert abs(result["score"] - 1/3) < 0.001, f"Expected score≈0.333, got {result['score']}"

    # by_category checks
    cat_a = result["by_category"]["CatA"]
    assert cat_a["tp"] == 1, f"CatA tp expected 1, got {cat_a['tp']}"
    assert cat_a["fp"] == 0, f"CatA fp expected 0, got {cat_a['fp']}"
    assert cat_a["fn"] == 1, f"CatA fn expected 1, got {cat_a['fn']}"
    assert cat_a["tn"] == 1, f"CatA tn expected 1, got {cat_a['tn']}"
    assert abs(cat_a["tpr"] - 0.5) < 0.001, f"CatA tpr expected 0.5, got {cat_a['tpr']}"
    assert abs(cat_a["fpr"] - 0.0) < 0.001, f"CatA fpr expected 0.0, got {cat_a['fpr']}"
    assert abs(cat_a["score"] - 0.5) < 0.001, f"CatA score expected 0.5, got {cat_a['score']}"

    cat_b = result["by_category"]["CatB"]
    assert cat_b["tp"] == 1, f"CatB tp expected 1, got {cat_b['tp']}"
    assert cat_b["fp"] == 1, f"CatB fp expected 1, got {cat_b['fp']}"
    assert cat_b["fn"] == 0, f"CatB fn expected 0, got {cat_b['fn']}"
    assert cat_b["tn"] == 1, f"CatB tn expected 1, got {cat_b['tn']}"
    assert abs(cat_b["tpr"] - 1.0) < 0.001, f"CatB tpr expected 1.0, got {cat_b['tpr']}"
    assert abs(cat_b["fpr"] - 0.5) < 0.001, f"CatB fpr expected 0.5, got {cat_b['fpr']}"
    assert abs(cat_b["score"] - 0.5) < 0.001, f"CatB score expected 0.5, got {cat_b['score']}"


def test_empty_list():
    """Empty findings list should give zeros for tests with no matching findings."""
    csv_text = """# test_name,category,real vulnerability,cwe
T1,CatA,True,CWE-101
T2,CatA,False,CWE-102
"""

    result = score(csv_text, [])

    # T1: real_vuln=True, no finding => FN
    # T2: real_vuln=False, no finding => TN
    assert result["tp"] == 0, f"Expected tp=0, got {result['tp']}"
    assert result["fp"] == 0, f"Expected fp=0, got {result['fp']}"
    assert result["fn"] == 1, f"Expected fn=1, got {result['fn']}"
    assert result["tn"] == 1, f"Expected tn=1, got {result['tn']}"
    assert result["tpr"] == 0.0, f"Expected tpr=0.0, got {result['tpr']}"
    assert result["fpr"] == 0.0, f"Expected fpr=0.0, got {result['fpr']}"
    assert result["score"] == 0.0, f"Expected score=0.0, got {result['score']}"
    assert result["by_category"] == {"CatA": {"tp": 0, "fp": 0, "fn": 1, "tn": 1, "tpr": 0.0, "fpr": 0.0, "score": 0.0}}


def test_no_header():
    """CSV without # header line should still work (all lines treated as data)."""
    csv_text = """T1,CatA,True,CWE-101
T2,CatA,False,CWE-102
"""

    findings = [{"path": "T1.py", "cwe": "CWE-101"}]
    result = score(csv_text, findings)

    # T1: hit, real_vuln=True => TP
    # T2: no hit, real_vuln=False => TN
    assert result["tp"] == 1, f"Expected tp=1, got {result['tp']}"
    assert result["fp"] == 0, f"Expected fp=0, got {result['fp']}"
    assert result["fn"] == 0, f"Expected fn=0, got {result['fn']}"
    assert result["tn"] == 1, f"Expected tn=1, got {result['tn']}"


if __name__ == "__main__":
    test_basic_score()
    test_empty_list()
    test_no_header()
    print("All tests passed!")
