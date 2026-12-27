"""Pytest that FAILS on unmodified trivy_scan.py because _to_finding crashes on missing keys"""
import sys
sys.path.insert(0, '/teamspace/studios/this_studio/work/GG3912-GGLI-234151-1-1226234158/repo/backend')

import pytest
import trivy_scan

# This test expects _to_finding to NOT crash on missing keys
# Since the current code crashes with KeyError, this test will FAIL
def test_to_finding_handles_missing_pkgname_gracefully():
    """_to_finding should not crash when PkgName is missing - should use fallback"""
    vuln = {
        "VulnerabilityID": "CVE-2020-1234",
        "InstalledVersion": "1.0.0",
        "Severity": "HIGH",
    }
    # This should not raise KeyError - _to_finding should handle missing keys
    finding = trivy_scan._to_finding(vuln, "package-lock.json", "/tmp/repo")
    # If we get here without KeyError, the test passes (but it will FAIL on current code)
    assert finding is not None
