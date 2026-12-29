"""Test that backend is a proper Python package (has __init__.py)."""

import importlib.util


def test_backend_is_package():
    """Test that backend is a proper Python package (has __init__.py).
    
    This test fails on the old code (base commit) because backend/ had no __init__.py,
    making it a namespace package with origin=None.
    After the fix, backend/__init__.py is added, making it a regular package.
    """
    spec = importlib.util.find_spec("backend")
    assert spec is not None, "backend module not found"
    # A proper package has origin set (not None namespace package)
    assert spec.origin is not None, (
        "backend is a namespace package (no __init__.py); "
        "expected a regular package with __init__.py"
    )
    print("test_backend_is_package: PASS - backend is a proper package")


if __name__ == "__main__":
    test_backend_is_package()
