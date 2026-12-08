"""Pytest configuration for vuln-hunter repo root."""
import sys
from pathlib import Path

root = Path(__file__).resolve().parent
sys.path[:0] = [str(root), str(root / "backend")]
