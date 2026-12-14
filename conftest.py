"""Pytest bootstrap for stable imports from repo root."""

from __future__ import annotations

import sys
import os
import tempfile
from pathlib import Path


ROOT = Path(__file__).resolve().parent
RENIK_DIR = ROOT / "renikApp"
TMP_DIR = ROOT / ".tmp_pytest"  # gitignored, portable
TMP_DIR.mkdir(parents=True, exist_ok=True)

os.environ["TMP"] = str(TMP_DIR)
os.environ["TEMP"] = str(TMP_DIR)
os.environ["TMPDIR"] = str(TMP_DIR)
tempfile.tempdir = str(TMP_DIR)

for candidate in (ROOT, RENIK_DIR):
    value = str(candidate)
    if value not in sys.path:
        sys.path.insert(0, value)
