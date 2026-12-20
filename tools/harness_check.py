#!/usr/bin/env python3
"""Compatibility shim — the validator now lives in ``aifuzz.validator``.

Prefer: ``aifuzz check ...`` or ``python3 -m aifuzz check ...``.
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from aifuzz.validator import *  # noqa: F401,F403
from aifuzz.validator import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
