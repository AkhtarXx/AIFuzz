#!/usr/bin/env python3
"""Compatibility shim — orchestrator now lives in ``aifuzz.orchestrator``.

Prefer: ``aifuzz orchestrate --plan ...``.
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from aifuzz.orchestrator import *  # noqa: F401,F403
from aifuzz.orchestrator import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
