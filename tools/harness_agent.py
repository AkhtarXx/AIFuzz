#!/usr/bin/env python3
"""Compatibility shim — harness agent now lives in ``aifuzz.agent``.

Prefer: ``aifuzz agent --spec ... --llm-command ...``.
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from aifuzz.agent import *  # noqa: F401,F403
from aifuzz.agent import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
