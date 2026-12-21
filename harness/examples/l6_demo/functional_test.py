#!/usr/bin/env python3
"""Functional regression test used by AIFuzz L6 fix verification.

The verifier runs this script against the patched libFuzzer binary and sets
AIFUZZ_BINARY. Both a benign input and the crashing input must now exit 0.
"""
import os
import subprocess
import sys
import tempfile
from pathlib import Path


def run(binary, data):
    with tempfile.NamedTemporaryFile(delete=False) as f:
        f.write(data)
        path = f.name
    try:
        r = subprocess.run([str(binary), "-timeout=3", path],
                           capture_output=True, text=True, timeout=30)
        return r.returncode, (r.stdout + r.stderr)[-400:]
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass


def main():
    binary = os.environ.get("AIFUZZ_BINARY")
    if not binary or not Path(binary).is_file():
        print("AIFUZZ_BINARY missing or not a file")
        return 1
    for data in (b"hello", b"BOOM"):
        rc, tail = run(binary, data)
        if rc != 0:
            print("input %r exited %d: %s" % (data, rc, tail))
            return 1
    print("functional tests passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
