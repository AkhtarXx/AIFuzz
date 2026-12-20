"""Atheris Python harness with a round-trip semantic oracle (AIFuzz python adapter demo).

Planted semantic bug: records whose value is 0xFFFF are dropped by encode(), so
decode(encode(records)) != records. The oracle raises AssertionError, which Atheris
reports as an uncaught Python exception + crash artifact.
"""
import struct
import sys

import atheris


def decode_records(buf):
    recs = []
    for i in range(0, len(buf) - 3, 4):
        key, val = struct.unpack_from("<HH", buf, i)
        recs.append((key, val))
    return recs


def encode_records(recs):
    out = bytearray()
    for key, val in recs:
        if val == 0xFFFF:
            continue  # BUG: silently drops the record, breaking the round-trip invariant
        out += struct.pack("<HH", key, val)
    return bytes(out)


@atheris.instrument_func
def TestOneInput(data):
    recs = decode_records(data)
    if not recs:
        return
    roundtrip = decode_records(encode_records(recs))
    if roundtrip != recs:
        raise AssertionError("semantic oracle: decode(encode(x)) != x")


def main():
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
