"""Crash deduplication with uncertainty.

Stack hashes (class + top-3 frames) are fast but lossy: CCS 2018 measured ~16%
cross-bug hash collisions and many hashes per bug. This module builds a richer
crash state and grouping key:

    dedup_key = sha1(class | normalized source frames (top 8) | fault location)

Runtime/sanitizer frames, build paths, addresses and BuildIds are normalised
away. When several distinct dedup keys share one stack hash, they are reported
as ``collision_candidates`` instead of being silently collapsed.
"""
from __future__ import annotations

import hashlib
import re

from . import scope as scope_mod


def _basename(path):
    return (path or "").replace("\\", "/").rsplit("/", 1)[-1]


def normalize_frame(frame):
    p = scope_mod.parse_frame(frame)
    if p.get("function") and p.get("file"):
        return "%s %s:%s" % (p["function"], _basename(p["file"]), p["line"])
    if p.get("file"):
        return "%s:%s" % (_basename(p["file"]), p["line"])
    s = str(frame or "").strip()
    s = re.sub(r"0x[0-9a-fA-F]+", "0xADDR", s)
    s = re.sub(r"\(BuildId:[^)]*\)", "", s)
    s = re.sub(r"\([^)]*\+0x[0-9a-fA-F]+\)", "(...)", s)
    return s.strip()


def source_frames(frames):
    """Normalized non-runtime source frames (function + file:line), in order."""
    out = []
    for f in frames or []:
        p = scope_mod.parse_frame(f)
        if scope_mod._is_runtime_frame(p):
            continue
        if p.get("function") and p.get("file"):
            out.append(normalize_frame(f))
    return out


def crash_state(cls, frames):
    sf = source_frames(frames)
    return {
        "class": cls or "unknown",
        "normalized_frames": sf[:8],
        "fault_location": sf[0] if sf else None,
        "frame_count": len(sf),
    }


def dedup_key(cls, frames):
    st = crash_state(cls, frames)
    raw = "|".join([st["class"]] + st["normalized_frames"] + [str(st["fault_location"])])
    return hashlib.sha1(raw.encode("utf-8", "replace")).hexdigest()[:16]


def cluster(entries):
    """Cluster crash entries by dedup_key; report stack-hash collision candidates.

    Each entry needs ``class`` and ``frames`` (or ``top_frames``) and optionally
    ``stack_hash``. Returns (groups: dict[dedup_key, list[entry+state]],
    collisions: list[{stack_hash, dedup_keys}]).
    """
    groups = {}
    stack_to_keys = {}
    for e in entries:
        cls = e.get("class")
        frames = e.get("frames") or e.get("top_frames") or []
        st = crash_state(cls, frames)
        dk = dedup_key(cls, frames)
        item = dict(e)
        item["crash_state"] = st
        item["dedup_key"] = dk
        groups.setdefault(dk, []).append(item)
        sh = e.get("stack_hash")
        if sh:
            stack_to_keys.setdefault(sh, set()).add(dk)
    collisions = [{"stack_hash": sh, "dedup_keys": sorted(keys)}
                  for sh, keys in stack_to_keys.items() if len(keys) > 1]
    return groups, collisions
