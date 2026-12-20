"""CASR-style stack-trace similarity clustering.

``dedup_key`` groups crashes by an exact normalized crash state. That is fast
and deterministic, but two crashes from the same root cause can still have
slightly different stack tails (different allocator frames, inlining drift,
extra wrapper calls). This module implements a standalone similarity metric
over normalized source-frame function sequences so near-duplicate stack
traces can be grouped without changing the existing exact dedup behavior.

Normalization reuses :mod:`aifuzz.scope` frame parsing and runtime-frame
filtering. Crash classes are normalized locally (no dependency on
``aifuzz.verify``) so importing this module cannot introduce an import cycle.
"""
from __future__ import annotations

import hashlib
import re

from . import scope as scope_mod

CLUSTER_METHOD = "casr-style-stack-similarity"
DEFAULT_THRESHOLD = 0.75
DEFAULT_MAX_FRAMES = 12


def _basename(path):
    return (path or "").replace("\\", "/").rsplit("/", 1)[-1]


def _normalize_function(name):
    return re.sub(r"\s+", " ", str(name or "").strip())


def normalize_frames_detailed(frames, max_frames=DEFAULT_MAX_FRAMES):
    """Normalize source frames, keeping function and file:line separately.

    Runtime/sanitizer/interceptor frames and frames that cannot be parsed into
    a function name are skipped. Paths are reduced to their basename so build
    directories do not affect the result.
    """
    if max_frames is not None and int(max_frames) <= 0:
        return []
    out = []
    for frame in frames or []:
        parsed = scope_mod.parse_frame(frame)
        if scope_mod._is_runtime_frame(parsed):
            continue
        fn = _normalize_function(parsed.get("function"))
        if not fn:
            continue
        base = _basename(parsed.get("file") or "")
        line = parsed.get("line")
        location = "%s:%s" % (base, line) if base and line is not None else (base or None)
        out.append({
            "function": fn,
            "file": base or None,
            "line": line,
            "location": location,
        })
        if max_frames is not None and len(out) >= int(max_frames):
            break
    return out


def normalize_stack(frames, max_frames=DEFAULT_MAX_FRAMES):
    """Return normalized source-frame function names in stack order.

    Only source frames are kept: runtime/interceptor frames and unparseable
    frames (or frames without a parsed function name) are skipped. Results are
    truncated to ``max_frames`` after filtering.
    """
    out = []
    for item in normalize_frames_detailed(frames, max_frames=max_frames):
        out.append(item["function"])
    return out


def class_family(cls):
    """Normalize a crash class into a coarse family name.

    Local copy of the class normalization used for verification, kept here to
    avoid importing :mod:`aifuzz.verify` (which would create a cycle).
    """
    s = str(cls or "").strip().lower()
    if not s:
        return "unknown"
    s = s.replace("addresssanitizer", "").replace("error:", "")
    s = re.sub(r"[\s:_]+", "-", s).strip("-")
    if s.startswith("asan-"):
        s = s[len("asan-"):]
    if s.startswith("ubsan"):
        s = "ubsan"
    return s or "unknown"


def _edit_distance(a, b):
    """Levenshtein edit distance between two sequences (pure Python)."""
    if a == b:
        return 0
    la, lb = len(a), len(b)
    if la == 0:
        return lb
    if lb == 0:
        return la
    prev = list(range(lb + 1))
    for i in range(1, la + 1):
        cur = [i] + [0] * lb
        ai = a[i - 1]
        for j in range(1, lb + 1):
            cost = 0 if ai == b[j - 1] else 1
            cur[j] = min(prev[j] + 1,      # deletion
                         cur[j - 1] + 1,   # insertion
                         prev[j - 1] + cost)  # substitution
        prev = cur
    return prev[lb]


def _sequence_similarity(a, b):
    if not a or not b:
        return 0.0
    dist = _edit_distance(a, b)
    return max(0.0, 1.0 - (float(dist) / float(max(len(a), len(b)))))


def _extract(item):
    """Return (class_or_None, frames_list) from a frame list or entry dict."""
    if isinstance(item, dict):
        cls = item.get("class")
        if "frames" in item and item.get("frames") is not None:
            frames = item.get("frames")
        else:
            frames = item.get("top_frames")
        if frames is None:
            frames = []
        if not isinstance(frames, (list, tuple)):
            frames = [frames]
        return cls, list(frames)
    if item is None:
        return None, []
    if isinstance(item, (list, tuple)):
        return None, list(item)
    return None, [item]


_BARE_FUNCTION_RE = re.compile(r"^[A-Za-z_~][A-Za-z0-9_:~.<>]*$")


def _normalize_for_similarity(frames, max_frames=DEFAULT_MAX_FRAMES):
    norm = normalize_stack(frames, max_frames=max_frames)
    if norm:
        return norm
    # Fallback for callers passing already-normalized function-name lists
    # (which have no file:line for parse_frame to parse).
    out = []
    for frame in frames or []:
        if not isinstance(frame, str):
            continue
        s = frame.strip()
        if not s or not _BARE_FUNCTION_RE.match(s):
            continue
        parsed = scope_mod.parse_frame(s)
        if scope_mod._is_runtime_frame(parsed):
            continue
        out.append(_normalize_function(s))
        if max_frames is not None and len(out) >= max(0, int(max_frames)):
            break
    return out


def _similarity_normalized(cls_a, norm_a, cls_b, norm_b):
    if cls_a is not None or cls_b is not None:
        if class_family(cls_a) != class_family(cls_b):
            return 0.0
    if not norm_a or not norm_b:
        return 0.0
    seq_sim = _sequence_similarity(norm_a, norm_b)
    top_a = norm_a[0] if norm_a else ""
    top_b = norm_b[0] if norm_b else ""
    bonus = 1.0 if (top_a and top_a == top_b) else 0.0
    score = 0.6 * seq_sim + 0.4 * bonus
    return round(max(0.0, min(1.0, score)), 6)


def similarity(a, b):
    """Return stack-trace similarity in [0.0, 1.0].

    ``a`` and ``b`` are either frame lists or entry dicts with ``class`` and
    ``frames``/``top_frames``. Different crash class families always score 0.0.
    Otherwise the score combines normalized Levenshtein similarity of the
    function-name sequences with a bonus for an identical top source frame.
    """
    cls_a, frames_a = _extract(a)
    cls_b, frames_b = _extract(b)
    norm_a = _normalize_for_similarity(frames_a)
    norm_b = _normalize_for_similarity(frames_b)
    return _similarity_normalized(cls_a, norm_a, cls_b, norm_b)


def _unique_append(values, value):
    if value is None or value == "":
        return
    if value not in values:
        values.append(value)


def _cluster_id(normalized_frames, used_ids):
    raw = "|".join(normalized_frames or [])
    digest = hashlib.sha1(raw.encode("utf-8", "replace")).hexdigest()[:12]
    base = "C-" + digest
    cid = base
    n = 2
    while cid in used_ids:
        cid = "%s-%d" % (base, n)
        n += 1
    used_ids.add(cid)
    return cid


def cluster_crashes(entries, threshold=DEFAULT_THRESHOLD):
    """Greedily cluster crash entries by CASR-style stack similarity.

    Entries are dicts with ``class``, ``frames`` or ``top_frames`` and
    optionally ``stack_hash``, ``dedup_key`` and ``artifact``. Iteration order
    is preserved: each entry joins the existing cluster whose representative
    is most similar (``>= threshold``), or starts a new cluster.
    """
    entries = list(entries or [])
    threshold = float(threshold)
    clusters_internal = []
    used_ids = set()
    assignments = {}

    for index, entry in enumerate(entries):
        if not isinstance(entry, dict):
            entry = {}
        cls = entry.get("class")
        if "frames" in entry and entry.get("frames") is not None:
            raw_frames = entry.get("frames")
        else:
            raw_frames = entry.get("top_frames")
        if raw_frames is None:
            raw_frames = []
        if not isinstance(raw_frames, (list, tuple)):
            raw_frames = [raw_frames]
        raw_frames = list(raw_frames)
        norm = _normalize_for_similarity(raw_frames)

        best = None
        best_sim = -1.0
        for cluster in clusters_internal:
            sim = _similarity_normalized(cls, norm, cluster["_class"], cluster["_norm"])
            if sim >= threshold and sim > best_sim:
                best = cluster
                best_sim = sim

        if best is None:
            cid = _cluster_id(norm, used_ids)
            cluster = {
                "cluster_id": cid,
                "_class": cls,
                "_norm": norm,
                "_sims": [],
                "representative": {
                    "artifact": entry.get("artifact"),
                    "stack_hash": entry.get("stack_hash"),
                    "dedup_key": entry.get("dedup_key"),
                    "class": cls,
                    "frames": raw_frames[:8],
                    "normalized_frames": list(norm),
                },
                "members": [index],
                "artifacts": [],
                "stack_hashes": [],
                "dedup_keys": [],
                "classes": [],
            }
            clusters_internal.append(cluster)
            assignments[index] = cid
            _unique_append(cluster["artifacts"], entry.get("artifact"))
            _unique_append(cluster["stack_hashes"], entry.get("stack_hash"))
            _unique_append(cluster["dedup_keys"], entry.get("dedup_key"))
            _unique_append(cluster["classes"], cls)
            continue

        best["members"].append(index)
        best["_sims"].append(best_sim)
        assignments[index] = best["cluster_id"]
        _unique_append(best["artifacts"], entry.get("artifact"))
        _unique_append(best["stack_hashes"], entry.get("stack_hash"))
        _unique_append(best["dedup_keys"], entry.get("dedup_key"))
        _unique_append(best["classes"], cls)

    clusters = []
    for cluster in clusters_internal:
        rep = cluster["representative"]
        clusters.append({
            "cluster_id": cluster["cluster_id"],
            "representative": rep,
            "members": cluster["members"],
            "artifacts": cluster["artifacts"],
            "stack_hashes": cluster["stack_hashes"],
            "dedup_keys": cluster["dedup_keys"],
            "classes": cluster["classes"],
            "size": len(cluster["members"]),
            "similarity_min": min(cluster["_sims"]) if cluster["_sims"] else 1.0,
            "top_frames": list(rep["frames"][:5]),
        })

    return {
        "method": CLUSTER_METHOD,
        "threshold": threshold,
        "clusters": clusters,
        "assignments": assignments,
    }
