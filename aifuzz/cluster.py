"""CASR-inspired stack-trace similarity clustering.

``dedup_key`` groups crashes by an exact normalized crash state. That is fast
and deterministic, but two crashes from the same root cause can still have
slightly different stack tails (different allocator frames, inlining drift,
extra wrapper calls). This module implements a standalone similarity metric
over normalized source-frame sequences and complete-linkage clustering,
inspired by CASR's weighted-LCS stack-trace comparison (casr stacktrace.rs:
position decay a=0.04, distance penalty r=0.13, complete-linkage merge at
distance < 0.3). Differences from CASR are explicit: frames are matched by
normalized function name (not file/line/module/offset tuples), the metric is
normalised by the maximum self-score, and crashes of different class families
are never merged (an AIFuzz safety gate).

Normalization reuses :mod:`aifuzz.scope` frame parsing and runtime-frame
filtering. Crash classes are normalized locally (no dependency on
``aifuzz.verify``) so importing this module cannot introduce an import cycle.
"""
from __future__ import annotations

import hashlib
import math
import re

from . import scope as scope_mod

CLUSTER_METHOD = "casr-inspired-weighted-lcs-complete-linkage"
DEFAULT_THRESHOLD = 0.7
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


# CASR-inspired weighted LCS alignment parameters (casr stacktrace.rs defaults:
# a=0.04 position decay, r=0.13 distance penalty; CASR merges at distance < 0.3,
# i.e. similarity > 0.7).
LCS_POS_DECAY = 0.04
LCS_DIST_PENALTY = 0.13


def _weighted_lcs_similarity(a, b):
    """Weighted LCS alignment similarity in [0, 1] (CASR-inspired).

    Matching frame at positions (i, j) contributes
    ``exp(-(min(i,j)*a + |i-j|*r))``; the best alignment score is normalised by
    the maximum self-score of the two stacks, so identical stacks score 1.0.
    """
    if not a or not b:
        return 0.0
    m, n = len(a), len(b)
    dp = [[0.0] * (n + 1) for _ in range(m + 1)]
    for i in range(1, m + 1):
        ai = a[i - 1]
        for j in range(1, n + 1):
            best = dp[i - 1][j] if dp[i - 1][j] >= dp[i][j - 1] else dp[i][j - 1]
            if ai == b[j - 1]:
                w = math.exp(-(min(i - 1, j - 1) * LCS_POS_DECAY
                               + abs((i - 1) - (j - 1)) * LCS_DIST_PENALTY))
                v = dp[i - 1][j - 1] + w
                if v > best:
                    best = v
            dp[i][j] = best
    denom = max(sum(math.exp(-LCS_POS_DECAY * i) for i in range(m)),
                sum(math.exp(-LCS_POS_DECAY * i) for i in range(n)))
    if denom <= 0.0:
        return 0.0
    return max(0.0, min(1.0, dp[m][n] / denom))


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
        if scope_mod._is_runtime_frame({"raw": s, "function": s, "file": None, "line": None}):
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
    return round(_weighted_lcs_similarity(norm_a, norm_b), 6)


def similarity(a, b):
    """Return stack-trace similarity in [0.0, 1.0] (CASR-inspired weighted LCS).

    ``a`` and ``b`` are either frame lists or entry dicts with ``class`` and
    ``frames``/``top_frames``. Different crash class families always score 0.0
    (an AIFuzz safety gate; CASR itself clusters purely on stack traces).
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
    """Cluster crash entries with complete-linkage stack-similarity clustering.

    Entries are dicts with ``class``, ``frames`` or ``top_frames`` and
    optionally ``stack_hash``, ``dedup_key`` and ``artifact``. Pairwise
    similarity is the CASR-inspired weighted LCS alignment score (0.0 across
    different crash class families). Clusters are merged complete-linkage while
    the minimum cross-cluster similarity is ``>= threshold`` (deterministic
    tie-break by lowest member indices), matching CASR's complete-linkage
    strategy at distance 0.3 (threshold 0.7).
    """
    entries = list(entries or [])
    if (isinstance(threshold, bool) or not isinstance(threshold, (int, float))
            or not math.isfinite(float(threshold)) or not 0.0 <= float(threshold) <= 1.0):
        raise ValueError("clustering threshold must be a finite number in [0, 1]")
    threshold = float(threshold)
    n = len(entries)
    raw_list = []
    norm_list = []
    cls_list = []
    for entry in entries:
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
        raw_list.append(raw_frames)
        cls_list.append(cls)
        norm_list.append(_normalize_for_similarity(raw_frames))

    sim = [[0.0] * n for _ in range(n)]
    for i in range(n):
        sim[i][i] = 1.0
        for j in range(i + 1, n):
            s = _similarity_normalized(cls_list[i], norm_list[i], cls_list[j], norm_list[j])
            sim[i][j] = sim[j][i] = s

    # Complete-linkage agglomerative clustering.
    groups = [[i] for i in range(n)]
    while len(groups) > 1:
        best_pair = None
        best_sim = -1.0
        for a in range(len(groups)):
            ga = groups[a]
            for b in range(a + 1, len(groups)):
                gb = groups[b]
                cross = min(sim[i][j] for i in ga for j in gb)
                if cross > best_sim + 1e-12:
                    best_sim = cross
                    best_pair = (a, b)
        if best_pair is None or best_sim < threshold:
            break
        a, b = best_pair
        merged = sorted(groups[a] + groups[b])
        groups = [g for k, g in enumerate(groups) if k not in (a, b)]
        groups.append(merged)
        groups.sort(key=lambda g: g[0])

    groups.sort(key=lambda g: g[0])
    used_ids = set()
    assignments = {}
    clusters = []
    for group in groups:
        rep_index = group[0]
        entry = entries[rep_index] if isinstance(entries[rep_index], dict) else {}
        cid = _cluster_id(norm_list[rep_index], used_ids)
        artifacts, stack_hashes, dedup_keys, classes = [], [], [], []
        for idx in group:
            e = entries[idx] if isinstance(entries[idx], dict) else {}
            assignments[idx] = cid
            _unique_append(artifacts, e.get("artifact"))
            _unique_append(stack_hashes, e.get("stack_hash"))
            _unique_append(dedup_keys, e.get("dedup_key"))
            _unique_append(classes, cls_list[idx])
        if len(group) > 1:
            sim_min = min(sim[i][j] for x, i in enumerate(group) for j in group[x + 1:])
        else:
            sim_min = 1.0
        rep = {
            "artifact": entry.get("artifact"),
            "stack_hash": entry.get("stack_hash"),
            "dedup_key": entry.get("dedup_key"),
            "class": cls_list[rep_index],
            "frames": raw_list[rep_index][:8],
            "normalized_frames": list(norm_list[rep_index]),
        }
        clusters.append({
            "cluster_id": cid,
            "representative": rep,
            "members": group,
            "artifacts": artifacts,
            "stack_hashes": stack_hashes,
            "dedup_keys": dedup_keys,
            "classes": classes,
            "size": len(group),
            "similarity_min": round(sim_min, 6),
            "top_frames": list(rep["frames"][:5]),
        })

    return {
        "method": CLUSTER_METHOD,
        "threshold": threshold,
        "clusters": clusters,
        "assignments": assignments,
    }
