"""Scope maps: tell humans and AI agents where to look - and where not to look.

A scope map combines:
  * declarative rules from ``scope.yaml`` (in_scope / out_of_scope, each with a reason)
  * dynamic per-function coverage data (llvm-cov export via the validator)
  * focus heuristics that rank unreached in-scope functions (where to look)
  * explicit exclusion rules and an aggregated "do not look" section

The same rules also classify crash stack frames for claim verification, so a
report whose fault site is out of scope can never be accepted as an in-scope bug.
"""
from __future__ import annotations

import fnmatch
import json
import posixpath
import re
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from . import static_reach
from . import validator as hc
from .common import (ROOT, dump_json, find_target_dir, load_yaml_file,
                     now_iso, sha256_file)

SCOPE_SCHEMA = "aifuzz.scope.v1"
SCOPE_MAP_SCHEMA = "aifuzz.scopemap.v1"
SCOPE_FILE = "scope.yaml"

TOP_KEYS = {"schema", "target", "description", "in_scope", "out_of_scope",
            "entry_points", "oracles", "known_bugs", "focus", "limits", "notes",
            "static"}
RULE_KEYS = {"pattern", "function_pattern", "reason", "priority", "tags"}
ENTRY_KEYS = {"function", "file", "description"}
ORACLE_KEYS = {"kind", "name", "description"}
KNOWN_BUG_KEYS = {"stack_hash", "dedup_key", "id", "status", "description", "notes"}
FOCUS_KEYS = {"name_keywords", "exclude_keywords", "min_regions", "max_look_here"}
LIMIT_KEYS = {"max_frames"}
STATIC_KEYS = {"source_dirs", "extra_sources", "reachability_file",
               "max_files", "max_file_bytes", "engine"}
PRIORITIES = {"high", "medium", "low"}

DEFAULT_FOCUS_KEYWORDS = [
    "parse", "read", "decode", "unpack", "load", "chunk", "process", "validate",
    "handle", "filter", "transform", "expand", "inflate", "decompress", "scan",
    "convert", "mutate", "deserialize", "serialize", "header", "packet", "record",
    "token", "lex", "eval", "execute", "interp", "resize", "copy", "write",
    "flush", "encode", "combine", "compose", "assemble", "check", "verify",
]
DEFAULT_EXCLUDE_KEYWORDS = [
    "_init", "_destroy", "_free", "_set_", "version", "copyright", "warn",
    "log", "debug", "print", "test_", "_test", "bench", "dummy", "unused",
    "stub", "noop", "no_op", "_new_", "create_info", "get_", "set_",
]
DEFAULT_MAX_LOOK_HERE = 25


class ScopeError(Exception):
    pass


def _norm_path(p):
    s = str(p or "").replace("\\", "/")
    if not s:
        return ""
    s = posixpath.normpath(s)
    if s == ".":
        return ""
    while s.startswith("./"):
        s = s[2:]
    return s


def _glob_match(pattern, path):
    """Match a glob against a path: full path, basename, or any path suffix.

    Supports patterns like ``png*.c`` (basename), ``contrib/*`` (suffix) and
    ``*/arm/*`` (segment anywhere in the path).
    """
    path = _norm_path(path)
    pattern = _norm_path(pattern)
    if not path or not pattern:
        return False
    base = path.rsplit("/", 1)[-1]
    if fnmatch.fnmatchcase(base, pattern):
        return True
    if fnmatch.fnmatchcase(path, pattern):
        return True
    if fnmatch.fnmatchcase("/" + path, pattern):
        return True
    parts = path.split("/")
    for i in range(1, len(parts)):
        suffix = "/".join(parts[i:])
        if fnmatch.fnmatchcase(suffix, pattern):
            return True
    if pattern.startswith("*/"):
        tail = pattern[2:]
        for i in range(len(parts)):
            suffix = "/".join(parts[i:])
            if fnmatch.fnmatchcase(suffix, tail):
                return True
    return False


def path_matches(pattern, path):
    return _glob_match(pattern, path)


def _rule_matches(rule, name, file):
    fp = rule.get("function_pattern")
    if fp:
        if not name or not fnmatch.fnmatchcase(name, fp):
            return False
    pat = rule.get("pattern")
    if pat:
        if not file or not _glob_match(pat, file):
            return False
    return bool(fp or pat)


def validate_scope(scope, manifest=None):
    errors = []
    if not isinstance(scope, dict):
        return ["scope root must be a mapping"]
    unknown = sorted(set(scope) - TOP_KEYS)
    if unknown:
        errors.append("unknown scope key(s): %s" % ", ".join(map(str, unknown)))
    if "schema" in scope and scope["schema"] != SCOPE_SCHEMA:
        errors.append("scope.schema must be %s" % SCOPE_SCHEMA)
    if "target" in scope and (not isinstance(scope["target"], str) or not scope["target"].strip()):
        errors.append("scope.target must be a non-empty string")
    elif manifest and "target" in scope and scope["target"] != manifest.get("name"):
        errors.append("scope.target (%s) must equal manifest name (%s)"
                      % (scope["target"], manifest.get("name")))
    if "description" in scope and not isinstance(scope["description"], str):
        errors.append("scope.description must be a string")
    if "notes" in scope and not isinstance(scope["notes"], str):
        errors.append("scope.notes must be a string")
    for section in ("in_scope", "out_of_scope"):
        rules = scope.get(section, [])
        if not isinstance(rules, list):
            errors.append("scope.%s must be a list" % section)
            continue
        for i, rule in enumerate(rules):
            if not isinstance(rule, dict):
                errors.append("scope.%s[%d] must be a mapping" % (section, i))
                continue
            bad = sorted(set(rule) - RULE_KEYS)
            if bad:
                errors.append("scope.%s[%d] unknown key(s): %s" % (section, i, ", ".join(bad)))
            if not rule.get("pattern") and not rule.get("function_pattern"):
                errors.append("scope.%s[%d] needs pattern and/or function_pattern" % (section, i))
            for k in ("pattern", "function_pattern", "reason"):
                if k in rule and not isinstance(rule[k], str):
                    errors.append("scope.%s[%d].%s must be a string" % (section, i, k))
            if not rule.get("reason"):
                errors.append("scope.%s[%d].reason is required (why in/out of scope)" % (section, i))
            if "priority" in rule and rule["priority"] not in PRIORITIES:
                errors.append("scope.%s[%d].priority must be one of %s"
                              % (section, i, "/".join(sorted(PRIORITIES))))
            if "tags" in rule and (not isinstance(rule["tags"], list)
                                   or not all(isinstance(t, str) for t in rule["tags"])):
                errors.append("scope.%s[%d].tags must be a list of strings" % (section, i))
    for section, keys in (("entry_points", ENTRY_KEYS), ("oracles", ORACLE_KEYS),
                          ("known_bugs", KNOWN_BUG_KEYS)):
        items = scope.get(section, [])
        if not isinstance(items, list):
            errors.append("scope.%s must be a list" % section)
            continue
        for i, item in enumerate(items):
            if not isinstance(item, dict):
                errors.append("scope.%s[%d] must be a mapping" % (section, i))
                continue
            bad = sorted(set(item) - keys)
            if bad:
                errors.append("scope.%s[%d] unknown key(s): %s" % (section, i, ", ".join(bad)))
            for k in keys:
                if k in item and (not isinstance(item[k], str) or not item[k].strip()):
                    errors.append("scope.%s[%d].%s must be a non-empty string" % (section, i, k))
            if section == "entry_points" and not item.get("function"):
                errors.append("scope.entry_points[%d].function is required" % i)
            if section == "oracles" and not item.get("kind"):
                errors.append("scope.oracles[%d].kind is required" % i)
            if section == "known_bugs" and not item.get("stack_hash") and not item.get("dedup_key"):
                errors.append("scope.known_bugs[%d] requires stack_hash or dedup_key" % i)
    focus = scope.get("focus", {})
    if not isinstance(focus, dict):
        errors.append("scope.focus must be a mapping")
    else:
        bad = sorted(set(focus) - FOCUS_KEYS)
        if bad:
            errors.append("scope.focus unknown key(s): %s" % ", ".join(bad))
        for k in ("name_keywords", "exclude_keywords"):
            if k in focus and (not isinstance(focus[k], list)
                               or not all(isinstance(x, str) for x in focus[k])):
                errors.append("scope.focus.%s must be a list of strings" % k)
        for k in ("min_regions", "max_look_here"):
            if k in focus and (isinstance(focus[k], bool) or not isinstance(focus[k], int)
                               or focus[k] < 0):
                errors.append("scope.focus.%s must be a non-negative integer" % k)
    limits = scope.get("limits", {})
    if not isinstance(limits, dict):
        errors.append("scope.limits must be a mapping")
    else:
        bad = sorted(set(limits) - LIMIT_KEYS)
        if bad:
            errors.append("scope.limits unknown key(s): %s" % ", ".join(bad))
        if "max_frames" in limits and (isinstance(limits["max_frames"], bool)
                                       or not isinstance(limits["max_frames"], int)
                                       or limits["max_frames"] < 1):
            errors.append("scope.limits.max_frames must be a positive integer")
    st = scope.get("static", {})
    if not isinstance(st, dict):
        errors.append("scope.static must be a mapping")
    else:
        bad = sorted(set(st) - STATIC_KEYS)
        if bad:
            errors.append("scope.static unknown key(s): %s" % ", ".join(bad))
        for k in ("source_dirs", "extra_sources"):
            if k in st and (not isinstance(st[k], list)
                            or not all(isinstance(x, str) and x.strip() for x in st[k])):
                errors.append("scope.static.%s must be a list of non-empty strings" % k)
        if "reachability_file" in st and (not isinstance(st["reachability_file"], str)
                                          or not st["reachability_file"].strip()):
            errors.append("scope.static.reachability_file must be a non-empty string")
        for k in ("max_files", "max_file_bytes"):
            if k in st and (isinstance(st[k], bool) or not isinstance(st[k], int) or st[k] < 1):
                errors.append("scope.static.%s must be a positive integer" % k)
        if "engine" in st and st["engine"] not in ("auto", "clang-ast", "heuristic"):
            errors.append("scope.static.engine must be one of auto/clang-ast/heuristic")
    return errors


def default_scope(manifest):
    """Fail-closed default: no function is in scope until scope.yaml says so.

    Manifest sources are harness/entry glue unless an explicit in_scope rule lists
    them (planted-bug self-test targets do exactly that in their scope.yaml).
    """
    return {
        "schema": SCOPE_SCHEMA,
        "target": manifest.get("name"),
        "description": "auto-generated default scope (no scope.yaml present; add in_scope rules)",
        "in_scope": [],
        "out_of_scope": [],
        "entry_points": [{"function": "LLVMFuzzerTestOneInput",
                          "description": "libFuzzer/AFL++/honggfuzz harness ABI entry point"}],
        "oracles": [{"kind": "sanitizer", "name": s} for s in (manifest.get("sanitizers") or [])],
        "known_bugs": [],
        "focus": {"name_keywords": list(DEFAULT_FOCUS_KEYWORDS),
                  "exclude_keywords": list(DEFAULT_EXCLUDE_KEYWORDS),
                  "max_look_here": DEFAULT_MAX_LOOK_HERE},
        "limits": {"max_frames": 5},
        "static": {},
        "notes": "default_scope=true: no scope.yaml in_scope rules; add scope.yaml to enable findings",
        "default_scope": True,
    }


def load_scope(target_dir, manifest):
    path = Path(target_dir) / SCOPE_FILE
    if not path.is_file():
        return default_scope(manifest)
    try:
        scope = load_yaml_file(path)
    except Exception as e:
        raise ScopeError("invalid %s: %s" % (SCOPE_FILE, str(e).splitlines()[0]))
    if scope is None:
        scope = {}
    errors = validate_scope(scope, manifest)
    if errors:
        raise ScopeError("; ".join(errors))
    scope = dict(scope)
    scope.setdefault("schema", SCOPE_SCHEMA)
    scope.setdefault("in_scope", [])
    scope.setdefault("out_of_scope", [])
    scope.setdefault("entry_points", [{"function": "LLVMFuzzerTestOneInput"}])
    scope.setdefault("oracles", [{"kind": "sanitizer", "name": s}
                                 for s in (manifest.get("sanitizers") or [])])
    scope.setdefault("known_bugs", [])
    focus = dict(scope.get("focus") or {})
    focus.setdefault("name_keywords", list(DEFAULT_FOCUS_KEYWORDS))
    focus.setdefault("exclude_keywords", list(DEFAULT_EXCLUDE_KEYWORDS))
    focus.setdefault("max_look_here", DEFAULT_MAX_LOOK_HERE)
    scope["focus"] = focus
    limits = dict(scope.get("limits") or {})
    limits.setdefault("max_frames", 5)
    scope["limits"] = limits
    scope["static"] = dict(scope.get("static") or {})
    scope["default_scope"] = False
    return scope


def _normalize_language_file(file, manifest):
    """Map compiler-generated Rust source copies back to the manifest source name."""
    if not file or not isinstance(manifest, dict):
        return file
    if manifest.get("language") != "rust":
        return file
    sources = manifest.get("sources") or []
    if not (isinstance(sources, list) and len(sources) == 1
            and isinstance(sources[0], str) and sources[0].endswith(".rs")):
        return file
    base = str(file).replace("\\", "/").rsplit("/", 1)[-1]
    target = str(manifest.get("name") or "")
    src_base = sources[0].replace("\\", "/").rsplit("/", 1)[-1]
    if base in (src_base, target + ".rs", target.replace("-", "_") + ".rs"):
        return sources[0]
    return file


def classify_function(name, file, scope, manifest):
    """Classify one function as in_scope/out_of_scope with a human-readable reason."""
    name = name or ""
    file = _normalize_language_file(_norm_path(file), manifest)
    for rule in scope.get("out_of_scope", []):
        if _rule_matches(rule, name, file):
            return {"in_scope": False, "explicit": True, "priority": None,
                    "reason": rule.get("reason", "out of scope"),
                    "rule": _rule_summary(rule)}
    for rule in scope.get("in_scope", []):
        if _rule_matches(rule, name, file):
            return {"in_scope": True, "explicit": True,
                    "priority": rule.get("priority", "medium"),
                    "reason": rule.get("reason", "in scope"),
                    "rule": _rule_summary(rule)}
    for src in manifest.get("sources", []):
        if _glob_match(src, file):
            # Harness sources are entry glue, not the target library: a crash
            # rooted there is a harness bug unless an explicit in_scope rule above
            # listed the file (planted-bug self-test targets do that on purpose).
            return {"in_scope": False, "explicit": True, "priority": None,
                    "reason": "harness/entry source (not listed in scope.yaml in_scope)",
                    "rule": {"pattern": src, "harness": True}}
    return {"in_scope": False, "explicit": False, "priority": None,
            "reason": "not listed in scope (fail-closed)", "rule": None}


def _rule_summary(rule):
    out = {}
    for k in ("pattern", "function_pattern", "reason", "priority"):
        if k in rule:
            out[k] = rule[k]
    return out


def _focus_score(entry, focus, min_regions):
    name = (entry.get("name") or "").lower()
    reasons = []
    prio = entry.get("priority") or "medium"
    score = {"high": 30.0, "medium": 20.0, "low": 10.0}.get(prio, 10.0)
    hits = 0
    for kw in focus.get("name_keywords", []):
        if kw.lower() in name:
            hits += 1
            if hits <= 3:
                score += 8.0
                reasons.append("keyword:%s" % kw)
    penalties = 0
    for kw in focus.get("exclude_keywords", []):
        if kw.lower() in name:
            penalties += 1
            if penalties <= 2:
                score -= 12.0
                reasons.append("exclude:%s" % kw)
    regions = int(entry.get("regions") or 0)
    score += min(regions, 30) * 0.2
    if regions and regions < max(1, min_regions):
        score -= 3.0
        reasons.append("small:%d" % regions)
    return round(score, 2), reasons


def build_scope_map(manifest, scope, functions, limit=None, coverage_source="none",
                    static_info=None):
    focus = scope.get("focus", {})
    min_regions = int(focus.get("min_regions", 1) or 1)
    if limit is None:
        limit = int(focus.get("max_look_here", DEFAULT_MAX_LOOK_HERE) or DEFAULT_MAX_LOOK_HERE)
    entries = []
    static_mismatches = []
    for fn in functions or []:
        cls = classify_function(fn.get("name"), fn.get("file"), scope, manifest)
        entry = {
            "name": fn.get("name") or "?",
            "file": _norm_path(fn.get("file")),
            "count": int(fn.get("count") or 0),
            "regions": int(fn.get("regions") or 0),
            "reached": int(fn.get("count") or 0) > 0,
            "in_scope": cls["in_scope"],
            "explicit": cls["explicit"],
            "priority": cls["priority"],
            "reason": cls["reason"],
        }
        sr = static_reach.lookup(static_info, entry["name"], entry["file"])
        if entry["reached"] and sr is False:
            # Dynamic coverage is ground truth: never let a static heuristic claim
            # that a dynamically reached function is unreachable.
            static_mismatches.append(entry["name"])
            sr = True
            entry["static_note"] = "dynamically reached (static analysis missed it)"
        entry["static_reachable"] = sr
        if not entry["in_scope"]:
            entry["status"] = "out_of_scope"
        elif entry["reached"]:
            entry["status"] = "covered"
        elif entry["static_reachable"] is False:
            entry["status"] = "unreachable"
        elif entry["static_reachable"] is True:
            entry["status"] = "reachable_uncovered"
        else:
            entry["status"] = "uncovered_unknown"
        score, reasons = _focus_score(entry, focus, min_regions)
        if entry["in_scope"] and not entry["reached"] and entry["static_reachable"] is True:
            score += 5.0
            reasons.append("static:reachable")
        entry["focus_score"] = score
        entry["focus_reasons"] = reasons
        entries.append(entry)

    in_scope = [e for e in entries if e["in_scope"]]
    out_scope = [e for e in entries if not e["in_scope"]]
    # Static unreachable functions are deprioritized into their own bucket instead
    # of being ranked as places to look (heuristic: indirect calls may be missed,
    # so they are never hard-rejected by verification).
    look_here = sorted([e for e in in_scope if not e["reached"] and e["static_reachable"] is not False],
                       key=lambda e: (-e["focus_score"], e["name"]))[:limit]
    unreachable = sorted([e for e in in_scope if not e["reached"] and e["static_reachable"] is False],
                         key=lambda e: (-e["focus_score"], e["name"]))
    already = sorted([e for e in in_scope if e["reached"]],
                     key=lambda e: (-e["focus_score"], e["name"]))[:limit]

    # Aggregate "where not to look" by exclusion rule, preserving rule order.
    groups = []
    index = {}
    for rule in scope.get("out_of_scope", []):
        key = (rule.get("pattern"), rule.get("function_pattern"), rule.get("reason"))
        g = {"pattern": rule.get("pattern"), "function_pattern": rule.get("function_pattern"),
             "reason": rule.get("reason"), "function_count": 0, "reached_count": 0,
             "examples": []}
        index[key] = g
        groups.append(g)
    default_group = None
    for e in out_scope:
        matched = None
        for rule in scope.get("out_of_scope", []):
            if _rule_matches(rule, e["name"], e["file"]):
                matched = (rule.get("pattern"), rule.get("function_pattern"), rule.get("reason"))
                break
        if matched is not None and matched in index:
            g = index[matched]
        else:
            if default_group is None:
                default_group = {"pattern": None, "function_pattern": None,
                                 "reason": "not listed in scope (fail-closed)",
                                 "function_count": 0, "reached_count": 0, "examples": []}
                groups.append(default_group)
            g = default_group
        g["function_count"] += 1
        if e["reached"]:
            g["reached_count"] += 1
        if len(g["examples"]) < 5:
            g["examples"].append({"name": e["name"], "file": e["file"], "reached": e["reached"]})

    unreached_in_scope = [e for e in in_scope if not e["reached"]]
    summary = {
        "functions_total": len(entries),
        "in_scope_functions": len(in_scope),
        "out_of_scope_functions": len(out_scope),
        "in_scope_reached": len([e for e in in_scope if e["reached"]]),
        "in_scope_unreached": len(unreached_in_scope),
        "in_scope_pct": round(100.0 * len([e for e in in_scope if e["reached"]]) / len(in_scope), 1)
        if in_scope else 0.0,
        "in_scope_static_unreachable": len(unreachable),
        "in_scope_reachable_uncovered": len([e for e in unreached_in_scope
                                             if e["static_reachable"] is True]),
        "in_scope_uncovered_unknown": len([e for e in unreached_in_scope
                                           if e["static_reachable"] is None]),
        "out_of_scope_reached": len([e for e in out_scope if e["reached"]]),
    }
    warnings = []
    if not functions:
        warnings.append("no coverage function data available; scope rules only")
    if scope.get("default_scope"):
        warnings.append("default scope in use (no scope.yaml): no function is in scope; add in_scope rules")
    elif functions and in_scope == []:
        warnings.append("in_scope rules match zero functions in the coverage data; check patterns")
    if functions and in_scope and len(in_scope) < 0.1 * len(entries):
        warnings.append("in_scope matches less than 10%% of instrumented functions (%d/%d)"
                        % (len(in_scope), len(entries)))
    static_out = None
    if static_info:
        static_out = {
            "available": bool(static_info.get("available")),
            "method": static_info.get("method"),
            "entry_functions": static_info.get("entry_functions", []),
            "source_files_count": len(static_info.get("source_files", [])),
            "defined_functions": len(static_info.get("defined", set())),
            "reachable_functions": len(static_info.get("reachable", set())),
            "unreachable_functions": len((static_info.get("unreachable") or set())
                                         - set(static_mismatches)),
            "raw_unreachable_functions": len(static_info.get("unreachable", set())),
            "partial": bool(static_info.get("partial")),
            "failed_files": list(static_info.get("failed_files") or []),
            "unresolved_calls": static_info.get("unresolved_calls", [])[:30],
            "unreachable_in_scope": [e["name"] for e in unreachable][:50],
            "dynamic_static_mismatches": static_mismatches[:50],
            "warnings": static_info.get("warnings", []),
            "confidence": ("high (external tool)" if str(static_info.get("method", "")).startswith("external")
                           else "high (clang AST)" if static_info.get("method") == "clang-ast"
                           else "heuristic (indirect calls unresolved)"),
        }
        warnings.extend(static_info.get("warnings", []))
        if static_mismatches:
            warnings.append("static analysis missed %d dynamically reached function(s); treated as "
                            "reachable: %s" % (len(static_mismatches), ", ".join(static_mismatches[:8])))
    return {
        "schema": SCOPE_MAP_SCHEMA,
        "aifuzz_version": __version__,
        "target": manifest.get("name"),
        "generated": now_iso(),
        "coverage_source": coverage_source,
        "description": scope.get("description", ""),
        "summary": summary,
        "look_here": look_here,
        "unreachable": unreachable[:limit],
        "already_covered": already,
        "do_not_look": groups,
        "static": static_out,
        "scope_rules": {
            "in_scope": [_rule_summary(r) for r in scope.get("in_scope", [])],
            "out_of_scope": [_rule_summary(r) for r in scope.get("out_of_scope", [])],
        },
        "entry_points": scope.get("entry_points", []),
        "oracles": scope.get("oracles", []),
        "known_bugs": scope.get("known_bugs", []),
        "focus": {"name_keywords": focus.get("name_keywords", []),
                  "exclude_keywords": focus.get("exclude_keywords", [])},
        "limits": scope.get("limits", {"max_frames": 5}),
        "default_scope": bool(scope.get("default_scope")),
        "warnings": warnings,
    }


_FRAME_RE = re.compile(
    r"^(?:#\d+\s+)?(?:0x[0-9a-fA-F]+\s+)?(?:in\s+)?"
    r"(?P<func>.+?)\s+(?P<file>[^\s:]+):(?P<line>\d+)(?::\d+)?(?:\s|$)")
_UBSAN_RE = re.compile(r"^(?P<kind>[a-z0-9_-]+)\s+at\s+(?P<file>[^\s:]+):(?P<line>\d+)")

RUNTIME_FUNCTION_PREFIXES = (
    "__asan_", "__interceptor_", "__ubsan_", "__sanitizer_", "__lsan_", "__msan_",
    "_sanitizer_", "__cxa_", "sanitizer::", "core::", "std::", "alloc::", "__rust_",
)
RUNTIME_FILE_MARKERS = (
    "sanitizer_common_interceptors", "asan_interceptors", "asan_rtl", "ubsan_rtl",
    "/usr/include/", "/usr/lib/gcc/", "/libfuzzer/", "libfuzzer-sys",
    "/rustc/", "library/core/src/", "library/std/src/", "library/alloc/src/",
    "cargo/registry/src/", "/.cargo/registry/",
)


def _is_runtime_frame(parsed):
    fn = parsed.get("function") or ""
    if any(fn.startswith(p) for p in RUNTIME_FUNCTION_PREFIXES):
        return True
    f = (parsed.get("file") or "").lower()
    if any(m in f for m in RUNTIME_FILE_MARKERS):
        return True
    raw = (parsed.get("raw") or "").lower()
    if "fuzzer::" in raw or "(buildid:" in raw:
        return True
    return bool(re.search(r"\+0x[0-9a-f]+\)", raw))


def parse_frame(frame):
    s = str(frame or "").strip()
    m = _UBSAN_RE.match(s)
    if m:
        return {"raw": s, "function": None, "file": _norm_path(m.group("file")),
                "line": int(m.group("line")), "kind": m.group("kind")}
    m = _FRAME_RE.match(s)
    if m:
        fn = m.group("func").strip()
        if fn.lower().startswith("in "):
            fn = fn[3:].strip()
        return {"raw": s, "function": fn, "file": _norm_path(m.group("file")),
                "line": int(m.group("line"))}
    return {"raw": s, "function": None, "file": None, "line": None}


def check_frames_scope(frames, scope, manifest):
    """Classify crash stack frames; the topmost non-runtime frame decides scope.

    Runtime/sanitizer interceptor frames are recorded with role=runtime and skipped
    so an ASan interceptor on top of a library frame cannot turn a real in-scope bug
    into an out-of-scope verdict. Every frame is classified (root/harness/
    out_of_scope/runtime) and kept in the output for auditability.
    """
    detail = []
    top = None
    for frame in frames or []:
        parsed = parse_frame(frame)
        cls = classify_function(parsed.get("function") or "", parsed.get("file") or "",
                                scope, manifest)
        runtime = _is_runtime_frame(parsed)
        item = dict(parsed)
        item.update({"in_scope": cls["in_scope"], "explicit": cls["explicit"],
                     "reason": cls["reason"], "priority": cls["priority"],
                     "rule": cls["rule"]})
        if runtime:
            item["role"] = "runtime"
        elif not (parsed.get("function") or parsed.get("file")):
            item["role"] = "unparsed"
        elif cls["in_scope"]:
            item["role"] = "in_scope"
        elif (cls.get("rule") or {}).get("harness"):
            item["role"] = "harness"
        else:
            item["role"] = "out_of_scope"
        detail.append(item)
        if top is None and item["role"] != "runtime" and item["role"] != "unparsed":
            top = item
            top["role"] = "root"
    if top is None:
        return {"ok": False, "verdict": "unknown", "reason": "no parseable non-runtime stack frames",
                "top_frame": None, "frames": detail}
    if not top["in_scope"]:
        return {"ok": False, "verdict": "out_of_scope",
                "reason": "root frame %s is out of scope (%s): %s"
                % (top.get("function") or top.get("file"), top.get("role"), top["reason"]),
                "top_frame": top, "frames": detail}
    return {"ok": True, "verdict": "in_scope",
            "reason": "root frame %s is in scope: %s"
            % (top.get("function") or top.get("file"), top["reason"]),
            "top_frame": top, "frames": detail}


def collect_scope_functions(target_dir, manifest, workdir, corpus_dir=None, engines=None):
    """Build coverage binary, replay seeds/corpus, return (functions, source_label, error)."""
    hc.load_env_file()
    engines = engines or hc.detect_engines()
    if not engines.get("libfuzzer"):
        return None, "none", "libFuzzer toolchain unavailable"
    workdir = Path(workdir)
    workdir.mkdir(parents=True, exist_ok=True)
    build_dir = workdir / "build-coverage"
    binary, err = hc.build_coverage_binary(target_dir, manifest, build_dir, engines)
    if binary is None:
        return None, "none", err or "coverage build failed"
    if corpus_dir:
        corpus = Path(corpus_dir)
        source = "corpus:%s" % corpus
    else:
        corpus, notes, seed_err = hc.ensure_seeds(target_dir, manifest, workdir)
        if seed_err:
            return None, "none", seed_err
        source = "seeds"
    funcs, err = hc.coverage_function_details(binary, corpus, build_dir, manifest)
    if funcs is None:
        return None, source, err or "coverage measurement failed"
    return funcs, source, None


def _scope_cache_path(name):
    return Path.home() / ".aifuzz" / "scope" / (name + ".json")


def _dir_fingerprint(path):
    path = Path(path)
    if path.is_file():
        try:
            if path.stat().st_size <= 2_000_000:
                return "file:" + sha256_file(path)
            st = path.stat()
            return "file:%d:%d" % (st.st_size, st.st_mtime_ns)
        except OSError:
            return "missing"
    if not path.is_dir():
        return "missing"
    h = []
    try:
        items = sorted(path.rglob("*"))
    except OSError:
        items = []
    for p in items:
        if not p.is_file():
            continue
        try:
            rel = str(p.relative_to(path)).replace("\\", "/")
            if p.stat().st_size <= 2_000_000 and len(h) < 5000:
                h.append("%s:%s" % (rel, sha256_file(p)))
            else:
                st = p.stat()
                h.append("%s:%d:%d" % (rel, st.st_size, st.st_mtime_ns))
        except OSError:
            continue
    return sha256_file_text("\n".join(h))


def sha256_file_text(text):
    import hashlib
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()


def _scope_fingerprint(target_dir, manifest, scope, corpus_dir=None):
    target_dir = Path(target_dir)
    parts = [sha256_file(target_dir / "manifest.yaml")]
    sp = target_dir / SCOPE_FILE
    if sp.is_file():
        parts.append(sha256_file(sp))
    for src in manifest.get("sources", []):
        p = target_dir / src
        if p.is_file():
            parts.append("%s:%s" % (src, sha256_file(p)))
    env_path = Path.home() / ".aifuzz" / "env.sh"
    if env_path.is_file():
        parts.append("env:" + sha256_file(env_path))
    if corpus_dir:
        parts.append("corpus:%s:%s" % (Path(corpus_dir).resolve(), _dir_fingerprint(corpus_dir)))
    else:
        seeds = manifest.get("fuzz", {}).get("seeds")
        if seeds:
            seeds_path = Path(seeds)
            if not seeds_path.is_absolute():
                seeds_path = target_dir / seeds_path
            parts.append("seeds:" + _dir_fingerprint(seeds_path))
        gen = manifest.get("fuzz", {}).get("seed_gen")
        if gen and (target_dir / gen).is_file():
            parts.append("seedgen:" + sha256_file(target_dir / gen))
    parts.append(json.dumps(scope, sort_keys=True, default=str))
    parts.append("static:" + static_reach.static_fingerprint(scope, target_dir))
    parts.append("version:" + __version__)
    return sha256_file_text("|".join(parts))


def generate_scope_map(target_name, workdir=None, refresh=False, limit=None,
                       corpus_dir=None, use_cache=True, engines=None):
    """Generate (or load cached) scope map for a target. Returns (scope_map, scope)."""
    target_dir = find_target_dir(target_name)
    if target_dir is None:
        raise ScopeError("target not found: %s" % target_name)
    manifest = hc.load_manifest(target_dir)
    scope = load_scope(target_dir, manifest)
    fingerprint = _scope_fingerprint(target_dir, manifest, scope, corpus_dir=corpus_dir)
    cache = _scope_cache_path(manifest["name"])
    if use_cache and not refresh and cache.is_file():
        try:
            cached = json.loads(cache.read_text(encoding="utf-8"))
            cm = cached.get("scope_map") or {}
            if (cached.get("fingerprint") == fingerprint
                    and cm.get("schema") == SCOPE_MAP_SCHEMA
                    and cm.get("target") == manifest["name"]
                    and (limit is None or cached.get("limit") == limit)):
                return cm, scope
        except Exception:
            pass
    work = Path(workdir) if workdir else (Path.home() / ".aifuzz" / "scope-work")
    funcs, source, err = collect_scope_functions(target_dir, manifest, work / manifest["name"],
                                                 corpus_dir=corpus_dir, engines=engines)
    warnings_extra = []
    if err:
        warnings_extra.append("coverage collection failed: %s" % err)
        funcs = []
    coverage_files = ({Path(f["file"]).name for f in funcs if f.get("file")}
                      if funcs else None)
    static_info = static_reach.analyze(target_dir, manifest, scope,
                                       coverage_files=coverage_files)
    smap = build_scope_map(manifest, scope, funcs, limit=limit, coverage_source=source,
                           static_info=static_info)
    smap["warnings"].extend(warnings_extra)
    smap["fingerprint"] = fingerprint
    smap["target_dir"] = str(target_dir)
    if not err and funcs:
        try:
            dump_json({"fingerprint": fingerprint, "limit": limit, "scope_map": smap}, cache)
        except OSError:
            pass
    return smap, scope


def scope_check_target(target_name, frames):
    """Scope-check stack frames against a target's scope rules (no coverage run needed)."""
    target_dir = find_target_dir(target_name)
    if target_dir is None:
        raise ScopeError("target not found: %s" % target_name)
    manifest = hc.load_manifest(target_dir)
    scope = load_scope(target_dir, manifest)
    return check_frames_scope(frames, scope, manifest)


def render_scope_text(smap, limit=25):
    s = smap.get("summary", {})
    lines = []
    lines.append("=== SCOPE MAP: %s ===" % smap.get("target"))
    if smap.get("description"):
        lines.append(smap["description"])
    lines.append("coverage source: %s | functions: %d total, %d in scope (%d reached, %d unreached, %s%%), %d out of scope"
                 % (smap.get("coverage_source"), s.get("functions_total", 0),
                    s.get("in_scope_functions", 0), s.get("in_scope_reached", 0),
                    s.get("in_scope_unreached", 0), s.get("in_scope_pct", 0.0),
                    s.get("out_of_scope_functions", 0)))
    st = smap.get("static") or {}
    if st:
        if st.get("available"):
            lines.append("static reachability: %s (%d source files, %d defined, %d reachable, %d unreachable; %s)"
                         % (st.get("method"), st.get("source_files_count", 0),
                            st.get("defined_functions", 0), st.get("reachable_functions", 0),
                            st.get("unreachable_functions", 0), st.get("confidence")))
        else:
            lines.append("static reachability: unavailable (%s)"
                         % "; ".join(st.get("warnings") or ["no source files"]))
    if s.get("in_scope_static_unreachable"):
        lines.append("unreached in-scope breakdown: %d statically reachable, %d statically unreachable, %d unknown"
                     % (s.get("in_scope_reachable_uncovered", 0),
                        s.get("in_scope_static_unreachable", 0),
                        s.get("in_scope_uncovered_unknown", 0)))
    lines.append("")
    lines.append("WHERE TO LOOK (unreached in-scope functions, ranked):")
    look = smap.get("look_here", [])[:limit]
    if not look:
        lines.append("  (none - all in-scope functions are reached, or no coverage data)")
    for i, e in enumerate(look, 1):
        lines.append("  %2d. [%s, score %.1f] %s  (%s, %d regions) - %s"
                     % (i, e.get("priority") or "medium", e.get("focus_score", 0.0),
                        e["name"], e["file"] or "?", e.get("regions", 0), e["reason"]))
        if e.get("focus_reasons"):
            lines.append("      signals: %s" % ", ".join(e["focus_reasons"]))
    if smap.get("unreachable"):
        lines.append("")
        lines.append("UNREACHABLE FROM ENTRY POINTS (statically unreachable; deprioritized, not hard-rejected):")
        for e in smap.get("unreachable", [])[:10]:
            lines.append("  - %s  (%s)" % (e["name"], e["file"] or "?"))
    lines.append("")
    lines.append("ALREADY COVERED (in-scope, top):")
    for e in smap.get("already_covered", [])[:10]:
        lines.append("  - %s  (%s, hits=%d)" % (e["name"], e["file"] or "?", e.get("count", 0)))
    if not smap.get("already_covered"):
        lines.append("  (none)")
    lines.append("")
    lines.append("WHERE NOT TO LOOK (out-of-scope rules):")
    for g in smap.get("do_not_look", []):
        pat = g.get("pattern") or g.get("function_pattern") or "?"
        if g.get("pattern") and g.get("function_pattern"):
            pat = "%s + fn:%s" % (g["pattern"], g["function_pattern"])
        lines.append("  - %-28s %s  [%d functions, %d reached]"
                     % (pat, g.get("reason", ""), g.get("function_count", 0),
                        g.get("reached_count", 0)))
        if g.get("examples"):
            lines.append("      e.g. %s" % ", ".join(x["name"] for x in g["examples"][:3]))
    lines.append("")
    lines.append("ENTRY POINTS: %s" % ", ".join(
        e.get("function", "?") for e in smap.get("entry_points", [])))
    lines.append("ORACLES: %s" % ", ".join(
        (o.get("name") or o.get("description") or o.get("kind", "?"))
        for o in smap.get("oracles", [])))
    if smap.get("known_bugs"):
        lines.append("KNOWN BUGS: %s" % ", ".join(
            "%s(%s)" % (b.get("id", "?"), b.get("stack_hash", "?")[:8])
            for b in smap["known_bugs"]))
    for w in smap.get("warnings", []):
        lines.append("warning: %s" % w)
    return "\n".join(lines)


def render_scope_prompt(smap, max_items=12):
    """Compact scope block injected into an LLM harness-agent prompt."""
    s = smap.get("summary", {})
    lines = ["SCOPE MAP for target %s (coverage source: %s)" % (smap.get("target"),
                                                                smap.get("coverage_source"))]
    lines.append("in-scope functions: %d reached / %d total; %d unreached (%d statically unreachable)"
                 % (s.get("in_scope_reached", 0), s.get("in_scope_functions", 0),
                    s.get("in_scope_unreached", 0), s.get("in_scope_static_unreachable", 0)))
    st = smap.get("static") or {}
    if st:
        lines.append("static reachability: %s" % (
            "%s (%d reachable / %d defined)" % (st.get("method"), st.get("reachable_functions", 0),
                                                st.get("defined_functions", 0))
            if st.get("available") else "unavailable"))
    lines.append("WHERE TO LOOK (unreached in-scope, statically reachable first, ranked):")
    for i, e in enumerate(smap.get("look_here", [])[:max_items], 1):
        lines.append("  %d. %s (%s) - %s" % (i, e["name"], e["file"] or "?", e["reason"]))
    if not smap.get("look_here"):
        lines.append("  (no unreached in-scope functions from coverage data)")
    lines.append("WHERE NOT TO LOOK (out of scope; do not target these):")
    for g in smap.get("do_not_look", []):
        pat = g.get("pattern") or g.get("function_pattern") or "?"
        if g.get("pattern") and g.get("function_pattern"):
            pat = "%s + fn:%s" % (g["pattern"], g["function_pattern"])
        lines.append("  - %s - %s (%d functions)" % (pat, g.get("reason", ""),
                                                    g.get("function_count", 0)))
    lines.append("ENTRY POINTS: %s" % ", ".join(
        e.get("function", "?") for e in smap.get("entry_points", [])))
    lines.append("ORACLES: %s" % ", ".join(
        (o.get("name") or o.get("description") or o.get("kind", "?"))
        for o in smap.get("oracles", [])))
    lines.append("Rules: only in-scope functions may be claimed as findings; any report "
                 "must be backed by a reproducible crash artifact that the verifier can replay.")
    return "\n".join(lines)
