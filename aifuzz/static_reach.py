"""Pragmatic static reachability for C/C++ scope maps.

Two sources of truth are supported:

1. An external reachability file produced by a stronger tool (AFL++
   ``fuzz-reachability`` output directory with ``reached.txt`` /
   ``not_reached.txt``, or a JSON file with ``reachable`` / ``unreachable``
   name lists, e.g. exported from Fuzz Introspector-style analysis).
2. A built-in heuristic call-graph analyzer: comment/string-aware function
   definition extraction, call extraction and BFS from the entry points over
   the configured source files.

The built-in analyzer is deliberately honest about its confidence: indirect
calls and function pointers are unresolved, so a function is marked
"unreachable" only when it is defined in the analyzed sources and no call path
from the entry points reaches it. Unreachable functions are deprioritized in
the scope map (never hard-rejected by the verifier, because the heuristic can
miss indirect calls). Functions absent from the analyzed sources are "unknown".
"""
from __future__ import annotations

import bisect
import json
import os
import re
import shutil
from pathlib import Path

from . import validator as hc
from .common import sha256_file

C_KEYWORDS = {
    "if", "for", "while", "switch", "return", "sizeof", "do", "else", "case",
    "goto", "break", "continue", "typeof", "alignof", "_Static_assert",
    "static_assert", "defined",
}
CALL_KEYWORDS = C_KEYWORDS | {"__attribute__", "__asm__", "asm"}
_ATTR_RE = re.compile(r"__attribute__\s*\(\(.*?\)\)", re.S)
_DEF_RE = re.compile(r"(?<![\w.>])([A-Za-z_]\w*)\s*\(([^;{}]*)\)\s*\{", re.S)
_CALL_RE = re.compile(r"\b([A-Za-z_]\w*)\s*\(")
_IDENT_RE = re.compile(r"\b([A-Za-z_]\w*)\b")
_SOURCE_EXTS = {".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx"}


def _norm_name(name):
    s = str(name or "").strip()
    # AFL++ fuzz-reachability lists use "fun: <mangled>" / "src: <file>" lines
    # (and JSON v2 may use demangled/mangled objects).
    for pref in ("fun:", "fun "):
        if s.startswith(pref):
            s = s[len(pref):].strip()
    if s.startswith("src:") or s.startswith("src "):
        return ""
    m = re.match(r"^[^:]+\.(?:c|cc|cpp|cxx|h|hh|hpp|hxx):(.+)$", s)
    return m.group(1) if m else s


def _norm_list(items):
    out = []
    for item in items or []:
        if isinstance(item, dict):
            raw = item.get("demangled") or item.get("mangled") or item.get("name") or ""
        else:
            raw = item
        n = _norm_name(raw)
        if n:
            out.append(n)
    return out


def _expand_path(p, target_dir):
    s = os.path.expandvars(os.path.expanduser(str(p)))
    if "$" in s:
        return None
    q = Path(s)
    if not q.is_absolute():
        q = Path(target_dir) / q
    return q


def _file_excluded(path, scope):
    norm = str(path).replace("\\", "/")
    for rule in scope.get("out_of_scope", []) or []:
        pat = rule.get("pattern")
        if pat and not rule.get("function_pattern"):
            from .scope import _glob_match
            if _glob_match(pat, norm):
                return True
    return False


def resolve_sources(target_dir, manifest, scope):
    """Return (files, warnings) for static analysis."""
    st = scope.get("static") or {}
    files = []
    warnings = []
    seen = set()

    def add(p):
        try:
            rp = Path(p).resolve()
        except OSError:
            return
        if not rp.is_file():
            return
        if rp.suffix.lower() not in _SOURCE_EXTS:
            return
        if rp.stat().st_size > int(st.get("max_file_bytes", 2_000_000)):
            warnings.append("skipped large source file: %s" % rp.name)
            return
        key = str(rp)
        if key not in seen:
            seen.add(key)
            files.append(rp)

    for src in manifest.get("sources", []) or []:
        add(Path(target_dir) / src)
    for p in st.get("extra_sources", []) or []:
        q = _expand_path(p, target_dir)
        if q is None:
            warnings.append("unresolved extra source path (env var missing): %s" % p)
        elif q.is_file():
            add(q)
        else:
            warnings.append("extra source not found: %s" % p)
    for d in st.get("source_dirs", []) or []:
        q = _expand_path(d, target_dir)
        if q is None:
            warnings.append("source_dir skipped (env var missing): %s" % d)
            continue
        if not q.is_dir():
            warnings.append("source_dir not found: %s" % q)
            continue
        count_before = len(files)
        for p in sorted(q.rglob("*")):
            if len(files) >= int(st.get("max_files", 400)):
                warnings.append("max_files reached (%d); analysis truncated" % int(st.get("max_files", 400)))
                break
            if p.is_file() and p.suffix.lower() in _SOURCE_EXTS:
                if _file_excluded(p, scope):
                    continue
                add(p)
        if len(files) == count_before and not warnings:
            warnings.append("source_dir contains no analyzable C/C++ files: %s" % q)
    return files, warnings


def _parse_functions(path):
    """Return (functions, file_scope_idents) for one source file.

    file_scope_idents are identifiers referenced outside function bodies
    (function-pointer tables, callback arrays, static initializers). They are
    attributed as potential edges from any reachable function in the same file,
    which keeps reachability conservative (no under-approximation).
    """
    try:
        raw = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return [], set()
    text = hc.strip_c_comments(raw)
    text = _ATTR_RE.sub(lambda m: " " * (m.end() - m.start()), text)
    line_starts = [0]
    for i, ch in enumerate(text):
        if ch == "\n":
            line_starts.append(i + 1)
    out = []
    spans = []
    n = len(text)
    for m in _DEF_RE.finditer(text):
        name = m.group(1)
        if name in C_KEYWORDS:
            continue
        brace = m.end() - 1
        depth = 0
        end = None
        for i in range(brace, n):
            c = text[i]
            if c == "{":
                depth += 1
            elif c == "}":
                depth -= 1
                if depth == 0:
                    end = i
                    break
        if end is None:
            continue
        spans.append((m.start(), end + 1))
        body = text[brace:end + 1]
        direct_calls = set()
        for cm in _CALL_RE.finditer(body):
            cn = cm.group(1)
            if cn not in CALL_KEYWORDS and cn != name:
                direct_calls.add(cn)
        # Conservative over-approximation: a function name used as a value
        # (function pointer, callback argument, dispatch table) is treated as a
        # potential edge. Indirect calls are unresolved; under-approximating
        # reachability would wrongly bury real attack surface.
        idents = set(_IDENT_RE.findall(body)) - CALL_KEYWORDS - {name}
        line = bisect.bisect_right(line_starts, m.start())
        out.append({"name": name, "file": str(path), "line": line,
                    "direct_calls": sorted(direct_calls), "idents": sorted(idents)})
    chars = list(text)
    for a, b in spans:
        for i in range(a, b):
            if chars[i] != "\n":
                chars[i] = " "
    outside = "".join(chars)
    file_scope = set(_IDENT_RE.findall(outside)) - CALL_KEYWORDS
    return out, file_scope


def load_external(path, target_dir):
    """Load reachability from a JSON file or a fuzz-reachability output dir."""
    q = _expand_path(path, target_dir)
    if q is None:
        return None, "reachability_file env var missing: %s" % path
    if not q.exists():
        return None, "reachability_file not found: %s" % q
    reachable, unreachable = [], []
    json_path = None
    if q.is_dir():
        for fname, bucket in (("reached.txt", reachable), ("not_reached.txt", unreachable)):
            f = q / fname
            if f.is_file():
                for line in f.read_text(errors="replace").splitlines():
                    n = _norm_name(line)
                    if n:
                        bucket.append(n)
        if reachable or unreachable:
            method = "external:fuzz-reachability"
        elif (q / "reachability.json").is_file():
            json_path = q / "reachability.json"
            method = "external:fuzz-reachability-json"
        else:
            return None, "directory has no reached.txt/not_reached.txt or reachability.json: %s" % q
    else:
        json_path = q
        method = "external:json"
    if json_path is not None:
        try:
            data = json.loads(json_path.read_text(encoding="utf-8-sig"))
        except Exception as e:  # noqa: BLE001
            return None, "invalid reachability JSON: %s" % e
        if isinstance(data, dict):
            reachable = _norm_list(data.get("reachable"))
            unreachable = _norm_list(data.get("unreachable")) + _norm_list(data.get("unreachable_defined"))
        else:
            return None, "reachability JSON must be an object with reachable/unreachable lists"
    reachable = _with_demangled(reachable)
    unreachable = _with_demangled(unreachable)
    return {
        "available": True, "method": method,
        "reachable": set(reachable), "unreachable": set(unreachable),
        "defined": set(reachable) | set(unreachable),
        "source_files": [], "warnings": [],
        "functions": [], "unresolved_calls": [],
    }, None


def _basic_demangle(name):
    """Demangle simple Itanium C++ names when c++filt is unavailable."""
    if not isinstance(name, str) or not name.startswith("_Z"):
        return None
    s = name[2:]
    if not s:
        return None
    if s.startswith("N"):
        s = s[1:]
        parts = []
        while s and s[0].isdigit():
            m = re.match(r"(\d+)", s)
            if not m:
                break
            n = int(m.group(1))
            s = s[m.end():]
            if n <= 0 or len(s) < n:
                return None
            parts.append(s[:n])
            s = s[n:]
            if s.startswith("E"):
                break
        return "::".join(parts) if parts else None
    m = re.match(r"(\d+)", s)
    if not m:
        return None
    n = int(m.group(1))
    rest = s[m.end():]
    if n <= 0 or len(rest) < n:
        return None
    return rest[:n]


def _add_demangled(names, extras):
    for n in names:
        if not isinstance(n, str) or not n.startswith("_Z"):
            continue
        dem = _basic_demangle(n)
        if not dem:
            continue
        for cand in (dem, dem.split("::")[-1]):
            if cand and cand not in extras:
                extras.append(cand)


def _with_demangled(names):
    """Add base demangled names for Itanium-mangled C++ symbols."""
    import shutil
    import subprocess
    names = list(names or [])
    mangled = [n for n in names if isinstance(n, str) and n.startswith("_Z")]
    if not mangled:
        return names
    extra = []
    _add_demangled(mangled, extra)
    filt = shutil.which("c++filt")
    if filt:
        try:
            r = subprocess.run([filt], input="\n".join(mangled), capture_output=True,
                               text=True, timeout=20)
            if r.returncode == 0:
                out = r.stdout.splitlines()
                if len(out) == len(mangled):
                    for dem in out:
                        base = dem.split("(", 1)[0].strip()
                        if base and base not in names and base not in extra:
                            extra.append(base)
        except Exception:  # noqa: BLE001
            pass
    return names + extra


def _analyze_heuristic(target_dir, manifest, scope, files, entries, warnings):
    """Heuristic regex/identifier call-graph reachability (legacy engine)."""
    funcs = []
    file_scope = {}
    for f in files:
        ffuncs, fscope = _parse_functions(f)
        funcs.extend(ffuncs)
        file_scope[str(f)] = fscope
    defined = {f["name"] for f in funcs}
    calls_by_name = {}
    defined_files = {}
    unresolved = set()
    for f in funcs:
        # Edges: direct calls + identifiers that reference another defined
        # function (function pointers / callbacks) + file-scope function-pointer
        # tables/initializers in the same file.
        refs = set(f["idents"]) | (file_scope.get(f["file"], set()) & defined)
        edges = {c for c in refs if c in defined and c != f["name"]}
        calls_by_name.setdefault(f["name"], set()).update(edges)
        defined_files.setdefault(f["name"], set()).add(Path(f["file"]).name)
        for c in f["direct_calls"]:
            if c not in defined:
                unresolved.add(c)
    reachable = set()
    queue = [e for e in entries if e in defined]
    missing_entries = [e for e in entries if e not in defined]
    if not files:
        warnings.append("no source files available for static reachability; "
                        "configure scope.static.source_dirs or reachability_file")
    elif not queue:
        warnings.append("entry function(s) not found in analyzed sources: %s" % ", ".join(entries))
    while queue:
        cur = queue.pop()
        if cur in reachable:
            continue
        reachable.add(cur)
        for callee in calls_by_name.get(cur, ()):
            if callee in defined and callee not in reachable:
                queue.append(callee)
    return {
        "available": bool(files) and not missing_entries,
        "method": "heuristic-callgraph",
        "entry_functions": entries,
        "missing_entries": missing_entries,
        "reachable": reachable,
        "unreachable": defined - reachable,
        "defined": defined,
        "defined_files": defined_files,
        "source_files": [str(f) for f in files],
        "functions": [{"name": f["name"], "file": f["file"], "line": f["line"],
                       "calls": len(calls_by_name.get(f["name"], ()))} for f in funcs],
        "unresolved_calls": sorted(unresolved)[:100],
        "warnings": warnings,
    }


def analyze(target_dir, manifest, scope, coverage_files=None):
    """Return a static reachability info dict (never raises on source issues)."""
    st = scope.get("static") or {}
    warnings = []
    if st.get("reachability_file"):
        info, err = load_external(st["reachability_file"], target_dir)
        if info is not None:
            info["entry_functions"] = _entries(scope)
            info.setdefault("partial", False)
            info.setdefault("failed_files", [])
            return info
        warnings.append(err or "external reachability unavailable")
    files, w = resolve_sources(target_dir, manifest, scope)
    warnings.extend(w)
    entries = _entries(scope)
    engine = str(st.get("engine") or "auto").strip().lower()
    if engine not in ("auto", "clang-ast", "heuristic"):
        engine = "auto"
    if engine == "heuristic":
        return _analyze_heuristic(target_dir, manifest, scope, files, entries, warnings)
    if engine == "clang-ast":
        from . import static_ast
        info = static_ast.analyze_ast(target_dir, manifest, scope, files, entries,
                                      coverage_files=coverage_files)
        info["warnings"] = list(warnings) + list(info.get("warnings") or [])
        return info
    clang_bin = shutil.which("clang")
    if files and clang_bin:
        from . import static_ast
        info = static_ast.analyze_ast(target_dir, manifest, scope, files, entries,
                                      coverage_files=coverage_files)
        if info.get("available") and not info.get("partial"):
            info["warnings"] = list(warnings) + list(info.get("warnings") or [])
            return info
        if info.get("available") and info.get("partial"):
            warnings.append("clang AST partial parse (failed: %s); fell back to heuristic"
                            % ", ".join(info.get("failed_files") or []))
        else:
            reason = "; ".join(info.get("warnings") or []) or "clang AST analysis unavailable"
            warnings.append("clang AST engine unavailable; fell back to heuristic: %s" % reason)
        return _analyze_heuristic(target_dir, manifest, scope, files, entries, warnings)
    if not clang_bin:
        warnings.append("clang not found in PATH; static reachability fell back to heuristic")
    return _analyze_heuristic(target_dir, manifest, scope, files, entries, warnings)


def _entries(scope):
    entries = []
    for e in scope.get("entry_points", []) or []:
        fn = e.get("function")
        if fn and fn not in entries:
            entries.append(fn)
    if "LLVMFuzzerTestOneInput" not in entries:
        entries.append("LLVMFuzzerTestOneInput")
    return entries


def lookup(info, name, file=None):
    """Return True (statically reachable), False (defined but unreachable), or None (unknown)."""
    if not info or not info.get("available"):
        if info and info.get("defined"):
            pass  # external file may still answer even if entry missing
        else:
            return None
    n = _norm_name(name)
    if not n:
        return None
    candidates = [n]
    dem = _basic_demangle(n)
    if dem:
        for cand in (dem, dem.split("::")[-1]):
            if cand and cand not in candidates:
                candidates.append(cand)
    method = info.get("method", "")
    if method.startswith("external"):
        defined = info.get("defined") or set()
        if not any(c in defined for c in candidates):
            return None
        if any(c in (info.get("unreachable") or set()) for c in candidates):
            return False
        if any(c in (info.get("reachable") or set()) for c in candidates):
            return True
        return None
    defined = info.get("defined") or set()
    matched = next((c for c in candidates if c in defined), None)
    if matched is not None:
        dfiles = (info.get("defined_files") or {}).get(matched)
        if file and dfiles:
            base = Path(str(file).replace("\\", "/")).name
            if base not in dfiles:
                return None
        reachable = info.get("reachable") or set()
        if matched in reachable:
            return True
        # If a TU failed to parse, a function not reached in the parsed subset
        # may still be reachable from the failed TU: report unknown, not unreachable.
        if info.get("partial"):
            return None
        return False
    return None


def static_fingerprint(scope, target_dir):
    """Fingerprint static inputs (source dirs/file lists + reachability file)."""
    import hashlib
    st = scope.get("static") or {}
    parts = [json.dumps(st, sort_keys=True, default=str)]
    for d in st.get("source_dirs", []) or []:
        q = _expand_path(d, target_dir)
        if q is None or not q.is_dir():
            parts.append("missing:%s" % d)
            continue
        items = []
        try:
            for p in sorted(q.rglob("*")):
                if p.is_file() and p.suffix.lower() in _SOURCE_EXTS:
                    try:
                        if p.stat().st_size <= 2_000_000:
                            items.append("%s:%s" % (p.relative_to(q), sha256_file(p)))
                        else:
                            items.append("%s:large" % p.relative_to(q))
                    except OSError:
                        continue
                    if len(items) >= 500:
                        break
        except OSError:
            pass
        parts.append(hashlib.sha256("\n".join(items).encode()).hexdigest())
    for p in st.get("extra_sources", []) or []:
        q = _expand_path(p, target_dir)
        if q is not None and q.is_file():
            parts.append("extra:%s:%s" % (q, sha256_file(q)))
        elif q is not None and q.is_dir():
            items = []
            try:
                for child in sorted(q.rglob("*")):
                    if child.is_file():
                        try:
                            if child.stat().st_size <= 2_000_000 and len(items) < 500:
                                items.append("%s:%s" % (child.relative_to(q), sha256_file(child)))
                            else:
                                items.append("%s:large" % child.relative_to(q))
                        except OSError:
                            continue
            except OSError:
                pass
            parts.append("extra-dir:%s:%s" % (
                q, hashlib.sha256("\n".join(items).encode()).hexdigest()))
        else:
            parts.append("extra-missing:%s" % p)
    rf = st.get("reachability_file")
    if rf:
        q = _expand_path(rf, target_dir)
        if q and q.is_file():
            parts.append(sha256_file(q))
        elif q and q.is_dir():
            for name in ("reached.txt", "not_reached.txt", "reachability.json"):
                f = q / name
                if f.is_file():
                    parts.append(sha256_file(f))
    return hashlib.sha256("|".join(parts).encode()).hexdigest()
