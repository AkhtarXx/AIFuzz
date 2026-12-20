"""Clang AST based static reachability for C/C++ scope maps.

This module is a higher-confidence alternative to the regex heuristic in
``static_reach.py``.  It runs ``clang -Xclang -ast-dump=json -fsyntax-only``
per source file and builds a call graph from the AST:

* direct calls: ``CallExpr`` callee ``DeclRefExpr`` -> ``FunctionDecl``
* function-pointer / callback references: any ``DeclRefExpr`` inside a function
  body that references a ``FunctionDecl``
* file-scope dispatch tables: ``FunctionDecl`` references in file-scope
  initializers (``VarDecl`` etc.) create conservative edges from every
  function defined in the same file

Macro-based dispatch is expanded by clang before the AST is emitted.  Parsed
per-file graphs are cached under ``~/.aifuzz/static-cache`` keyed by file
content hash + clang version + build flags.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
from pathlib import Path

from . import validator as hc

CLANG_TIMEOUT = 90
CACHE_VERSION = 1
_VERSION_CACHE = {}


def _same_file(a, b):
    if not a or not b:
        return False
    try:
        na = os.path.normcase(os.path.abspath(str(a)))
        nb = os.path.normcase(os.path.abspath(str(b)))
        if na == nb:
            return True
        return os.path.normcase(os.path.realpath(str(a))) == os.path.normcase(
            os.path.realpath(str(b)))
    except (OSError, ValueError):
        return str(a) == str(b)


def _read_loc(d, ctx):
    """Extract explicit (file, line) from a clang JSON location object."""
    if not isinstance(d, dict):
        return None, 0
    # Macro locations carry spellingLoc / expansionLoc; the expansion site is
    # the source location that matters for the translation unit.
    for sub in ("expansionLoc", "spellingLoc"):
        if isinstance(d.get(sub), dict):
            f, line = _read_loc(d[sub], ctx)
            if f:
                ctx["file"] = f
            return f, line
    f = d.get("file")
    line = int(d.get("line") or 0)
    if f:
        ctx["file"] = f
    return f, line


def _loc_info(node, ctx):
    file = None
    line = 0
    loc = node.get("loc")
    if isinstance(loc, dict):
        f, l = _read_loc(loc, ctx)
        if f:
            file = f
        if l:
            line = l
    rng = node.get("range")
    if isinstance(rng, dict):
        for key in ("begin", "end"):
            b = rng.get(key)
            if isinstance(b, dict):
                f, l = _read_loc(b, ctx)
                if not file and f:
                    file = f
                if not line and l:
                    line = l
    return file or ctx.get("file"), line


def _referenced_function(node):
    ref = node.get("referencedDecl")
    if isinstance(ref, dict) and ref.get("kind") == "FunctionDecl":
        name = ref.get("name")
        if isinstance(name, str) and name:
            return name
    return None


def _callee_name(node):
    if not isinstance(node, dict):
        return None
    kind = node.get("kind")
    if kind == "DeclRefExpr":
        return _referenced_function(node)
    if kind in ("ImplicitCastExpr", "UnaryOperator", "ParenExpr"):
        name = _referenced_function(node)
        if name:
            return name
    for ch in node.get("inner") or []:
        name = _callee_name(ch)
        if name:
            return name
    return None


def parse_ast_json(ast_data, source_path):
    """Walk a clang AST JSON dump and return the per-file function graph.

    Result: ``{"functions": [{"name", "line", "calls", "refs"}], "global_refs": [...]}``
    where ``calls`` are direct CallExpr targets, ``refs`` are all FunctionDecl
    references inside the body (including calls and function-pointer uses), and
    ``global_refs`` are FunctionDecl references outside function bodies
    (file-scope dispatch tables / initializers).
    """
    if isinstance(ast_data, list):
        roots = ast_data
    elif isinstance(ast_data, dict):
        roots = [ast_data]
    else:
        raise ValueError("unexpected clang AST JSON root")
    source_path = str(source_path)
    ctx = {"file": source_path}
    functions = []
    global_refs = set()

    def walk(node, current):
        if not isinstance(node, dict):
            return
        kind = node.get("kind")
        node_file, line = _loc_info(node, ctx)

        if kind == "FunctionDecl":
            fname = node.get("name")
            inner = node.get("inner") or []
            has_body = any(isinstance(ch, dict) and ch.get("kind") == "CompoundStmt"
                           for ch in inner)
            if not has_body or not isinstance(fname, str) or not fname:
                return
            if node.get("isImplicit"):
                return
            if node_file and not _same_file(node_file, source_path):
                return
            rec = {"name": fname, "line": int(line or 0),
                   "calls": set(), "refs": set()}
            functions.append(rec)
            for ch in inner:
                if isinstance(ch, dict) and ch.get("kind") == "CompoundStmt":
                    walk(ch, rec)
            return

        # Skip file-scope declarations that come from included headers so their
        # initializers do not pollute this file's dispatch-table references.
        if current is None and node_file and not _same_file(node_file, source_path):
            return

        refname = _referenced_function(node)
        if refname:
            if current is not None:
                current["refs"].add(refname)
            else:
                global_refs.add(refname)

        if kind == "CallExpr" and current is not None:
            inner = node.get("inner") or []
            callee = inner[0] if inner else None
            cname = _callee_name(callee)
            if cname:
                current["calls"].add(cname)
                current["refs"].add(cname)

        for ch in node.get("inner") or []:
            walk(ch, current)

    for root in roots:
        walk(root, None)

    out_funcs = []
    for rec in functions:
        out_funcs.append({
            "name": rec["name"],
            "line": int(rec["line"] or 0),
            "calls": sorted(rec["calls"]),
            "refs": sorted(rec["refs"]),
        })
    return {"functions": out_funcs, "global_refs": sorted(global_refs)}


def _clang_version(binary):
    try:
        st = os.stat(binary)
        key = (str(binary), st.st_mtime_ns, st.st_size)
    except OSError:
        key = (str(binary), None, None)
    if key in _VERSION_CACHE:
        return _VERSION_CACHE[key]
    version = hc.clang_version(binary)
    _VERSION_CACHE[key] = version
    return version


def _cache_root(cache_dir=None):
    if cache_dir:
        return Path(cache_dir)
    env = os.environ.get("AIFUZZ_STATIC_CACHE")
    if env:
        return Path(os.path.expandvars(os.path.expanduser(env)))
    return Path.home() / ".aifuzz" / "static-cache"


def _cache_key(file_bytes, clang_version, flags):
    h = hashlib.sha256()
    h.update(file_bytes)
    h.update(b"\0")
    h.update(str(clang_version).encode("utf-8", "replace"))
    h.update(b"\0")
    h.update(json.dumps(list(flags), separators=(",", ":")).encode("utf-8", "replace"))
    return h.hexdigest()


def _load_cache(path, key):
    try:
        obj = json.loads(path.read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001
        return None
    if not isinstance(obj, dict) or obj.get("key") != key:
        return None
    funcs = obj.get("functions")
    grefs = obj.get("global_refs")
    if not isinstance(funcs, list) or not isinstance(grefs, list):
        return None
    clean_funcs = []
    for fn in funcs:
        if not isinstance(fn, dict) or not isinstance(fn.get("name"), str):
            return None
        calls = fn.get("calls") or []
        refs = fn.get("refs") or []
        if not isinstance(calls, list) or not isinstance(refs, list):
            return None
        clean_funcs.append({
            "name": fn["name"],
            "line": int(fn.get("line") or 0),
            "calls": [str(x) for x in calls if isinstance(x, str)],
            "refs": [str(x) for x in refs if isinstance(x, str)],
        })
    clean_grefs = [str(x) for x in grefs if isinstance(x, str)]
    return {"functions": clean_funcs, "global_refs": clean_grefs}


def _write_cache(path, payload):
    tmp = None
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_name(path.name + ".tmp.%d" % os.getpid())
        tmp.write_text(json.dumps(payload, separators=(",", ":")), encoding="utf-8")
        os.replace(str(tmp), str(path))
    except OSError:
        if tmp is not None:
            try:
                tmp.unlink()
            except OSError:
                pass


def _unavailable(entries, files, warnings):
    return {
        "available": False,
        "method": "clang-ast",
        "entry_functions": list(entries),
        "missing_entries": list(entries),
        "reachable": set(),
        "unreachable": set(),
        "defined": set(),
        "defined_files": {},
        "source_files": [str(f) for f in files],
        "functions": [],
        "unresolved_calls": [],
        "warnings": warnings,
    }


def _aggregate(per_file, entries, warnings, source_files):
    defined = set()
    defined_files = {}
    functions_out = []
    calls_by_name = {}
    unresolved = set()

    for path, parsed in per_file:
        base = Path(path).name
        for fn in parsed.get("functions") or []:
            name = fn["name"]
            defined.add(name)
            defined_files.setdefault(name, set()).add(base)

    for path, parsed in per_file:
        global_refs = set(parsed.get("global_refs") or [])
        for fn in parsed.get("functions") or []:
            name = fn["name"]
            calls = set(fn.get("calls") or [])
            refs = set(fn.get("refs") or [])
            for c in calls:
                if c not in defined:
                    unresolved.add(c)
            edges = (calls | refs | global_refs) & defined
            edges.discard(name)
            calls_by_name.setdefault(name, set()).update(edges)
            functions_out.append({"name": name, "file": str(path),
                                  "line": int(fn.get("line") or 0),
                                  "calls": 0})

    for item in functions_out:
        item["calls"] = len(calls_by_name.get(item["name"], ()))

    reachable = set()
    queue = [e for e in entries if e in defined]
    missing_entries = [e for e in entries if e not in defined]
    if not source_files:
        warnings.append("no source files available for static reachability; "
                        "configure scope.static.source_dirs or reachability_file")
    elif not queue:
        warnings.append("entry function(s) not found in analyzed sources: %s"
                        % ", ".join(entries))
    while queue:
        cur = queue.pop()
        if cur in reachable:
            continue
        reachable.add(cur)
        for callee in calls_by_name.get(cur, ()):
            if callee in defined and callee not in reachable:
                queue.append(callee)

    return {
        "available": bool(source_files) and not missing_entries,
        "method": "clang-ast",
        "entry_functions": list(entries),
        "missing_entries": missing_entries,
        "reachable": reachable,
        "unreachable": defined - reachable,
        "defined": defined,
        "defined_files": defined_files,
        "source_files": [str(f) for f in source_files],
        "functions": functions_out,
        "unresolved_calls": sorted(unresolved)[:100],
        "warnings": warnings,
    }


def analyze_ast(target_dir, manifest, scope, files, entries, cache_dir=None):
    """Build static reachability from clang AST JSON dumps.

    Returns a dict with the same schema as ``static_reach.analyze`` (method
    ``clang-ast``).  Any per-file failure/timeout marks the result unavailable
    and records a warning; failed parses are never cached.
    """
    warnings = []
    entries = list(entries or [])
    st = (scope or {}).get("static") or {}
    max_bytes = int(st.get("max_file_bytes", 2_000_000) or 2_000_000)
    files = [Path(f) for f in (files or [])]

    clang_bin = shutil.which("clang")
    if not clang_bin:
        warnings.append("clang not found in PATH; clang-ast engine unavailable")
        return _unavailable(entries, files, warnings)

    hc.load_env_file()
    flags = hc.expand_flags(list((manifest.get("build") or {}).get("cflags") or []))
    clang_version = _clang_version(clang_bin)
    cache_root = _cache_root(cache_dir)

    active_files = []
    header_sig_parts = []
    tu_exts = {".c", ".cc", ".cpp", ".cxx"}
    for f in files:
        try:
            size = f.stat().st_size
            st_info = f.stat()
        except OSError as e:
            warnings.append("cannot stat source file %s: %s" % (f.name, e))
            continue
        if f.suffix.lower() not in tu_exts:
            # Headers are not standalone translation units; their contents are
            # folded into the TU ASTs. Include their content hashes in the cache
            # signature so a header change invalidates cached AST graphs.
            try:
                with open(f, "rb") as _hf:
                    header_sig_parts.append("%s:%s" % (f, hashlib.sha256(_hf.read()).hexdigest()))
            except OSError:
                header_sig_parts.append("%s:%d:%d" % (f, st_info.st_size, st_info.st_mtime_ns))
            continue
        if size > max_bytes:
            warnings.append("skipped large source file: %s" % f.name)
            continue
        active_files.append(f)

    if not active_files:
        if files:
            warnings.append("no C/C++ translation units (.c/.cc/.cpp) for clang AST; "
                            "headers alone are not analyzable")
        else:
            warnings.append("no source files available for static reachability; "
                            "configure scope.static.source_dirs or reachability_file")
        return _unavailable(entries, files, warnings)
    cache_flags = list(flags)
    if header_sig_parts:
        cache_flags.append("header-sig:" + hashlib.sha256(
            "|".join(sorted(header_sig_parts)).encode("utf-8", "replace")).hexdigest())

    per_file = []
    for f in active_files:
        try:
            data = f.read_bytes()
        except OSError as e:
            warnings.append("cannot read source file %s: %s" % (f.name, e))
            continue
        key = _cache_key(data, clang_version, cache_flags)
        cache_path = cache_root / ("ast-%s.json" % key)
        cached = _load_cache(cache_path, key)
        if cached is not None:
            per_file.append((f, cached))
            continue

        cmd = [clang_bin, "-Xclang", "-ast-dump=json", "-fsyntax-only",
               "-I" + str(target_dir), "-I" + str(f.parent)] + flags + [str(f)]
        try:
            r = hc.run_gate(cmd, timeout=CLANG_TIMEOUT)
        except Exception as e:  # noqa: BLE001
            warnings.append("clang AST invocation failed for %s: %s" % (f.name, e))
            continue
        stderr = r.stderr or ""
        if r.returncode == -124 or "AIFUZZ-TIMEOUT" in stderr:
            warnings.append("clang AST timed out for %s after %ss"
                            % (f.name, CLANG_TIMEOUT))
            continue
        if r.returncode != 0:
            lines = [ln.strip() for ln in stderr.splitlines() if ln.strip()]
            tail = lines[-1] if lines else "exit code %s" % r.returncode
            warnings.append("clang AST failed for %s (file skipped, functions unknown): %s"
                            % (f.name, tail[:300]))
            continue
        try:
            ast_data = json.loads(r.stdout or "")
        except Exception as e:  # noqa: BLE001
            warnings.append("clang AST JSON parse failed for %s (file skipped): %s" % (f.name, e))
            continue
        try:
            parsed = parse_ast_json(ast_data, f)
        except Exception as e:  # noqa: BLE001
            warnings.append("clang AST walk failed for %s (file skipped): %s" % (f.name, e))
            continue
        _write_cache(cache_path, {
            "version": CACHE_VERSION,
            "key": key,
            "clang_version": clang_version,
            "flags": flags,
            "functions": parsed["functions"],
            "global_refs": parsed["global_refs"],
        })
        per_file.append((f, parsed))

    if not per_file:
        warnings.append("clang AST engine parsed no translation units")
        return _unavailable(entries, files, warnings)

    return _aggregate(per_file, entries, warnings, active_files)
