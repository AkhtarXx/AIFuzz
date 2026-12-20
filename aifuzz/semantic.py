"""AST-based semantic usage audit for fuzzing harnesses.

Checks whether the harness calls each declared ``fuzz.target_functions`` entry
with arguments derived from the fuzz input and whether the return value of a
call is used rather than discarded.  Uses
``clang -Xclang -ast-dump=json -fsyntax-only`` on the manifest harness sources.

Heuristics (deliberately simple and documented):

* Return value: a CallExpr whose direct AST parent is a ``CompoundStmt`` is a
  bare expression statement, so its return value is ignored.  Any other parent
  (``IfStmt``, ``WhileStmt``, ``ForStmt``, ``SwitchStmt``, ``ReturnStmt``,
  ``BinaryOperator``, ``UnaryOperator``, ``VarDecl``, ``ParenExpr``,
  ``CStyleCastExpr``, ``ConditionalOperator``, member/array subscript or any
  other expression context) is treated as a used/checked return value.
* Input derivation: the parameters of ``LLVMFuzzerTestOneInput`` are tainted.
  A fixed-point pass over local ``VarDecl`` initializers and ``=`` assignments
  marks a variable tainted when its initializer/RHS references a tainted name.
  A call is input-derived when any argument subtree references a tainted name.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
from pathlib import Path

from . import validator as hc
from .common import sha256_file

SEM_CACHE_SCHEMA = 1
_CALLEE_WRAPPERS = {
    "ImplicitCastExpr", "ParenExpr", "CStyleCastExpr", "ExprWithCleanups",
}
_CAST_WRAPPERS = _CALLEE_WRAPPERS

# Cache clang --version per compiler path within this process so cache hits do
# not spawn clang just to rebuild the cache key.
_CLANG_VERSION_CACHE = {}


def _run_clang(cmd, timeout=120):
    return subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8",
                          errors="replace", timeout=timeout)


def _clang_version(cc):
    key = str(cc)
    if key in _CLANG_VERSION_CACHE:
        return _CLANG_VERSION_CACHE[key]
    ver = "?"
    try:
        r = _run_clang([cc, "--version"], timeout=30)
        out = (r.stdout or "") + (r.stderr or "")
        lines = [ln.strip() for ln in out.splitlines() if ln.strip()]
        if lines:
            ver = lines[0][:200]
    except Exception:  # noqa: BLE001
        ver = "?"
    _CLANG_VERSION_CACHE[key] = ver
    return ver


def _cache_dir(cache_dir):
    if cache_dir is not None:
        return Path(cache_dir)
    env = os.environ.get("AIFUZZ_STATIC_CACHE")
    if env:
        return Path(os.path.expandvars(os.path.expanduser(env)))
    return Path.home() / ".aifuzz" / "static-cache"


def _cache_key(file_sha, flags, clang_ver):
    h = hashlib.sha256()
    h.update(file_sha.encode("ascii", "replace"))
    h.update(b"\0")
    h.update(json.dumps(list(flags), ensure_ascii=True).encode("utf-8"))
    h.update(b"\0")
    h.update(clang_ver.encode("utf-8", "replace"))
    return h.hexdigest()


def _load_cache(path):
    try:
        if not path.is_file():
            return None
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001
        return None
    if not isinstance(data, dict) or data.get("schema") != SEM_CACHE_SCHEMA:
        return None
    raw_calls = data.get("calls")
    if not isinstance(raw_calls, list):
        return None
    calls = []
    for c in raw_calls:
        if not isinstance(c, dict):
            continue
        fn = c.get("function")
        if not isinstance(fn, str) or not fn:
            continue
        try:
            line = int(c.get("line") or 0)
        except (TypeError, ValueError):
            line = 0
        calls.append({
            "function": fn,
            "line": line,
            "input_derived": bool(c.get("input_derived")),
            "return_used": bool(c.get("return_used")),
        })
    return calls


def _save_cache(path, calls):
    tmp = None
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_name("%s.%d.tmp" % (path.name, os.getpid()))
        data = {"schema": SEM_CACHE_SCHEMA, "calls": calls}
        tmp.write_text(json.dumps(data, separators=(",", ":")), encoding="utf-8")
        os.replace(tmp, path)
    except Exception:  # noqa: BLE001
        if tmp is not None:
            try:
                tmp.unlink()
            except OSError:
                pass


def _inner(node):
    if not isinstance(node, dict):
        return []
    inner = node.get("inner")
    return inner if isinstance(inner, list) else []


def _line_from_loc(loc):
    if not isinstance(loc, dict):
        return 0
    try:
        line = int(loc.get("line") or 0)
    except (TypeError, ValueError):
        line = 0
    if line > 0:
        return line
    for key in ("expansionLoc", "spellingLoc"):
        sub = loc.get(key)
        if isinstance(sub, dict):
            line = _line_from_loc(sub)
            if line:
                return line
    return 0


def _loc_line(node):
    if not isinstance(node, dict):
        return 0
    line = _line_from_loc(node.get("loc"))
    if line:
        return line
    rng = node.get("range")
    if isinstance(rng, dict):
        line = _line_from_loc(rng.get("begin"))
        if line:
            return line
    return 0


def _callee_name(call):
    inner = _inner(call)
    if not inner:
        return None
    node = inner[0]
    for _ in range(32):
        if not isinstance(node, dict):
            return None
        kind = node.get("kind")
        if kind == "DeclRefExpr":
            ref = node.get("referencedDecl")
            if isinstance(ref, dict) and ref.get("kind") == "FunctionDecl":
                name = ref.get("name")
                if isinstance(name, str) and name:
                    return name
            return None
        if kind in _CALLEE_WRAPPERS:
            children = _inner(node)
            if not children:
                return None
            node = children[0]
            continue
        return None
    return None


def _find_entry_params(ast):
    best = None
    stack = [ast]
    while stack:
        node = stack.pop()
        if not isinstance(node, dict):
            continue
        if node.get("kind") == "FunctionDecl" and node.get("name") == "LLVMFuzzerTestOneInput":
            params = []
            has_body = False
            for ch in _inner(node):
                if not isinstance(ch, dict):
                    continue
                k = ch.get("kind")
                if k == "ParmVarDecl":
                    nm = ch.get("name")
                    if isinstance(nm, str) and nm:
                        params.append(nm)
                elif k == "CompoundStmt":
                    has_body = True
            if params:
                if has_body:
                    return params
                if best is None:
                    best = params
        for ch in _inner(node):
            stack.append(ch)
    return best


def _references_tainted(node, tainted):
    if not tainted or node is None:
        return False
    if isinstance(node, list):
        return any(_references_tainted(x, tainted) for x in node)
    if not isinstance(node, dict):
        return False
    if node.get("kind") == "DeclRefExpr":
        ref = node.get("referencedDecl")
        name = ref.get("name") if isinstance(ref, dict) else None
        if not name:
            name = node.get("name")
        if name in tainted:
            return True
    for ch in _inner(node):
        if _references_tainted(ch, tainted):
            return True
    return False


def _first_declref_name(node):
    if not isinstance(node, dict):
        return None
    if node.get("kind") == "DeclRefExpr":
        ref = node.get("referencedDecl")
        name = ref.get("name") if isinstance(ref, dict) else None
        if not name:
            name = node.get("name")
        if isinstance(name, str) and name:
            return name
    for ch in _inner(node):
        found = _first_declref_name(ch)
        if found:
            return found
    return None


def _lhs_var_name(node):
    if not isinstance(node, dict):
        return None
    kind = node.get("kind")
    if kind in _CAST_WRAPPERS:
        children = _inner(node)
        return _lhs_var_name(children[0]) if children else None
    if kind == "DeclRefExpr":
        ref = node.get("referencedDecl")
        name = ref.get("name") if isinstance(ref, dict) else None
        if not name:
            name = node.get("name")
        return name if isinstance(name, str) and name else None
    if kind in ("MemberExpr", "ArraySubscriptExpr", "UnaryOperator"):
        children = _inner(node)
        if children:
            base = _lhs_var_name(children[0])
            if base:
                return base
        return None
    return _first_declref_name(node)


def _compute_taint(body, seed):
    tainted = set(seed)
    edges = []

    def visit(node):
        if not isinstance(node, dict):
            return
        kind = node.get("kind")
        if kind == "VarDecl":
            name = node.get("name")
            if isinstance(name, str) and name:
                init_nodes = _inner(node)
                if init_nodes:
                    edges.append((name, init_nodes))
        elif kind == "BinaryOperator" and node.get("opcode") == "=":
            children = _inner(node)
            if len(children) >= 2:
                lhs = _lhs_var_name(children[0])
                if lhs:
                    edges.append((lhs, children[1:]))
        for ch in _inner(node):
            visit(ch)

    visit(body)
    changed = True
    while changed:
        changed = False
        for lhs, exprs in edges:
            if lhs in tainted:
                continue
            if _references_tainted(exprs, tainted):
                tainted.add(lhs)
                changed = True
    return tainted


def _collect_function_defs(ast):
    funcs = []

    def visit(node):
        if not isinstance(node, dict):
            return
        if node.get("kind") == "FunctionDecl":
            body = None
            for ch in _inner(node):
                if isinstance(ch, dict) and ch.get("kind") == "CompoundStmt":
                    body = ch
                    break
            if body is not None:
                funcs.append((node, body))
                return
        for ch in _inner(node):
            visit(ch)

    visit(ast)
    return funcs


def _extract_calls_from_body(body, tainted, calls):
    def walk(node, parent_kind):
        if not isinstance(node, dict):
            return
        kind = node.get("kind")
        if kind == "CallExpr":
            name = _callee_name(node)
            if name:
                args = _inner(node)[1:]
                input_derived = _references_tainted(args, tainted)
                return_used = parent_kind != "CompoundStmt"
                calls.append({
                    "function": name,
                    "line": _loc_line(node),
                    "input_derived": bool(input_derived),
                    "return_used": bool(return_used),
                })
        for ch in _inner(node):
            walk(ch, kind)

    walk(body, None)


def extract_calls(ast):
    """Extract direct FunctionDecl call sites from a clang AST JSON object."""
    calls = []
    if not isinstance(ast, dict):
        return calls
    entry_params = _find_entry_params(ast)
    entry_found = bool(entry_params)
    default_params = set(entry_params) if entry_params else {"data", "size"}
    funcs = _collect_function_defs(ast)
    if funcs:
        for fn_node, body in funcs:
            fn_name = fn_node.get("name")
            if fn_name == "LLVMFuzzerTestOneInput" or not entry_found:
                seed = set(default_params)
            else:
                seed = set()
            tainted = _compute_taint(body, seed)
            _extract_calls_from_body(body, tainted, calls)
    else:
        tainted = set(default_params) if not entry_found else set()
        _extract_calls_from_body(ast, tainted, calls)
    return calls


def _summarize(calls, target_functions, file=None):
    declared = list(target_functions or [])
    targets = []
    for name in declared:
        if isinstance(name, str) and name.strip() and name not in targets:
            targets.append(name)
    functions = {}
    for fn in targets:
        functions[fn] = {
            "called": False,
            "call_count": 0,
            "input_derived_calls": 0,
            "return_checked_calls": 0,
            "return_ignored_calls": 0,
            "call_sites": [],
        }
    target_set = set(targets)
    for c in calls:
        if not isinstance(c, dict):
            continue
        fn = c.get("function")
        if fn not in target_set:
            continue
        entry = functions[fn]
        input_derived = bool(c.get("input_derived"))
        return_used = bool(c.get("return_used"))
        entry["call_count"] += 1
        if input_derived:
            entry["input_derived_calls"] += 1
        if return_used:
            entry["return_checked_calls"] += 1
        else:
            entry["return_ignored_calls"] += 1
        site_file = c.get("file", file if file is not None else "")
        try:
            site_line = int(c.get("line") or 0)
        except (TypeError, ValueError):
            site_line = 0
        entry["call_sites"].append({
            "file": site_file if isinstance(site_file, str) else str(site_file or ""),
            "line": site_line,
            "input_derived": input_derived,
            "return_used": return_used,
        })
    issues = []
    for fn in targets:
        entry = functions[fn]
        entry["called"] = entry["call_count"] > 0
        if entry["call_count"] == 0:
            issues.append({
                "function": fn,
                "kind": "not_called",
                "detail": "%s is never called by the harness" % fn,
            })
        elif entry["input_derived_calls"] == 0:
            issues.append({
                "function": fn,
                "kind": "no_input_derived_call",
                "detail": ("%s is called %d time(s) but no call passes "
                           "fuzz-input-derived arguments" % (fn, entry["call_count"])),
            })
        if entry["return_ignored_calls"] > 0:
            ignored_lines = [str(s["line"]) for s in entry["call_sites"]
                             if not s["return_used"]]
            detail = ("%s return value ignored at %d call site(s)"
                      % (fn, entry["return_ignored_calls"]))
            if ignored_lines:
                detail += " (line %s)" % ", ".join(ignored_lines)
            issues.append({"function": fn, "kind": "return_ignored", "detail": detail})
    return functions, issues


def analyze_ast(ast, target_functions, file=None):
    """Analyze a clang AST JSON object and summarize target function usage."""
    calls = extract_calls(ast)
    functions, issues = _summarize(calls, target_functions, file=file)
    return {"functions": functions, "issues": issues}


def _clang_ast(cc, src_path, flags):
    cmd = ([cc, "-Xclang", "-ast-dump=json", "-fsyntax-only"]
           + list(flags) + [str(src_path)])
    try:
        r = _run_clang(cmd, timeout=180)
    except subprocess.TimeoutExpired:
        return None, "clang AST dump timed out"
    except Exception as e:  # noqa: BLE001
        return None, str(e)
    if r.returncode != 0:
        err = (r.stderr or r.stdout or "").strip()
        return None, (err[-500:] if err else "clang exited with code %d" % r.returncode)
    try:
        ast = json.loads(r.stdout)
    except Exception as e:  # noqa: BLE001
        return None, "invalid JSON: %s" % e
    if not isinstance(ast, dict):
        return None, "AST JSON root is not an object"
    return ast, None


def analyze_harness_usage(target_dir, manifest, cache_dir=None):
    """Audit how a harness uses manifest ``fuzz.target_functions``.

    Returns the semantic audit dict described by the validator contract.  Never
    raises: missing clang or parse failures yield ``available: False`` with
    warnings.
    """
    target_dir = Path(target_dir)
    manifest = manifest if isinstance(manifest, dict) else {}
    fuzz = manifest.get("fuzz") if isinstance(manifest.get("fuzz"), dict) else {}
    declared = fuzz.get("target_functions") or []
    if not isinstance(declared, list):
        declared = []
    target_functions = [x for x in declared if isinstance(x, str) and x.strip()]

    try:
        hc.load_env_file()
    except Exception:  # noqa: BLE001
        pass

    cc = shutil.which("clang")
    if not cc:
        return {
            "available": False,
            "method": "clang-ast",
            "warnings": ["clang not found on PATH; semantic harness audit unavailable"],
            "target_functions": target_functions,
            "functions": {},
            "issues": [],
        }
    if not target_functions:
        return {
            "available": True,
            "method": "clang-ast",
            "warnings": [],
            "target_functions": [],
            "functions": {},
            "issues": [],
        }

    warnings = []
    try:
        clang_ver = _clang_version(cc)
        build = manifest.get("build") if isinstance(manifest.get("build"), dict) else {}
        cflags = build.get("cflags") if isinstance(build.get("cflags"), list) else []
        flags = ["-I" + str(hc.INCLUDE_DIR), "-I" + str(target_dir)]
        flags += hc.expand_flags([str(f) for f in cflags])
        cache_root = _cache_dir(cache_dir)
        sources = manifest.get("sources") if isinstance(manifest.get("sources"), list) else []
        all_calls = []
        parsed_any = False
        for src in sources:
            if not isinstance(src, str) or not src.strip():
                continue
            src_path = target_dir / src
            if not src_path.is_file():
                warnings.append("harness source missing: %s" % src)
                continue
            try:
                file_sha = sha256_file(src_path)
            except OSError as e:
                warnings.append("cannot read harness source %s: %s" % (src, e))
                continue
            cache_path = cache_root / ("sem-%s.json" % _cache_key(
                file_sha, flags, clang_ver))
            calls = _load_cache(cache_path)
            if calls is None:
                ast, err = _clang_ast(cc, src_path, flags)
                if ast is None:
                    warnings.append("clang AST parse failed for %s: %s" % (src, err))
                    continue
                try:
                    calls = extract_calls(ast)
                except Exception as e:  # noqa: BLE001
                    warnings.append("AST analysis failed for %s: %s" % (src, e))
                    continue
                _save_cache(cache_path, calls)
            parsed_any = True
            for c in calls:
                item = dict(c)
                item["file"] = src
                all_calls.append(item)
        if not parsed_any:
            warnings.append("no harness source could be parsed with clang AST dump")
            return {
                "available": False,
                "method": "clang-ast",
                "warnings": warnings,
                "target_functions": target_functions,
                "functions": {},
                "issues": [],
            }
        functions, issues = _summarize(all_calls, target_functions)
        return {
            "available": True,
            "method": "clang-ast",
            "warnings": warnings,
            "target_functions": target_functions,
            "functions": functions,
            "issues": issues,
        }
    except Exception as e:  # noqa: BLE001
        warnings.append("semantic audit failed: %s" % e)
        return {
            "available": False,
            "method": "clang-ast",
            "warnings": warnings,
            "target_functions": target_functions,
            "functions": {},
            "issues": [],
        }
