import shutil
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from aifuzz import scope as sc  # noqa: E402
from aifuzz import static_ast  # noqa: E402
from aifuzz import static_reach as sr  # noqa: E402

MIN_MANIFEST = {
    "name": "t", "description": "d", "language": "c", "sources": ["a.c"],
    "engines": ["libfuzzer"], "sanitizers": ["address"], "fuzz": {}, "build": {},
}


def _scope(**kw):
    base = {
        "schema": sc.SCOPE_SCHEMA, "target": "t",
        "in_scope": [{"pattern": "a.c", "reason": "target logic", "priority": "high"}],
        "out_of_scope": [], "entry_points": [{"function": "LLVMFuzzerTestOneInput"}],
        "oracles": [], "known_bugs": [], "focus": {}, "limits": {}, "static": {},
    }
    base.update(kw)
    return base


def _fn_decl(name, line, body=None):
    return {
        "kind": "FunctionDecl",
        "name": name,
        "loc": {"file": "/tmp/sample.c", "line": line},
        "inner": [{"kind": "CompoundStmt", "inner": body or []}],
    }


def _decl_ref(kind, name):
    return {"kind": "DeclRefExpr",
            "referencedDecl": {"kind": kind, "name": name}}


def _call(callee):
    return {"kind": "CallExpr", "inner": [
        {"kind": "ImplicitCastExpr", "castKind": "FunctionToPointerDecay",
         "inner": [callee]}
    ]}


AST_FIXTURE = {
    "kind": "TranslationUnitDecl",
    "inner": [
        # Function from an included header: must not be attributed to sample.c.
        {
            "kind": "FunctionDecl", "name": "hdr_fn",
            "loc": {"file": "/usr/include/foo.h", "line": 1},
            "inner": [{"kind": "CompoundStmt", "inner": []}],
        },
        _fn_decl("leaf", 2, [
            {"kind": "ReturnStmt", "inner": [{"kind": "IntegerLiteral", "value": "1"}]}
        ]),
        # Loc without file inherits the previous/source file context.
        {
            "kind": "FunctionDecl", "name": "helper",
            "loc": {"line": 3},
            "inner": [{"kind": "CompoundStmt", "inner": [
                _call(_decl_ref("FunctionDecl", "leaf")),
                _call(_decl_ref("FunctionDecl", "missing_fn")),
            ]}],
        },
        _fn_decl("callback", 4, []),
        _fn_decl("apply", 5, []),
        _fn_decl("dispatch_target", 6, []),
        # File-scope function-pointer dispatch table.
        {
            "kind": "VarDecl", "name": "dispatch",
            "loc": {"file": "/tmp/sample.c", "line": 7},
            "inner": [{"kind": "InitListExpr", "inner": [
                {"kind": "ImplicitCastExpr", "castKind": "FunctionToPointerDecay",
                 "inner": [_decl_ref("FunctionDecl", "dispatch_target")]}
            ]}],
        },
        _fn_decl("dead", 8, []),
        _fn_decl("entry", 9, [
            _call(_decl_ref("FunctionDecl", "helper")),
            # Callback passed as an argument (function pointer reference).
            {"kind": "CallExpr", "inner": [
                _decl_ref("FunctionDecl", "apply"),
                _decl_ref("FunctionDecl", "callback"),
            ]},
            # Indirect call through a local function pointer variable.
            {"kind": "CallExpr", "inner": [
                _decl_ref("VarDecl", "local_fp"),
            ]},
            # Local function pointer initialized to a function.
            {"kind": "VarDecl", "name": "local_fp", "inner": [
                {"kind": "ImplicitCastExpr", "castKind": "FunctionToPointerDecay",
                 "inner": [_decl_ref("FunctionDecl", "callback")]}
            ]},
        ]),
    ],
}


def test_ast_walker_handcrafted_fixture():
    parsed = static_ast.parse_ast_json(AST_FIXTURE, "/tmp/sample.c")
    funcs = {f["name"]: f for f in parsed["functions"]}
    assert "hdr_fn" not in funcs
    assert set(funcs) == {"leaf", "helper", "callback", "apply",
                          "dispatch_target", "dead", "entry"}
    # Direct call edge.
    assert funcs["helper"]["calls"] == ["leaf", "missing_fn"]
    # Function-pointer callback reference (argument + local initializer).
    assert "callback" in funcs["entry"]["refs"]
    assert funcs["entry"]["calls"] == ["apply", "helper"]
    # File-scope dispatch table reference.
    assert parsed["global_refs"] == ["dispatch_target"]
    # Dead function has no edges.
    assert funcs["dead"]["calls"] == [] and funcs["dead"]["refs"] == []

    warnings = []
    info = static_ast._aggregate([(Path("/tmp/sample.c"), parsed)], ["entry"],
                                 warnings, [Path("/tmp/sample.c")])
    assert info["available"] is True and info["method"] == "clang-ast"
    assert info["reachable"] == {"entry", "helper", "leaf", "apply",
                                 "callback", "dispatch_target"}
    assert info["unreachable"] == {"dead"}
    assert info["unresolved_calls"] == ["missing_fn"]
    assert info["defined_files"]["leaf"] == {"sample.c"}
    assert warnings == []


C_SOURCE = """
static int sink;

static int leaf(int x) { return x + 1; }
static int middle(int x) { return leaf(x); }

static int cb_a(int x) { return x * 2; }
static int cb_b(int x) { return x ^ 3; }
static int (*g_table[])(int) = { cb_a };

static void apply(int (*fn)(int), int v) { sink = fn(v); }

static int dead_fn(int x) { return x - 1; }

int LLVMFuzzerTestOneInput(const unsigned char *data, unsigned long size) {
    (void)data;
    int v = middle((int)size);
    int (*local_cb)(int) = cb_b;
    v += local_cb(v);
    v += g_table[0](v);
    apply(cb_b, v);
    sink = v;
    return 0;
}
"""


@pytest.mark.skipif(shutil.which("clang") is None, reason="clang not installed")
def test_clang_ast_integration_and_cache(tmp_path, monkeypatch):
    src = tmp_path / "a.c"
    src.write_text(C_SOURCE, encoding="utf-8")
    cache = tmp_path / "cache"
    monkeypatch.setenv("AIFUZZ_STATIC_CACHE", str(cache))
    monkeypatch.setattr(static_ast, "_VERSION_CACHE", {})

    from aifuzz import validator as hc
    counts = {"clang": 0}
    real_gate = hc.run_gate
    real_cmd = hc.run_cmd

    def counting_gate(cmd, *a, **kw):
        if any(str(x) == "-ast-dump=json" for x in cmd):
            counts["clang"] += 1
        return real_gate(cmd, *a, **kw)

    def counting_cmd(cmd, *a, **kw):
        if any(str(x) == "-ast-dump=json" for x in cmd):
            counts["clang"] += 1
        return real_cmd(cmd, *a, **kw)

    monkeypatch.setattr(hc, "run_gate", counting_gate)
    monkeypatch.setattr(hc, "run_cmd", counting_cmd)

    scope = _scope(static={"engine": "clang-ast"})
    entries = ["LLVMFuzzerTestOneInput"]
    info = static_ast.analyze_ast(tmp_path, MIN_MANIFEST, scope, [src], entries)
    assert info["available"] is True and info["method"] == "clang-ast"
    assert {"LLVMFuzzerTestOneInput", "middle", "leaf", "cb_a", "cb_b",
            "apply"} <= info["reachable"]
    assert info["unreachable"] == {"dead_fn"}
    assert counts["clang"] > 0

    cache_files = list(cache.glob("ast-*.json"))
    assert len(cache_files) == 1
    mtime = cache_files[0].stat().st_mtime_ns

    counts["clang"] = 0
    info2 = static_ast.analyze_ast(tmp_path, MIN_MANIFEST, scope, [src], entries)
    assert info2["available"] is True
    assert info2["reachable"] == info["reachable"]
    assert info2["unreachable"] == info["unreachable"]
    assert counts["clang"] == 0  # served entirely from the AST cache
    assert cache_files[0].stat().st_mtime_ns == mtime


def test_ast_includes_project_header_dispatch_and_inline_callers():
    hdr = "/tmp/proj/hdr.h"
    src = "/tmp/proj/sample.c"
    ast = {
        "kind": "TranslationUnitDecl",
        "inner": [
            # System header function remains excluded.
            {"kind": "FunctionDecl", "name": "sys_fn",
             "loc": {"file": "/usr/include/sys.h", "line": 1},
             "inner": [{"kind": "CompoundStmt", "inner": []}]},
            # Project header dispatch table references a source callback.
            {"kind": "VarDecl", "name": "hdr_table", "loc": {"file": hdr, "line": 2},
             "inner": [{"kind": "InitListExpr", "inner": [
                 {"kind": "ImplicitCastExpr", "castKind": "FunctionToPointerDecay",
                  "inner": [_decl_ref("FunctionDecl", "cb_from_header_table")]}]}]},
            # Project header inline caller calls a source function.
            {"kind": "FunctionDecl", "name": "hdr_caller", "loc": {"file": hdr, "line": 3},
             "inner": [{"kind": "CompoundStmt", "inner": [
                 _call(_decl_ref("FunctionDecl", "called_from_hdr_inline"))]}]},
            {"kind": "FunctionDecl", "name": "cb_from_header_table",
             "loc": {"file": src, "line": 4},
             "inner": [{"kind": "CompoundStmt", "inner": []}]},
            {"kind": "FunctionDecl", "name": "called_from_hdr_inline",
             "loc": {"file": src, "line": 5},
             "inner": [{"kind": "CompoundStmt", "inner": []}]},
            {"kind": "FunctionDecl", "name": "entry", "loc": {"file": src, "line": 6},
             "inner": [{"kind": "CompoundStmt", "inner": [
                 _call(_decl_ref("FunctionDecl", "hdr_caller"))]}]},
        ],
    }
    parsed = static_ast.parse_ast_json(ast, src, project_files=[src, hdr])
    funcs = {f["name"] for f in parsed["functions"]}
    assert "hdr_caller" in funcs and "sys_fn" not in funcs
    assert "cb_from_header_table" in parsed["global_refs"]
    info = static_ast._aggregate([(Path(src), parsed)], ["entry"], [], [Path(src)])
    assert {"entry", "hdr_caller", "called_from_hdr_inline",
            "cb_from_header_table"} <= info["reachable"]
    assert "sys_fn" not in info["defined"]
    assert info["defined_files"]["hdr_caller"] == {"hdr.h"}
    assert info["defined_files"]["called_from_hdr_inline"] == {"sample.c"}
    assert sr.lookup(info, "hdr_caller", file="hdr.h") is True
    assert sr.lookup(info, "hdr_caller", file="other.c") is None


def test_ast_partial_failure_is_conservative_and_auto_falls_back(tmp_path, monkeypatch):
    parsed = {
        "functions": [{"name": "entry", "line": 1, "calls": [], "refs": []},
                      {"name": "dead", "line": 2, "calls": [], "refs": []}],
        "global_refs": [],
    }
    info = static_ast._aggregate([(Path("a.c"), parsed)], ["entry"], [],
                                 [Path("a.c")], failed_files=["b.c"])
    assert info["available"] is True and info["partial"] is True
    assert info["failed_files"] == ["b.c"]
    assert sr.lookup(info, "entry") is True
    assert sr.lookup(info, "dead") is None  # unknown, not a false "unreachable"

    (tmp_path / "a.c").write_text(C_SOURCE, encoding="utf-8")
    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/clang" if name == "clang" else None)
    monkeypatch.setattr(static_ast, "analyze_ast", lambda *a, **k: {
        "available": True, "partial": True, "failed_files": ["b.c"],
        "method": "clang-ast", "reachable": {"LLVMFuzzerTestOneInput"},
        "unreachable": {"leaf"}, "defined": {"LLVMFuzzerTestOneInput", "leaf"},
        "defined_files": {}, "source_files": ["a.c"], "functions": [],
        "unresolved_calls": [], "warnings": [], "entry_functions": [],
    })
    out = sr.analyze(tmp_path, MIN_MANIFEST, _scope(static={"engine": "auto"}))
    assert out["method"] == "heuristic-callgraph"
    assert any("partial parse" in w for w in out["warnings"])


def test_ast_cache_version_and_corrupt_line_guards(tmp_path):
    key = "k1"
    path = tmp_path / ("ast-%s.json" % key)
    good = {"version": 999, "key": key, "functions": [], "global_refs": []}
    path.write_text(__import__("json").dumps(good), encoding="utf-8")
    assert static_ast._load_cache(path, key) is None
    good["version"] = static_ast.CACHE_VERSION
    good["functions"] = [{"name": "f", "line": "not-a-number",
                          "calls": [], "refs": []}]
    path.write_text(__import__("json").dumps(good), encoding="utf-8")
    loaded = static_ast._load_cache(path, key)
    assert loaded is not None and loaded["functions"][0]["line"] == 0
    ast = {"kind": "TranslationUnitDecl", "inner": [
        {"kind": "FunctionDecl", "name": "f",
         "loc": {"file": "/tmp/x.c", "line": "bad"},
         "inner": [{"kind": "CompoundStmt", "inner": []}]}]}
    parsed = static_ast.parse_ast_json(ast, "/tmp/x.c")
    assert parsed["functions"][0]["line"] == 0


def test_scope_static_engine_validation():
    assert "engine" in sc.STATIC_KEYS
    for engine in ("auto", "clang-ast", "heuristic"):
        assert sc.validate_scope(_scope(static={"engine": engine}), MIN_MANIFEST) == []
    errs = sc.validate_scope(_scope(static={"engine": "bogus"}), MIN_MANIFEST)
    assert any("engine" in e for e in errs)


def test_auto_fallback_when_clang_missing(tmp_path, monkeypatch):
    (tmp_path / "a.c").write_text(C_SOURCE, encoding="utf-8")
    monkeypatch.setattr(shutil, "which", lambda name: None)
    info = sr.analyze(tmp_path, MIN_MANIFEST, _scope(static={"engine": "auto"}))
    assert info["available"] is True
    assert info["method"] == "heuristic-callgraph"
    assert any("clang" in w.lower() and "heuristic" in w.lower()
               for w in info["warnings"])
    assert "middle" in info["reachable"] and "dead_fn" in info["unreachable"]


def test_explicit_clang_ast_unavailable_when_clang_missing(tmp_path, monkeypatch):
    (tmp_path / "a.c").write_text(C_SOURCE, encoding="utf-8")
    monkeypatch.setattr(shutil, "which", lambda name: None)
    info = sr.analyze(tmp_path, MIN_MANIFEST, _scope(static={"engine": "clang-ast"}))
    assert info["available"] is False
    assert info["method"] == "clang-ast"
    assert any("clang" in w.lower() for w in info["warnings"])
