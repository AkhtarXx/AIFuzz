import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from aifuzz import scope as sc  # noqa: E402
from aifuzz import static_reach as sr  # noqa: E402

MIN_MANIFEST = {
    "name": "t", "description": "d", "language": "c", "sources": ["a.c"],
    "engines": ["libfuzzer"], "sanitizers": ["address"], "fuzz": {}, "build": {},
}

SRC = """
#include <stdint.h>
static int leaf(void) { return 1; }
static int helper(void) { return leaf(); }
static int dead_code(void) { return 0; }
int LLVMFuzzerTestOneInput(const uint8_t *d, unsigned long s) {
  if (s > 2) return helper();
  return 0;
}
"""


def _scope(**kw):
    base = {
        "schema": sc.SCOPE_SCHEMA, "target": "t",
        "in_scope": [{"pattern": "a.c", "reason": "target logic", "priority": "high"}],
        "out_of_scope": [], "entry_points": [{"function": "LLVMFuzzerTestOneInput"}],
        "oracles": [], "known_bugs": [], "focus": {}, "limits": {}, "static": {},
    }
    base.update(kw)
    return base


def test_static_analyze_reachable_and_dead(tmp_path):
    (tmp_path / "a.c").write_text(SRC, encoding="utf-8")
    # Force the heuristic engine so this unit test is deterministic on hosts with clang
    # (clang AST engine behavior is covered by tests/test_static_ast.py).
    info = sr.analyze(tmp_path, MIN_MANIFEST, _scope(static={"engine": "heuristic"}))
    assert info["available"] is True and info["method"] == "heuristic-callgraph"
    assert {"LLVMFuzzerTestOneInput", "helper", "leaf"} <= info["reachable"]
    assert "dead_code" in info["unreachable"]
    assert sr.lookup(info, "helper") is True
    assert sr.lookup(info, "dead_code") is False
    assert sr.lookup(info, "not_defined_anywhere") is None


def test_static_external_json_and_dir(tmp_path):
    (tmp_path / "a.c").write_text(SRC, encoding="utf-8")
    rf = tmp_path / "reach.json"
    rf.write_text(json.dumps({"reachable": ["helper", "a.c:leaf"], "unreachable": ["dead_code"]}),
                  encoding="utf-8")
    info = sr.analyze(tmp_path, MIN_MANIFEST,
                      _scope(static={"reachability_file": "reach.json"}))
    assert info["available"] and info["method"] == "external:json"
    assert sr.lookup(info, "helper") is True
    assert sr.lookup(info, "leaf") is True
    assert sr.lookup(info, "dead_code") is False
    assert sr.lookup(info, "unknown") is None
    d = tmp_path / "reach-dir"
    d.mkdir()
    (d / "reached.txt").write_text("helper\n", encoding="utf-8")
    (d / "not_reached.txt").write_text("dead_code\n", encoding="utf-8")
    info = sr.analyze(tmp_path, MIN_MANIFEST,
                      _scope(static={"reachability_file": "reach-dir"}))
    assert info["available"] and info["method"] == "external:fuzz-reachability"
    assert sr.lookup(info, "helper") is True and sr.lookup(info, "dead_code") is False


def test_external_fuzz_reachability_formats(tmp_path):
    (tmp_path / "a.c").write_text(SRC, encoding="utf-8")
    d = tmp_path / "fr"
    d.mkdir()
    (d / "reached.txt").write_text("fun: helper\nsrc: a.c\nfun: leaf\n", encoding="utf-8")
    (d / "not_reached.txt").write_text("fun: dead_code\nsrc: b.c\n", encoding="utf-8")
    info = sr.analyze(tmp_path, MIN_MANIFEST, _scope(static={"reachability_file": "fr"}))
    assert info["available"] and info["method"] == "external:fuzz-reachability"
    assert sr.lookup(info, "helper") is True and sr.lookup(info, "dead_code") is False
    # reachability.json v2 object with unreachable_defined
    d2 = tmp_path / "fr2"
    d2.mkdir()
    (d2 / "reachability.json").write_text(json.dumps({
        "reachable": [{"demangled": "helper"}, {"mangled": "leaf"}],
        "unreachable_defined": [{"name": "dead_code"}],
    }), encoding="utf-8")
    info2 = sr.analyze(tmp_path, MIN_MANIFEST, _scope(static={"reachability_file": "fr2"}))
    assert info2["available"] and info2["method"] == "external:fuzz-reachability-json"
    assert sr.lookup(info2, "helper") is True and sr.lookup(info2, "dead_code") is False
    assert sr.lookup(info2, "unknown_fn") is None


def test_static_source_dirs_env_expansion(tmp_path, monkeypatch):
    lib = tmp_path / "lib"
    lib.mkdir()
    (lib / "lib.c").write_text("static int libfun(void) { return 1; }\n"
                               "int LLVMFuzzerTestOneInput(const unsigned char*d, unsigned long s) { return libfun(); }\n",
                               encoding="utf-8")
    td = tmp_path / "t"
    td.mkdir()
    (td / "a.c").write_text(SRC, encoding="utf-8")
    monkeypatch.setenv("AIFUZZ_TEST_SRC", str(lib))
    scope = _scope(static={"source_dirs": ["$AIFUZZ_TEST_SRC"]})
    info = sr.analyze(td, MIN_MANIFEST, scope)
    assert info["available"] is True
    assert sr.lookup(info, "libfun") is True
    monkeypatch.delenv("AIFUZZ_TEST_SRC")
    info2 = sr.analyze(td, MIN_MANIFEST, scope)
    assert any("env var missing" in w for w in info2["warnings"])
    assert info2["available"] is True  # manifest source still analyzed
    assert sr.lookup(info2, "libfun") is None


def test_scope_map_deprioritizes_static_unreachable():
    scope = _scope()
    info = {
        "available": True, "method": "heuristic-callgraph",
        "entry_functions": ["LLVMFuzzerTestOneInput"],
        "reachable": {"hot_fn", "entry_fn"}, "unreachable": {"dead_fn"},
        "defined": {"hot_fn", "dead_fn", "entry_fn"}, "defined_files": {},
        "source_files": ["a.c"], "functions": [], "unresolved_calls": [], "warnings": [],
    }
    funcs = [
        {"name": "hot_fn", "file": "a.c", "count": 0, "regions": 10},
        {"name": "dead_fn", "file": "a.c", "count": 0, "regions": 10},
        {"name": "unknown_fn", "file": "a.c", "count": 0, "regions": 10},
        {"name": "entry_fn", "file": "a.c", "count": 4, "regions": 5},
    ]
    smap = sc.build_scope_map(MIN_MANIFEST, scope, funcs, coverage_source="test",
                              static_info=info)
    look = [e["name"] for e in smap["look_here"]]
    assert "hot_fn" in look and "unknown_fn" in look and "dead_fn" not in look
    assert [e["name"] for e in smap["unreachable"]] == ["dead_fn"]
    assert smap["summary"]["in_scope_static_unreachable"] == 1
    assert smap["summary"]["in_scope_reachable_uncovered"] == 1
    assert smap["summary"]["in_scope_uncovered_unknown"] == 1
    assert smap["static"]["available"] is True
    hot = next(e for e in smap["look_here"] if e["name"] == "hot_fn")
    assert hot["static_reachable"] is True and hot["status"] == "reachable_uncovered"
    dead = next(e for e in smap["unreachable"] if e["name"] == "dead_fn")
    assert dead["status"] == "unreachable" and dead["static_reachable"] is False
    text = sc.render_scope_text(smap)
    assert "static reachability:" in text and "UNREACHABLE FROM ENTRY POINTS" in text
    prompt = sc.render_scope_prompt(smap)
    assert "statically unreachable" in prompt


def test_dynamic_coverage_overrides_static_unreachable():
    scope = _scope()
    info = {
        "available": True, "method": "clang-ast",
        "entry_functions": ["LLVMFuzzerTestOneInput"],
        "reachable": {"entry_fn"}, "unreachable": {"dynamic_fn"},
        "defined": {"dynamic_fn", "entry_fn"}, "defined_files": {},
        "source_files": ["a.c"], "functions": [], "unresolved_calls": [], "warnings": [],
    }
    funcs = [{"name": "dynamic_fn", "file": "a.c", "count": 7, "regions": 3},
             {"name": "entry_fn", "file": "a.c", "count": 1, "regions": 2}]
    smap = sc.build_scope_map(MIN_MANIFEST, scope, funcs, coverage_source="test", static_info=info)
    dyn = next(e for e in smap["already_covered"] if e["name"] == "dynamic_fn")
    assert dyn["static_reachable"] is True and dyn["status"] == "covered"
    assert "dynamically reached" in dyn.get("static_note", "")
    assert smap["static"]["dynamic_static_mismatches"] == ["dynamic_fn"]
    assert any("missed 1 dynamically reached" in w for w in smap["warnings"])
    assert smap["summary"]["in_scope_static_unreachable"] == 0
    assert smap["static"]["unreachable_functions"] == 0
    assert smap["static"]["raw_unreachable_functions"] == 1


def test_validate_scope_static_section():
    s = _scope(static={"bogus": 1})
    assert any("scope.static unknown key" in e for e in sc.validate_scope(s, MIN_MANIFEST))
    s = _scope(static={"source_dirs": "not-a-list"})
    assert any("source_dirs" in e for e in sc.validate_scope(s, MIN_MANIFEST))
    s = _scope(static={"max_files": True})
    assert any("max_files" in e for e in sc.validate_scope(s, MIN_MANIFEST))
    s = _scope(static={"source_dirs": ["$AIFUZZ_X"], "reachability_file": "r.json", "max_files": 50})
    assert sc.validate_scope(s, MIN_MANIFEST) == []


def test_static_fingerprint_changes_with_source_files(tmp_path, monkeypatch):
    lib = tmp_path / "lib"
    lib.mkdir()
    (lib / "x.c").write_text("int f(void){return 0;}\n", encoding="utf-8")
    monkeypatch.setenv("AIFUZZ_FP_SRC", str(lib))
    scope = _scope(static={"source_dirs": ["$AIFUZZ_FP_SRC"]})
    a = sr.static_fingerprint(scope, tmp_path)
    (lib / "y.c").write_text("int g(void){return 0;}\n", encoding="utf-8")
    b = sr.static_fingerprint(scope, tmp_path)
    assert a != b


def test_static_fingerprint_extra_sources_and_reachability_json(tmp_path):
    extra = tmp_path / "extra.c"
    extra.write_text("int f(void){return 0;}\n", encoding="utf-8")
    scope = _scope(static={"extra_sources": ["extra.c"]})
    a = sr.static_fingerprint(scope, tmp_path)
    extra.write_text("int f(void){return 1;}\n", encoding="utf-8")
    b = sr.static_fingerprint(scope, tmp_path)
    assert a != b
    rdir = tmp_path / "rdir"
    rdir.mkdir()
    rj = rdir / "reachability.json"
    rj.write_text(json.dumps({"reachable": ["f"], "unreachable": []}), encoding="utf-8")
    scope2 = _scope(static={"reachability_file": "rdir"})
    c = sr.static_fingerprint(scope2, tmp_path)
    rj.write_text(json.dumps({"reachable": ["g"], "unreachable": []}), encoding="utf-8")
    d = sr.static_fingerprint(scope2, tmp_path)
    assert c != d


def test_lookup_respects_file_and_demangles_external_names(tmp_path):
    info = {
        "available": True, "method": "heuristic-callgraph",
        "reachable": {"reachable_fn"}, "unreachable": {"dead_fn"},
        "defined": {"reachable_fn", "dead_fn"},
        "defined_files": {"reachable_fn": {"a.c"}, "dead_fn": {"a.c"}},
        "source_files": [], "functions": [], "unresolved_calls": [], "warnings": [],
    }
    assert sr.lookup(info, "reachable_fn", file="a.c") is True
    assert sr.lookup(info, "reachable_fn", file="other.c") is None
    assert sr.lookup(info, "dead_fn", file="a.c") is False
    assert sr.lookup(info, "dead_fn", file="other.c") is None
    rf = tmp_path / "mangled.json"
    rf.write_text(json.dumps({"reachable": ["_Z3foov"], "unreachable": ["_Z4dead"]}),
                  encoding="utf-8")
    ext = sr.analyze(tmp_path, MIN_MANIFEST,
                     _scope(static={"reachability_file": "mangled.json"}))
    assert sr.lookup(ext, "foo") is True
    assert sr.lookup(ext, "dead") is False
    assert sr.lookup(ext, "_Z3foov") is True
