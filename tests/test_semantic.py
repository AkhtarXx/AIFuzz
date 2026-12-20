import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from aifuzz import semantic as sem  # noqa: E402


def _declref(name, kind="FunctionDecl"):
    return {"kind": "DeclRefExpr", "referencedDecl": {"kind": kind, "name": name}}


def _arg_var(name):
    return {"kind": "ImplicitCastExpr", "inner": [_declref(name, "ParmVarDecl")]}


def _arg_local(name):
    return {"kind": "ImplicitCastExpr", "inner": [_declref(name, "VarDecl")]}


def _int_lit(value):
    return {"kind": "IntegerLiteral", "value": str(value)}


def _call(name, args, line, wrap_callee=False):
    callee = _declref(name, "FunctionDecl")
    if wrap_callee:
        callee = {"kind": "ParenExpr",
                  "inner": [{"kind": "ImplicitCastExpr", "inner": [callee]}]}
    return {
        "kind": "CallExpr",
        "loc": {"line": line, "col": 1},
        "inner": [callee] + list(args),
    }


def _fixture_ast():
    checked_call = _call(
        "target_fn", [_arg_var("data"), _arg_var("size")], line=10, wrap_callee=True)
    bare_call = _call(
        "target_fn", [_int_lit(0), _int_lit(0)], line=11)
    bare_target_call = _call(
        "target_bare", [_int_lit(0), _int_lit(0)], line=12)
    local_var = {
        "kind": "VarDecl",
        "name": "local",
        "loc": {"line": 13},
        "inner": [_arg_var("data")],
    }
    assigned_var = {
        "kind": "VarDecl",
        "name": "assigned",
        "loc": {"line": 14},
    }
    assignment = {
        "kind": "BinaryOperator",
        "opcode": "=",
        "loc": {"line": 15},
        "inner": [
            _declref("assigned", "VarDecl"),
            _arg_var("size"),
        ],
    }
    init_target_var = {
        "kind": "VarDecl",
        "name": "r1",
        "loc": {"line": 16},
        "inner": [_call("target_init", [_arg_local("local")], line=16)],
    }
    assign_target_return = {
        "kind": "ReturnStmt",
        "inner": [_call("target_assign", [_arg_local("assigned")], line=17)],
    }
    body = {
        "kind": "CompoundStmt",
        "inner": [
            {
                "kind": "IfStmt",
                "inner": [
                    checked_call,
                    {"kind": "CompoundStmt", "inner": []},
                ],
            },
            bare_call,
            bare_target_call,
            local_var,
            assigned_var,
            assignment,
            init_target_var,
            assign_target_return,
        ],
    }
    entry = {
        "kind": "FunctionDecl",
        "name": "LLVMFuzzerTestOneInput",
        "inner": [
            {"kind": "ParmVarDecl", "name": "data"},
            {"kind": "ParmVarDecl", "name": "size"},
            body,
        ],
    }
    return {"kind": "TranslationUnitDecl", "inner": [entry]}


def test_ast_walker_counts_input_derivation_and_return_checks():
    result = sem.analyze_ast(
        _fixture_ast(),
        ["target_fn", "target_bare", "target_init", "target_assign", "missing_fn"],
        file="fuzz_target.c",
    )
    funcs = result["functions"]
    issues = result["issues"]

    fn = funcs["target_fn"]
    assert fn["called"] is True
    assert fn["call_count"] == 2
    assert fn["input_derived_calls"] == 1
    assert fn["return_checked_calls"] == 1
    assert fn["return_ignored_calls"] == 1
    assert [s["line"] for s in fn["call_sites"]] == [10, 11]
    assert [s["input_derived"] for s in fn["call_sites"]] == [True, False]
    assert [s["return_used"] for s in fn["call_sites"]] == [True, False]
    assert all(s["file"] == "fuzz_target.c" for s in fn["call_sites"])

    bare = funcs["target_bare"]
    assert bare["called"] is True
    assert bare["call_count"] == 1
    assert bare["input_derived_calls"] == 0
    assert bare["return_checked_calls"] == 0
    assert bare["return_ignored_calls"] == 1

    assert funcs["target_init"]["input_derived_calls"] == 1
    assert funcs["target_init"]["return_checked_calls"] == 1
    assert funcs["target_assign"]["input_derived_calls"] == 1
    assert funcs["target_assign"]["return_checked_calls"] == 1

    missing = funcs["missing_fn"]
    assert missing["called"] is False
    assert missing["call_count"] == 0
    assert missing["call_sites"] == []

    issue_kinds = {(i["function"], i["kind"]) for i in issues}
    assert ("target_fn", "return_ignored") in issue_kinds
    assert ("target_bare", "no_input_derived_call") in issue_kinds
    assert ("target_bare", "return_ignored") in issue_kinds
    assert ("missing_fn", "not_called") in issue_kinds
    assert not any(i["function"] == "target_init" for i in issues)
    assert not any(i["function"] == "target_assign" for i in issues)


def _declref_id(name, kind, decl_id):
    return {"kind": "DeclRefExpr",
            "referencedDecl": {"kind": kind, "name": name, "id": decl_id}}


def _call_id(name, args, line):
    return {"kind": "CallExpr", "loc": {"line": line},
            "inner": [_declref_id(name, "FunctionDecl", "f-" + name)] + list(args)}


def test_semantic_return_used_bypass_contexts():
    arg = _declref_id("data", "ParmVarDecl", "p-data")
    call_if_body = _call_id("target_fn", [arg], 5)
    call_void = {"kind": "CStyleCastExpr", "type": {"qualType": "void"},
                 "inner": [_call_id("target_fn", [arg], 6)]}
    call_comma = {"kind": "BinaryOperator", "opcode": ",",
                  "inner": [_call_id("target_fn", [arg], 7), _int_lit(0)]}
    body = {"kind": "CompoundStmt", "inner": [
        {"kind": "IfStmt", "inner": [_declref_id("cond", "VarDecl", "v-cond"), call_if_body]},
        call_void, call_comma,
    ]}
    entry = {"kind": "FunctionDecl", "name": "LLVMFuzzerTestOneInput", "inner": [
        {"kind": "ParmVarDecl", "name": "data", "id": "p-data"}, body]}
    ast = {"kind": "TranslationUnitDecl", "inner": [entry]}
    res = sem.analyze_ast(ast, ["target_fn"])
    fn = res["functions"]["target_fn"]
    assert fn["call_count"] == 3
    assert fn["return_ignored_calls"] == 3
    assert fn["return_checked_calls"] == 0


def test_semantic_interprocedural_taint_memcpy_compound_and_shadowing():
    # helper(buf, len) { return target_fn(buf, len); } called from entry with (data, size)
    helper_call = _call_id("target_fn", [
        _declref_id("buf", "ParmVarDecl", "hp-buf"),
        _declref_id("len", "ParmVarDecl", "hp-len")], 20)
    helper_body = {"kind": "CompoundStmt", "inner": [
        {"kind": "ReturnStmt", "inner": [helper_call]}]}
    helper = {"kind": "FunctionDecl", "name": "helper", "inner": [
        {"kind": "ParmVarDecl", "name": "buf", "id": "hp-buf"},
        {"kind": "ParmVarDecl", "name": "len", "id": "hp-len"}, helper_body]}
    entry_body = {"kind": "CompoundStmt", "inner": [
        # target_buf(buf) where buf is tainted by memcpy(buf, data, size)
        {"kind": "VarDecl", "name": "buf", "id": "v-buf"},
        _call_id("memcpy", [_declref_id("buf", "VarDecl", "v-buf"),
                            _declref_id("data", "ParmVarDecl", "ep-data"),
                            _declref_id("size", "ParmVarDecl", "ep-size")], 21),
        _call_id("target_buf", [_declref_id("buf", "VarDecl", "v-buf")], 22),
        # x += data[0]; target_x(&x)
        {"kind": "VarDecl", "name": "x", "id": "v-x"},
        {"kind": "BinaryOperator", "opcode": "+=", "inner": [
            _declref_id("x", "VarDecl", "v-x"),
            {"kind": "ArraySubscriptExpr", "inner": [
                _declref_id("data", "ParmVarDecl", "ep-data"), _int_lit(0)]}]},
        _call_id("target_x", [{"kind": "UnaryOperator", "opcode": "&", "inner": [
            _declref_id("x", "VarDecl", "v-x")]}], 23),
        # local shadowing: int data = 0; target_shadow(&data)
        {"kind": "VarDecl", "name": "data", "id": "v-shadow", "inner": [_int_lit(0)]},
        _call_id("target_shadow", [{"kind": "UnaryOperator", "opcode": "&", "inner": [
            _declref_id("data", "VarDecl", "v-shadow")]}], 24),
        _call_id("helper", [_declref_id("data", "ParmVarDecl", "ep-data"),
                            _declref_id("size", "ParmVarDecl", "ep-size")], 25),
    ]}
    entry = {"kind": "FunctionDecl", "name": "LLVMFuzzerTestOneInput", "inner": [
        {"kind": "ParmVarDecl", "name": "data", "id": "ep-data"},
        {"kind": "ParmVarDecl", "name": "size", "id": "ep-size"}, entry_body]}
    ast = {"kind": "TranslationUnitDecl", "inner": [entry, helper]}
    res = sem.analyze_ast(ast, ["target_buf", "target_x", "target_shadow", "target_fn"])
    f = res["functions"]
    assert f["target_buf"]["input_derived_calls"] == 1
    assert f["target_x"]["input_derived_calls"] == 1
    assert f["target_shadow"]["input_derived_calls"] == 0
    assert f["target_fn"]["input_derived_calls"] == 1


def test_semantic_cpp_methods_and_member_calls():
    arg = _declref_id("data", "ParmVarDecl", "p-data")
    method_call = {
        "kind": "CXXMemberCallExpr", "loc": {"line": 30},
        "inner": [
            {"kind": "MemberExpr", "referencedDecl": {
                "kind": "CXXMethodDecl", "name": "parse", "id": "m-parse"}},
            arg,
        ],
    }
    entry_body = {"kind": "CompoundStmt", "inner": [
        {"kind": "ReturnStmt", "inner": [method_call]}]}
    entry = {"kind": "FunctionDecl", "name": "LLVMFuzzerTestOneInput", "inner": [
        {"kind": "ParmVarDecl", "name": "data", "id": "p-data"}, entry_body]}
    method = {"kind": "CXXMethodDecl", "name": "parse", "inner": [
        {"kind": "ParmVarDecl", "name": "data", "id": "mp-data"},
        {"kind": "CompoundStmt", "inner": []}]}
    ast = {"kind": "TranslationUnitDecl", "inner": [entry, method]}
    res = sem.analyze_ast(ast, ["parse"])
    fn = res["functions"]["parse"]
    assert fn["called"] is True
    assert fn["input_derived_calls"] == 1
    assert fn["return_checked_calls"] == 1


def test_semantic_missing_clang_falls_back(monkeypatch, tmp_path):
    monkeypatch.setattr(sem.shutil, "which", lambda name: None)
    manifest = {
        "sources": ["fuzz_target.c"],
        "fuzz": {"target_functions": ["target_a"]},
        "build": {"cflags": []},
    }
    result = sem.analyze_harness_usage(tmp_path, manifest)
    assert result["available"] is False
    assert result["method"] == "clang-ast"
    assert result["target_functions"] == ["target_a"]
    assert result["functions"] == {}
    assert result["issues"] == []
    assert result["warnings"]


def test_semantic_cache_reuse_with_fake_clang(monkeypatch, tmp_path):
    target_dir = tmp_path / "synth"
    target_dir.mkdir()
    (target_dir / "fuzz_target.c").write_text(
        "int target_fn(const unsigned char *data, unsigned long size);\n"
        "int LLVMFuzzerTestOneInput(const unsigned char *data, unsigned long size) {\n"
        "  if (target_fn(data, size)) return 1;\n"
        "  return 0;\n"
        "}\n",
        encoding="utf-8",
    )
    manifest = {
        "name": "synth",
        "language": "c",
        "sources": ["fuzz_target.c"],
        "fuzz": {"target_functions": ["target_fn"]},
        "build": {"cflags": []},
    }
    cache_dir = tmp_path / "sem-cache"
    monkeypatch.setenv("AIFUZZ_STATIC_CACHE", str(cache_dir))
    monkeypatch.setattr(sem, "_CLANG_VERSION_CACHE", {})
    monkeypatch.setattr(sem.shutil, "which",
                        lambda name: "/usr/bin/clang" if name == "clang" else None)

    invocations = []

    def fake_run(cmd, timeout=120):
        invocations.append(list(cmd))
        if "--version" in cmd:
            return subprocess.CompletedProcess(
                cmd, 0, stdout="clang version 18.0.0\n", stderr="")
        return subprocess.CompletedProcess(
            cmd, 0, stdout=json.dumps(_fixture_ast()), stderr="")

    monkeypatch.setattr(sem, "_run_clang", fake_run)

    first = sem.analyze_harness_usage(target_dir, manifest)
    assert first["available"] is True
    assert first["method"] == "clang-ast"
    assert first["functions"]["target_fn"]["input_derived_calls"] == 1
    assert first["functions"]["target_fn"]["return_checked_calls"] == 1
    assert invocations

    cache_files = list(cache_dir.glob("sem-*.json"))
    assert len(cache_files) == 1
    mtime = cache_files[0].stat().st_mtime_ns

    invocations.clear()
    second = sem.analyze_harness_usage(target_dir, manifest)
    assert invocations == []
    assert cache_files[0].stat().st_mtime_ns == mtime
    assert second["functions"] == first["functions"]
    assert second["issues"] == first["issues"]


@pytest.mark.skipif(shutil.which("clang") is None, reason="clang not available")
def test_semantic_clang_integration(tmp_path, monkeypatch):
    target_dir = tmp_path / "synth"
    target_dir.mkdir()
    (target_dir / "fuzz_target.c").write_text(
        "int target_a(const unsigned char *data, unsigned long size);\n"
        "int target_b(int x, int y);\n"
        "int LLVMFuzzerTestOneInput(const unsigned char *data, unsigned long size) {\n"
        "  if (target_a(data, size)) {\n"
        "    return 1;\n"
        "  }\n"
        "  target_b(0, 0);\n"
        "  return 0;\n"
        "}\n",
        encoding="utf-8",
    )
    manifest = {
        "name": "synth",
        "language": "c",
        "sources": ["fuzz_target.c"],
        "fuzz": {"target_functions": ["target_a", "target_b"]},
        "build": {"cflags": []},
    }
    cache_dir = tmp_path / "sem-cache"
    monkeypatch.setenv("AIFUZZ_STATIC_CACHE", str(cache_dir))
    monkeypatch.setattr(sem, "_CLANG_VERSION_CACHE", {})

    invocations = []
    orig_run = sem._run_clang

    def counting_run(cmd, timeout=120):
        invocations.append(list(cmd))
        return orig_run(cmd, timeout=timeout)

    monkeypatch.setattr(sem, "_run_clang", counting_run)

    first = sem.analyze_harness_usage(target_dir, manifest)
    assert first["available"] is True
    assert first["method"] == "clang-ast"
    assert first["target_functions"] == ["target_a", "target_b"]

    fa = first["functions"]["target_a"]
    assert fa["called"] is True
    assert fa["call_count"] == 1
    assert fa["input_derived_calls"] == 1
    assert fa["return_checked_calls"] == 1
    assert fa["return_ignored_calls"] == 0
    assert fa["call_sites"][0]["file"] == "fuzz_target.c"
    assert fa["call_sites"][0]["line"] > 0
    assert fa["call_sites"][0]["input_derived"] is True
    assert fa["call_sites"][0]["return_used"] is True

    fb = first["functions"]["target_b"]
    assert fb["called"] is True
    assert fb["call_count"] == 1
    assert fb["input_derived_calls"] == 0
    assert fb["return_checked_calls"] == 0
    assert fb["return_ignored_calls"] == 1
    assert fb["call_sites"][0]["input_derived"] is False
    assert fb["call_sites"][0]["return_used"] is False

    kinds = {(i["function"], i["kind"]) for i in first["issues"]}
    assert ("target_b", "no_input_derived_call") in kinds
    assert ("target_b", "return_ignored") in kinds
    assert not any(i["function"] == "target_a" for i in first["issues"])

    cache_files = list(cache_dir.glob("sem-*.json"))
    assert len(cache_files) == 1
    mtime = cache_files[0].stat().st_mtime_ns
    assert invocations

    invocations.clear()
    second = sem.analyze_harness_usage(target_dir, manifest)
    assert invocations == []
    assert cache_files[0].stat().st_mtime_ns == mtime
    assert second["functions"] == first["functions"]
    assert second["issues"] == first["issues"]
