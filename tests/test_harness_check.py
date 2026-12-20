import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import harness_check as hc


MINIMAL = {
    "name": "t",
    "description": "d",
    "language": "c",
    "sources": ["fuzz_target.c"],
    "engines": ["libfuzzer"],
    "sanitizers": ["address"],
}


def test_manifest_minimal_valid():
    assert hc.validate_manifest(dict(MINIMAL)) == []


def test_manifest_unknown_top_key():
    m = dict(MINIMAL)
    m["expected_crash"] = True
    errs = hc.validate_manifest(m)
    assert any("unknown manifest key" in e for e in errs)


def test_manifest_typo_crash_key():
    m = dict(MINIMAL)
    m["fuzz"] = {"expected_crashh": True}
    errs = hc.validate_manifest(m)
    assert any("unknown fuzz key" in e for e in errs)


def test_manifest_bad_bool_type():
    m = dict(MINIMAL)
    m["fuzz"] = {"expected_crash": "truu"}
    errs = hc.validate_manifest(m)
    assert any("expected_crash" in e for e in errs)


def test_manifest_bad_engine_name():
    m = dict(MINIMAL)
    m["engines"] = ["libfuzzr"]
    errs = hc.validate_manifest(m)
    assert any("unknown engine" in e for e in errs)


def test_manifest_timeout_bounds():
    m = dict(MINIMAL)
    m["fuzz"] = {"timeout_sec": 99999}
    errs = hc.validate_manifest(m)
    assert any("timeout_sec" in e for e in errs)


def test_manifest_bool_not_int():
    m = dict(MINIMAL)
    m["fuzz"] = {"max_len": True}
    errs = hc.validate_manifest(m)
    assert any("max_len" in e for e in errs)


def test_manifest_missing_name():
    m = dict(MINIMAL)
    del m["name"]
    errs = hc.validate_manifest(m)
    assert any("name" in e for e in errs)


def test_parse_stats_normal_and_fork():
    out = "#2 INITED cov: 2 ft: 3\n#157 NEW cov: 4 ft: 5\n#248790: cov: 12 ft: 12\n"
    cov, ft, _ = hc.parse_libfuzzer_stats(out)
    assert cov == 12
    assert ft == 12


def test_achieved_runs():
    assert hc.achieved_runs("#1 INITED cov: 1 ft: 1\n#2000 DONE\n") == 2000


def test_classify_run_kinds():
    assert hc.classify_run(0, "INFO: all fine") is None
    assert hc.classify_run(71, "ERROR: libFuzzer: out-of-memory") == "oom"
    assert hc.classify_run(70, "ERROR: libFuzzer: timeout") == "timeout"
    assert hc.classify_run(0, "x.c:3:5: runtime error: signed integer overflow") == "ubsan"
    assert hc.classify_run(1, "ERROR: AddressSanitizer: heap-buffer-overflow") == "asan-crash"
    assert hc.classify_run(-124, "AIFUZZ-TIMEOUT: exceeded") == "wall-timeout"


ASAN_OUT = """==123==ERROR: AddressSanitizer: stack-buffer-overflow on address 0x7ffe
WRITE of size 18
    #0 0x55d1 in process_special fuzz_target.c:42
    #1 0x55d2 in process_chunk fuzz_target.c:60
    #2 0x55d3 in LLVMFuzzerTestOneInput fuzz_target.c:88
"""


def test_classify_crash_output_asan():
    cls, frames = hc.classify_crash_output(ASAN_OUT)
    assert cls == "asan-stack-buffer-overflow"
    assert len(frames) == 3
    assert "process_special" in frames[0]


def test_classify_crash_output_ubsan():
    out = "x.c:9:5: runtime error: signed integer overflow\nSUMMARY: UndefinedBehaviorSanitizer: signed-integer-overflow at x.c:9\n"
    cls, frames = hc.classify_crash_output(out)
    assert cls == "ubsan"
    assert frames[0].startswith("signed-integer-overflow")


def test_stack_hash_stable():
    a = hc.stack_hash("asan-x", ["f1", "f2", "f3", "f4"])
    b = hc.stack_hash("asan-x", ["f1", "f2", "f3"])
    c = hc.stack_hash("asan-y", ["f1", "f2", "f3"])
    assert a == b
    assert a != c


def test_strip_c_comments():
    src = "int x; // exit( in comment\n/* block with rand() */ int y;\n"
    stripped = hc.strip_c_comments(src)
    assert "exit(" not in stripped
    assert "rand()" not in stripped
    assert stripped.count("\n") == src.count("\n")
    assert "int x;" in stripped
    assert "int y;" in stripped


def test_strip_c_comments_blanks_string_contents():
    src = 'const char *s = "never call exit( or system( here";\n'
    stripped = hc.strip_c_comments(src)
    assert "exit(" not in stripped
    assert "system(" not in stripped
    assert stripped.count('"') == 2
    assert "const char *s =" in stripped


def test_strip_c_comments_line_continuation():
    src = "// comment continues \\\nexit(1); still a comment\nint x;\n"
    stripped = hc.strip_c_comments(src)
    assert "exit" not in stripped
    assert "int x;" in stripped


def test_manifest_expected_crash_requires_address():
    m = dict(MINIMAL)
    m["sanitizers"] = ["undefined"]
    m["fuzz"] = {"expected_crash": True}
    errs = hc.validate_manifest(m)
    assert any("address" in e for e in errs)


def test_manifest_expected_crash_with_address_ok():
    m = dict(MINIMAL)
    m["fuzz"] = {"expected_crash": True}
    assert hc.validate_manifest(m) == []


def test_classify_crash_output_wall_timeout():
    cls, frames = hc.classify_crash_output("AIFUZZ-TIMEOUT: exceeded wall guard\n")
    assert cls == "wall-timeout"


def test_lint_catches_exit_not_comment(tmp_path):
    src = tmp_path / "fuzz_target.c"
    src.write_text("extern int LLVMFuzzerTestOneInput;\nint f(void){ return 0; }\nint LLVMFuzzerTestOneInput(const unsigned char*d,unsigned long s){ if(d) exit(1); /* exit( ok in comment */ return f(); }\n", encoding="utf-8")
    manifest = {"name": "t", "sources": ["fuzz_target.c"]}
    findings = hc.lint_target(tmp_path, manifest)
    exits = [f for f in findings if "exit()" in f["message"]]
    assert len(exits) == 1
    lines = [f["line"] for f in exits]
    assert lines == [3]


def test_lint_catches_longjmp_and_exit_underscore(tmp_path):
    src = tmp_path / "fuzz_target.c"
    src.write_text("int LLVMFuzzerTestOneInput(const unsigned char*d,unsigned long s){ _exit(0); longjmp(0,0); return 0; }\n", encoding="utf-8")
    manifest = {"name": "t", "sources": ["fuzz_target.c"]}
    findings = hc.lint_target(tmp_path, manifest)
    msgs = " ".join(f["message"] for f in findings)
    assert "_exit()" in msgs
    assert "longjmp" in msgs


PY_MINIMAL = {
    "name": "pyt", "description": "d", "language": "python",
    "sources": ["fuzz_target.py"], "engines": ["libfuzzer"],
    "sanitizers": ["python"],
}


def test_manifest_python_valid():
    assert hc.validate_manifest(dict(PY_MINIMAL)) == []


def test_manifest_python_rejects_c_only_options():
    m = dict(PY_MINIMAL, sanitizers=["address"])
    assert any("sanitizers: [python]" in e for e in hc.validate_manifest(m))
    m = dict(PY_MINIMAL, engines=["aflplusplus"])
    assert any("libfuzzer engine" in e for e in hc.validate_manifest(m))
    m = dict(PY_MINIMAL, build={"cflags": ["-O2"], "ldflags": []})
    assert any("must not set build.cflags" in e for e in hc.validate_manifest(m))
    m = dict(PY_MINIMAL, fuzz={"target_functions": ["f"]})
    assert any("not supported for python" in e for e in hc.validate_manifest(m))
    m = dict(PY_MINIMAL, sources=["fuzz_target.c"])
    assert any(".py source" in e for e in hc.validate_manifest(m))
    m = dict(PY_MINIMAL, fuzz={"expected_crash": True})
    assert hc.validate_manifest(m) == []


def test_manifest_c_rejects_python_sanitizer():
    m = dict(MINIMAL, sanitizers=["python"])
    assert any("only valid for language: python" in e for e in hc.validate_manifest(m))


def test_lint_python_target_rules_and_comments(tmp_path):
    src = tmp_path / "fuzz_target.py"
    src.write_text(
        '"""docstring with sys.exit( and time.time( """\n'
        "import atheris\n"
        "def TestOneInput(data):\n"
        "    # sys.exit( in comment\n"
        "    if data == b'x': sys.exit(1)\n"
        "    return\n"
        "atheris.Setup([], TestOneInput)\n"
        "atheris.Fuzz()\n", encoding="utf-8")
    findings = hc.lint_python_target(tmp_path, {"sources": ["fuzz_target.py"]})
    msgs = [f["message"] for f in findings]
    assert any("sys.exit()" in m for m in msgs)
    assert not any("docstring" in m for m in msgs)
    assert len([f for f in findings if "sys.exit" in f["message"]]) == 1
    assert not any("missing atheris" in m for m in msgs)
    bad = tmp_path / "bad.py"
    bad.write_text("import time\ndef f(d):\n    time.time()\n", encoding="utf-8")
    msgs = [f["message"] for f in hc.lint_python_target(tmp_path, {"sources": ["bad.py"]})]
    assert any("time.time()" in m for m in msgs)
    assert any("missing atheris.Setup" in m for m in msgs)
    assert any("missing atheris.Fuzz" in m for m in msgs)


def test_lint_python_resolves_aliases_and_from_imports(tmp_path):
    aliased = tmp_path / "aliased.py"
    aliased.write_text(
        "from sys import exit as e\nimport os as o\nimport time as t\n"
        "import random as r\nimport subprocess as sp\nimport socket as sk\n"
        "import atheris\n"
        "def TestOneInput(data):\n"
        "    if data:\n"
        "        e(0); o._exit(0); t.time(); r.random(); sp.run([]); sk.socket()\n"
        "atheris.Setup([], TestOneInput)\natheris.Fuzz()\n", encoding="utf-8")
    msgs = [f["message"] for f in hc.lint_python_target(tmp_path, {"sources": ["aliased.py"]})]
    for needle in ("sys.exit()", "os._exit()", "time.time()", "random.", "subprocess", "network I/O"):
        assert any(needle in m for m in msgs), (needle, msgs)
    from_import = tmp_path / "from_import.py"
    from_import.write_text(
        "from atheris import Setup, Fuzz\n"
        "def TestOneInput(data):\n    return None\n"
        "Setup([], TestOneInput)\nFuzz()\n", encoding="utf-8")
    msgs2 = [f["message"] for f in hc.lint_python_target(tmp_path, {"sources": ["from_import.py"]})]
    assert not any("missing atheris" in m for m in msgs2), msgs2


def test_manifest_rejects_source_path_traversal():
    m = dict(MINIMAL)
    m["sources"] = ["../evil.c"]
    assert any("relative paths" in e for e in hc.validate_manifest(m))
    m = dict(PY_MINIMAL)
    m["fuzz"] = {"dict": "../evil.txt"}
    assert any("relative path" in e for e in hc.validate_manifest(m))
    m = dict(MINIMAL)
    m["fuzz"] = {"require_input_derived": True}
    assert any("require_input_derived requires" in e for e in hc.validate_manifest(m))


def _semantic_gate_target(tmp_path):
    td = tmp_path / "gate_target"
    td.mkdir()
    (td / "fuzz_target.c").write_text(
        "int target_fn(const unsigned char *d, unsigned long n) { return d ? (int)n : 0; }\n"
        "int LLVMFuzzerTestOneInput(const unsigned char *d, unsigned long n) {\n"
        "  return target_fn(d, n);\n}\n", encoding="utf-8")
    (td / "manifest.yaml").write_text(
        "name: gate_target\n"
        "description: gate fixture\n"
        "language: c\n"
        "sources: [fuzz_target.c]\n"
        "fuzz:\n"
        "  max_len: 64\n"
        "  timeout_sec: 3\n"
        "  target_functions: [target_fn]\n"
        "  require_checked_returns: [target_fn]\n"
        "  require_input_derived: true\n"
        "engines: [libfuzzer]\n"
        "sanitizers: [address]\n", encoding="utf-8")
    return td, hc.load_manifest(td)


def _gate_opts(workdir):
    from types import SimpleNamespace
    return SimpleNamespace(workdir=str(workdir), engines=None, sanitizers=None,
                           smoke_runs=1, smoke_box=1, crash_timeout=1,
                           skip_crash_hunt=True, skip_stability=True, allow_skip=False)


def test_semantic_gate_fails_closed_when_coverage_skipped(tmp_path, monkeypatch):
    td, manifest = _semantic_gate_target(tmp_path)
    from aifuzz import semantic as sem_mod
    monkeypatch.setattr(hc, "coverage_measure",
                        lambda *a, **k: {"skipped": "no profile written"})
    monkeypatch.setattr(sem_mod, "analyze_harness_usage", lambda *a, **k: {
        "available": True, "issues": [], "warnings": [], "functions": {}})
    out = hc.validate_target(td, manifest, _gate_opts(tmp_path / "w1"), {})
    assert out["status"] == "fail"
    assert out["coverage"]["gate"]["ok"] is False
    assert any("coverage skipped" in r for r in out["coverage"]["gate"]["reasons"])


def test_semantic_gate_fails_closed_when_ast_unavailable(tmp_path, monkeypatch):
    td, manifest = _semantic_gate_target(tmp_path)
    from aifuzz import semantic as sem_mod
    monkeypatch.setattr(hc, "coverage_measure",
                        lambda *a, **k: {"gate": {"ok": True, "reasons": []},
                                         "all_functions": {"reached": 1, "total": 1}})
    monkeypatch.setattr(sem_mod, "analyze_harness_usage", lambda *a, **k: {
        "available": False, "issues": [], "warnings": ["clang missing"]})
    out = hc.validate_target(td, manifest, _gate_opts(tmp_path / "w2"), {})
    assert out["status"] == "fail"
    assert out["coverage"]["gate"]["ok"] is False
    assert any("semantic audit unavailable" in r for r in out["coverage"]["gate"]["reasons"])


def test_classify_python_exception_and_frames():
    out = (
        " === Uncaught Python exception: ===\n"
        "ValueError: boom\n"
        "Traceback (most recent call last):\n"
        '  File "/content/x/fuzz_target.py", line 10, in TestOneInput\n'
        '  File "/content/x/fuzz_target.py", line 4, in helper\n'
        "ValueError: boom\n"
        "==1== ERROR: libFuzzer: fuzz target exited\n"
        "SUMMARY: libFuzzer: fuzz target exited\n"
    )
    cls, frames = hc.classify_crash_output(out)
    assert cls == "python-exception"
    assert frames[0].startswith("helper /content/x/fuzz_target.py:4")
    assert frames[1].startswith("TestOneInput /content/x/fuzz_target.py:10")
    assert hc.classify_run(77, out) == "python-exception"
    assert hc.achieved_runs("stat::number_of_executed_units: 406\n") == 406
    assert hc.crash_tolerated("python-exception", True) is True
    assert hc.crash_tolerated("python-exception", False) is False


def _target_dir(tmp_path):
    d = tmp_path / "t"
    d.mkdir(exist_ok=True)
    return d


def test_load_manifest_missing_seeds_dir(tmp_path):
    d = _target_dir(tmp_path)
    (d / "manifest.yaml").write_text(
        "name: t\ndescription: d\nlanguage: c\nsources: [fuzz_target.c]\n"
        "engines: [libfuzzer]\nsanitizers: [address]\n"
        "fuzz:\n  seeds: nonexistent_seeds\n",
        encoding="utf-8")
    (d / "fuzz_target.c").write_text(
        "int LLVMFuzzerTestOneInput(const unsigned char*d,unsigned long s){return 0;}\n",
        encoding="utf-8")
    with pytest.raises(hc.ManifestError) as exc:
        hc.load_manifest(d)
    assert "seeds dir missing" in str(exc.value)


def test_load_manifest_rejects_unknown_yaml(tmp_path):
    d = _target_dir(tmp_path)
    (d / "manifest.yaml").write_text(
        "name: t\ndescription: d\nlanguage: c\nsources: [fuzz_target.c]\n"
        "engines: [libfuzzer]\nsanitizers: [address]\nfuzz:\n  expected_crashh: true\n",
        encoding="utf-8")
    (d / "fuzz_target.c").write_text(
        "int LLVMFuzzerTestOneInput(const unsigned char*d,unsigned long s){return 0;}\n",
        encoding="utf-8")
    with pytest.raises(hc.ManifestError) as exc:
        hc.load_manifest(d)
    assert "expected_crashh" in str(exc.value)


def test_load_manifest_missing_dict_file(tmp_path):
    d = _target_dir(tmp_path)
    (d / "manifest.yaml").write_text(
        "name: t\ndescription: d\nlanguage: c\nsources: [fuzz_target.c]\n"
        "engines: [libfuzzer]\nsanitizers: [address]\n"
        "fuzz:\n  dict: nope.txt\n",
        encoding="utf-8")
    (d / "fuzz_target.c").write_text(
        "int LLVMFuzzerTestOneInput(const unsigned char*d,unsigned long s){return 0;}\n",
        encoding="utf-8")
    with pytest.raises(hc.ManifestError) as exc:
        hc.load_manifest(d)
    assert "dictionary file missing" in str(exc.value)


def test_load_manifest_rejects_name_dir_mismatch(tmp_path):
    d = tmp_path / "somedir"
    d.mkdir()
    (d / "manifest.yaml").write_text(
        "name: othername\ndescription: d\nlanguage: c\nsources: [fuzz_target.c]\n"
        "engines: [libfuzzer]\nsanitizers: [address]\n",
        encoding="utf-8")
    (d / "fuzz_target.c").write_text(
        "int LLVMFuzzerTestOneInput(const unsigned char*d,unsigned long s){return 0;}\n",
        encoding="utf-8")
    with pytest.raises(hc.ManifestError) as exc:
        hc.load_manifest(d)
    assert "directory name" in str(exc.value)


def test_validate_manifest_unhashable_engine_is_error_not_crash():
    m = dict(MINIMAL)
    m["engines"] = [["libfuzzer"]]
    errs = hc.validate_manifest(m)
    assert any("unknown engine" in e for e in errs)
    m = dict(MINIMAL)
    m["sanitizers"] = [{"address": True}]
    errs = hc.validate_manifest(m)
    assert any("unknown sanitizer" in e for e in errs)
