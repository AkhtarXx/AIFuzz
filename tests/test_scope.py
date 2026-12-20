import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from aifuzz import scope as sc  # noqa: E402
from aifuzz import validator as hc  # noqa: E402


MIN_MANIFEST = {
    "name": "t", "description": "d", "language": "c", "sources": ["fuzz_target.c"],
    "engines": ["libfuzzer"], "sanitizers": ["address"], "fuzz": {}, "build": {},
}


def _scope(**kw):
    base = {
        "schema": sc.SCOPE_SCHEMA, "target": "t",
        "in_scope": [{"pattern": "png*.c", "reason": "core", "priority": "high"}],
        "out_of_scope": [
            {"pattern": "contrib/*", "reason": "contrib"},
            {"pattern": "*/arm/*", "reason": "arm simd"},
            {"function_pattern": "png_set_*", "reason": "setter"},
        ],
        "entry_points": [{"function": "LLVMFuzzerTestOneInput"}],
        "oracles": [{"kind": "sanitizer", "name": "address"}],
        "known_bugs": [],
        "focus": {}, "limits": {},
    }
    base.update(kw)
    return base


def test_validate_scope_ok():
    assert sc.validate_scope(_scope(), MIN_MANIFEST) == []


def test_validate_scope_unknown_key():
    s = _scope()
    s["bogus"] = 1
    assert any("unknown scope key" in e for e in sc.validate_scope(s, MIN_MANIFEST))


def test_validate_scope_rule_needs_reason_and_matcher():
    s = _scope(in_scope=[{"pattern": "png*.c"}])
    errs = sc.validate_scope(s, MIN_MANIFEST)
    assert any("reason is required" in e for e in errs)
    s = _scope(in_scope=[{"reason": "x"}])
    errs = sc.validate_scope(s, MIN_MANIFEST)
    assert any("needs pattern and/or function_pattern" in e for e in errs)


def test_validate_scope_bad_priority_and_target():
    s = _scope(in_scope=[{"pattern": "a.c", "reason": "x", "priority": "urgent"}])
    s["target"] = "other"
    errs = sc.validate_scope(s, MIN_MANIFEST)
    assert any("priority" in e for e in errs)
    assert any("must equal manifest name" in e for e in errs)


def test_path_matches_variants():
    assert sc.path_matches("png*.c", "pngrutil.c")
    assert sc.path_matches("png*.c", "/build/libpng/pngread.c")
    assert sc.path_matches("contrib/*", "/build/libpng/contrib/tools/pngfix.c")
    assert sc.path_matches("*/arm/*", "/build/libpng/arm/filter_neon.c")
    assert sc.path_matches("*/arm/*", "arm/filter_neon.c")
    assert not sc.path_matches("png*.c", "zlib.c")
    assert not sc.path_matches("*/arm/*", "/build/libpng/pngread.c")


def test_classify_out_of_scope_wins():
    s = _scope()
    c = sc.classify_function("png_set_foo", "pngset.c", s, MIN_MANIFEST)
    assert c["in_scope"] is False and c["reason"] == "setter"
    c = sc.classify_function("png_read_row", "pngread.c", s, MIN_MANIFEST)
    assert c["in_scope"] is True and c["priority"] == "high"
    c = sc.classify_function("png_arm_thing", "/src/arm/filter_neon.c", s, MIN_MANIFEST)
    assert c["in_scope"] is False and c["reason"] == "arm simd"


def test_classify_fail_closed_and_manifest_source():
    s = _scope()
    c = sc.classify_function("mystery", "other.c", s, MIN_MANIFEST)
    assert c["in_scope"] is False and c["explicit"] is False
    assert "fail-closed" in c["reason"]
    # explicit scope.yaml: manifest source not listed in in_scope is harness glue,
    # so a crash rooted there is a harness bug (out of scope for target findings)
    c = sc.classify_function("LLVMFuzzerTestOneInput", "fuzz_target.c", s, MIN_MANIFEST)
    assert c["in_scope"] is False and "harness/entry source" in c["reason"]


def test_default_scope_is_fail_closed():
    s = sc.default_scope(MIN_MANIFEST)
    assert s["default_scope"] is True and s["in_scope"] == []
    c = sc.classify_function("LLVMFuzzerTestOneInput", "fuzz_target.c", s, MIN_MANIFEST)
    assert c["in_scope"] is False and "harness/entry source" in c["reason"]
    assert not sc.classify_function("parse", "parser.c", s, MIN_MANIFEST)["in_scope"]


def test_scope_normpath_collapses_traversal():
    assert sc._norm_path("src/../src/secret.c") == "src/secret.c"
    assert sc._norm_path("./a/./b/../c.c") == "a/c.c"
    s = _scope(in_scope=[{"pattern": "secret.c", "reason": "core", "priority": "high"}],
               out_of_scope=[{"pattern": "src/secret.c", "reason": "excluded dir"}])
    c = sc.classify_function("f", "C:/repo/src/../secret.c", s, MIN_MANIFEST)
    assert c["in_scope"] is True  # canonical path is repo/secret.c, not src/secret.c
    c = sc.classify_function("f", "C:/repo/src/secret.c", s, MIN_MANIFEST)
    assert c["in_scope"] is False and c["reason"] == "excluded dir"


def test_scope_runtime_frames_are_skipped_not_rejected():
    s = _scope()
    res = sc.check_frames_scope(
        ["__interceptor_memcpy sanitizer_common_interceptors.inc:10",
         "__asan_memcpy /src/compiler-rt/asan_rtl.cpp:1",
         "png_read_row pngread.c:42"], s, MIN_MANIFEST)
    assert res["ok"] is True and res["verdict"] == "in_scope"
    assert res["top_frame"]["function"] == "png_read_row"
    roles = [f.get("role") for f in res["frames"]]
    assert roles[0] == "runtime" and roles[1] == "runtime"
    only_runtime = sc.check_frames_scope(["__asan_memcpy /src/asan_rtl.cpp:1"], s, MIN_MANIFEST)
    assert only_runtime["ok"] is False and only_runtime["verdict"] == "unknown"


def test_validate_scope_rejects_non_string_entry_point():
    s = _scope(entry_points=[{"function": 123}])
    errs = sc.validate_scope(s, MIN_MANIFEST)
    assert any("entry_points[0].function" in e for e in errs)
    s = _scope(known_bugs=[{"stack_hash": 123}])
    assert any("known_bugs[0].stack_hash" in e for e in sc.validate_scope(s, MIN_MANIFEST))


def test_scope_fingerprint_changes_with_corpus_and_sources(tmp_path):
    td = tmp_path / "t"
    td.mkdir()
    (td / "manifest.yaml").write_text("name: t\n", encoding="utf-8")
    (td / "fuzz_target.c").write_text("int x;\n", encoding="utf-8")
    scope = _scope()
    c1 = tmp_path / "c1"
    c2 = tmp_path / "c2"
    c1.mkdir(); c2.mkdir()
    (c1 / "a").write_bytes(b"A")
    (c2 / "a").write_bytes(b"A")
    (c2 / "b").write_bytes(b"B")
    f1 = sc._scope_fingerprint(td, MIN_MANIFEST, scope, corpus_dir=c1)
    f2 = sc._scope_fingerprint(td, MIN_MANIFEST, scope, corpus_dir=c2)
    f3 = sc._scope_fingerprint(td, MIN_MANIFEST, scope, corpus_dir=c1)
    assert f1 == f3 and f1 != f2
    (td / "fuzz_target.c").write_text("int y;\n", encoding="utf-8")
    assert sc._scope_fingerprint(td, MIN_MANIFEST, scope, corpus_dir=c1) != f1


def test_scope_fingerprint_hashes_corpus_content_and_nested_files(tmp_path):
    import os
    td = tmp_path / "t"
    td.mkdir()
    (td / "manifest.yaml").write_text("name: t\n", encoding="utf-8")
    (td / "fuzz_target.c").write_text("int x;\n", encoding="utf-8")
    scope = _scope()
    c = tmp_path / "corpus"
    (c / "nested").mkdir(parents=True)
    f = c / "nested" / "seed"
    f.write_bytes(b"AAAA")
    st = f.stat()
    fp1 = sc._scope_fingerprint(td, MIN_MANIFEST, scope, corpus_dir=c)
    # Same size and mtime, different content: fingerprint must still change.
    f.write_bytes(b"BBBB")
    os.utime(f, ns=(st.st_atime_ns, st.st_mtime_ns))
    fp2 = sc._scope_fingerprint(td, MIN_MANIFEST, scope, corpus_dir=c)
    assert fp1 != fp2
    (c / "nested" / "seed2").write_bytes(b"CCCC")
    fp3 = sc._scope_fingerprint(td, MIN_MANIFEST, scope, corpus_dir=c)
    assert fp2 != fp3


def test_build_scope_map_ranks_look_here_and_aggregates_do_not_look():
    s = _scope()
    funcs = [
        {"name": "png_read_row", "file": "pngread.c", "count": 0, "regions": 12},
        {"name": "png_set_option", "file": "pngset.c", "count": 0, "regions": 5},
        {"name": "png_do_expand_palette", "file": "pngrtran.c", "count": 0, "regions": 20},
        {"name": "png_init_io", "file": "png.c", "count": 3, "regions": 4},
        {"name": "png_arm_neon_filter", "file": "/x/arm/filter_neon.c", "count": 2, "regions": 10},
        {"name": "totally_unlisted", "file": "misc.c", "count": 0, "regions": 2},
    ]
    smap = sc.build_scope_map(MIN_MANIFEST, s, funcs, coverage_source="test")
    assert smap["summary"]["functions_total"] == 6
    assert smap["summary"]["in_scope_functions"] == 3
    assert smap["summary"]["in_scope_reached"] == 1
    assert smap["summary"]["in_scope_unreached"] == 2
    names = [e["name"] for e in smap["look_here"]]
    assert set(names) == {"png_read_row", "png_do_expand_palette"}
    assert "png_init_io" not in names  # reached -> already_covered
    # out-of-scope setters and arm excluded, plus default fail-closed group
    reasons = {g["reason"]: g for g in smap["do_not_look"]}
    assert reasons["setter"]["function_count"] == 1
    assert reasons["arm simd"]["function_count"] == 1 and reasons["arm simd"]["reached_count"] == 1
    assert reasons["not listed in scope (fail-closed)"]["function_count"] == 1
    assert smap["already_covered"][0]["name"] == "png_init_io"


def test_check_frames_scope_in_out_and_unknown():
    s = _scope()
    ok = sc.check_frames_scope(["png_read_row pngread.c:42", "LLVMFuzzerTestOneInput fuzz_target.c:9"],
                               s, MIN_MANIFEST)
    assert ok["ok"] is True and ok["verdict"] == "in_scope"
    bad = sc.check_frames_scope(["png_set_option pngset.c:10"], s, MIN_MANIFEST)
    assert bad["ok"] is False and bad["verdict"] == "out_of_scope"
    bad2 = sc.check_frames_scope(["png_arm_neon /x/arm/filter_neon.c:3"], s, MIN_MANIFEST)
    assert bad2["ok"] is False and "arm simd" in bad2["reason"]
    ubsan = sc.check_frames_scope(["signed-integer-overflow at pngread.c:9"], s, MIN_MANIFEST)
    assert ubsan["ok"] is True  # file-based in_scope rule (png*.c)
    harness = sc.check_frames_scope(["LLVMFuzzerTestOneInput fuzz_target.c:9"], s, MIN_MANIFEST)
    assert harness["ok"] is False and "harness/entry source" in harness["reason"]
    unknown = sc.check_frames_scope(["garbage without location"], s, MIN_MANIFEST)
    assert unknown["ok"] is False and unknown["verdict"] == "unknown"


def test_render_scope_text_and_prompt():
    s = _scope()
    funcs = [{"name": "png_read_row", "file": "pngread.c", "count": 0, "regions": 12},
             {"name": "png_set_option", "file": "pngset.c", "count": 0, "regions": 5}]
    smap = sc.build_scope_map(MIN_MANIFEST, s, funcs, coverage_source="test")
    text = sc.render_scope_text(smap)
    assert "WHERE TO LOOK" in text and "WHERE NOT TO LOOK" in text
    assert "png_read_row" in text and "png_set_option" in text
    prompt = sc.render_scope_prompt(smap)
    assert "SCOPE MAP for target t" in prompt
    assert "WHERE NOT TO LOOK" in prompt
    assert "reproducible crash artifact" in prompt


def test_repo_scope_yaml_files_are_valid():
    targets = [ROOT / "targets" / "libpng_decode", ROOT / "harness" / "examples" / "kv_config",
               ROOT / "harness" / "examples" / "chunked_format",
               ROOT / "harness" / "examples" / "semver",
               ROOT / "harness" / "examples" / "structure_demo",
               ROOT / "harness" / "examples" / "semantic_oracle",
               ROOT / "harness" / "examples" / "python_semantic"]
    for td in targets:
        manifest = hc.load_manifest(td)
        scope = sc.load_scope(td, manifest)
        assert scope["default_scope"] is False
        assert scope["in_scope"] and scope["out_of_scope"]
    # libpng scope semantics
    td = ROOT / "targets" / "libpng_decode"
    manifest = hc.load_manifest(td)
    scope = sc.load_scope(td, manifest)
    assert sc.classify_function("png_read_row", "pngread.c", scope, manifest)["in_scope"]
    assert not sc.classify_function("png_set_foo", "pngset.c", scope, manifest)["in_scope"]
    assert not sc.classify_function("png_arm_x", "/src/arm/filter_neon.c", scope, manifest)["in_scope"]
