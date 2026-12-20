import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from aifuzz import agent as ag  # noqa: E402
from aifuzz import scope as sc  # noqa: E402
from aifuzz import validator as hc  # noqa: E402


def test_strip_code_fences():
    assert ag.strip_code_fences("```c\nint x;\n```").strip() == "int x;"
    assert ag.strip_code_fences("```\nint y;\n```\n").strip() == "int y;"
    assert ag.strip_code_fences("int z;\n").strip() == "int z;"


def test_build_prompt_includes_scope_guidance_and_failures():
    spec = {"name": "demo", "description": "d", "language": "c",
            "harness_hint": "parse TLV", "fuzz": {"expected_crash": True}}
    prompt = ag.build_prompt(spec, "smoke failed: issue=exit-code-1", "SCOPE MAP for target demo")
    assert "SCOPE MAP for target demo" in prompt
    assert "PREVIOUS ATTEMPT FAILED" in prompt
    assert "smoke failed" in prompt
    assert "fz_range" in prompt and "fz_rest" in prompt
    assert "planted, ASan-detectable memory bug" in prompt


def test_write_manifest_and_scope_roundtrip(tmp_path):
    spec = {
        "name": "demo_agent", "description": "demo", "language": "c",
        "fuzz": {"max_len": 128, "expected_crash": False, "custom_mutator": False},
        "engines": ["libfuzzer"], "sanitizers": ["address"],
        "scope": {
            "in_scope": [{"pattern": "fuzz_target.c", "reason": "harness parser", "priority": "high"}],
            "out_of_scope": [{"pattern": "seeds/*", "reason": "data"}],
        },
    }
    td = tmp_path / "demo_agent"
    td.mkdir()
    (td / "fuzz_target.c").write_text(
        "int LLVMFuzzerTestOneInput(const unsigned char*d,unsigned long s){return 0;}\n",
        encoding="utf-8")
    ag.write_manifest(spec, td)
    manifest = hc.load_manifest(td)
    assert manifest["name"] == "demo_agent"
    assert manifest["fuzz"]["max_len"] == 128
    scope = sc.load_scope(td, manifest)
    assert scope["default_scope"] is False
    assert sc.classify_function("f", "fuzz_target.c", scope, manifest)["in_scope"]
    assert not sc.classify_function("f", "seeds/x", scope, manifest)["in_scope"]


def test_write_manifest_writes_default_scope_when_spec_has_none(tmp_path):
    spec = {"name": "demo2", "description": "demo", "language": "c",
            "fuzz": {"expected_crash": True}, "engines": ["libfuzzer"],
            "sanitizers": ["address"]}
    td = tmp_path / "demo2"
    td.mkdir()
    (td / "fuzz_target.c").write_text(
        "int LLVMFuzzerTestOneInput(const unsigned char*d,unsigned long s){return 0;}\n",
        encoding="utf-8")
    ag.write_manifest(spec, td)
    manifest = hc.load_manifest(td)
    scope = sc.load_scope(td, manifest)
    assert scope["default_scope"] is False
    assert sc.classify_function("f", "fuzz_target.c", scope, manifest)["in_scope"]


def test_find_target_dir_rejects_traversal():
    from aifuzz.common import find_target_dir
    assert find_target_dir("../targets/libpng_decode") is None
    assert find_target_dir("a/b") is None
    assert find_target_dir("..") is None
    assert find_target_dir("") is None
    assert find_target_dir("kv_config") is not None
