import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from aifuzz import verify as vf  # noqa: E402


def test_claim_validate_minimal_crash():
    assert vf.validate_claim({"target": "kv_config", "artifact": "crash.bin"}) == []


def test_claim_validate_unknown_key_and_bad_types():
    errs = vf.validate_claim({"target": "kv_config", "artifact": "c", "bogus": 1})
    assert any("unknown claim key" in e for e in errs)
    errs = vf.validate_claim({"target": "kv_config", "artifact": "c", "claimed_frames": "top"})
    assert any("claimed_frames" in e for e in errs)
    errs = vf.validate_claim({"target": "kv_config"})
    assert any("artifact" in e for e in errs)
    errs = vf.validate_claim({"target": "kv_config", "artifact": "c", "type": "magic"})
    assert any("claim.type" in e for e in errs)


def test_claim_validate_coverage():
    claim = {"type": "coverage", "target": "libpng_decode",
             "baseline_corpus": "a", "candidate_corpus": "b",
             "claimed_reached": 140, "claimed_pct": 27.4, "claimed_delta": 12,
             "claimed_functions": ["png_read_row"]}
    assert vf.validate_claim(claim) == []
    bad = dict(claim)
    bad["claimed_reached"] = "many"
    assert any("claimed_reached" in e for e in vf.validate_claim(bad))
    bad2 = {"type": "coverage", "target": "x"}
    errs = vf.validate_claim(bad2)
    assert any("baseline_corpus" in e for e in errs)


def test_norm_class():
    assert vf._norm_class("asan-heap-buffer-overflow") == "heap-buffer-overflow"
    assert vf._norm_class("AddressSanitizer: heap-buffer-overflow") == "heap-buffer-overflow"
    assert vf._norm_class("heap buffer overflow") == "heap-buffer-overflow"
    assert vf._norm_class("ubsan") == "ubsan"
    assert vf._norm_class("asan-heap-use-after-free") == "heap-use-after-free"


def _obs():
    return {"class": "asan-heap-buffer-overflow", "stack_hash": "abc123",
            "frames": ["fill_buffer fuzz_target.c:42", "apply_setting fuzz_target.c:65"]}


def test_claim_matches_ok_and_mismatches():
    claim = {"claimed_class": "heap-buffer-overflow", "claimed_stack_hash": "abc123",
             "claimed_frames": ["fill_buffer fuzz_target.c:42"]}
    checks, reasons = vf._claim_matches(claim, _obs(), _obs()["frames"])
    assert reasons == [] and all(c["ok"] for c in checks)
    _, reasons = vf._claim_matches({"claimed_class": "stack-buffer-overflow"}, _obs(), [])
    assert any("class" in r for r in reasons)
    _, reasons = vf._claim_matches({"claimed_stack_hash": "deadbeef"}, _obs(), [])
    assert any("stack hash" in r for r in reasons)
    _, reasons = vf._claim_matches({"claimed_frames": ["other_func fuzz_target.c:1"]}, _obs(), [])
    assert any("frames" in r for r in reasons)
    # strict frame sequence: lower fabricated frame / wrong line must fail
    _, reasons = vf._claim_matches({"claimed_frames": ["fill_buffer fuzz_target.c:42",
                                                       "fabricated fuzz_target.c:99"]}, _obs(), [])
    assert any("frame 1" in r for r in reasons)
    _, reasons = vf._claim_matches({"claimed_frames": ["fill_buffer fuzz_target.c:99"]}, _obs(), [])
    assert any("frame 0 line" in r for r in reasons)
    _, reasons = vf._claim_matches({"claimed_frames": ["fill_buffer fuzz_target.c:42",
                                                       "apply_setting fuzz_target.c:65",
                                                       "one_more fuzz_target.c:1"]}, _obs(), [])
    assert any("frame(s)" in r or "frame 2" in r for r in reasons)


def test_claim_matches_ignores_runtime_frames_with_path_differences():
    claim_frames = [
        "fill_buffer fuzz_target.c:42",
        "apply_setting fuzz_target.c:65",
        "fuzzer::Fuzzer::ExecuteCallback(unsigned char const*, unsigned long) (/tmp/a/fuzz_target+0x4cca4) (BuildId: aaa)",
    ]
    obs_frames = [
        "fill_buffer fuzz_target.c:42",
        "apply_setting fuzz_target.c:65",
        "fuzzer::Fuzzer::ExecuteCallback(unsigned char const*, unsigned long) (/tmp/b/fuzz_target+0x4cca4) (BuildId: bbb)",
    ]
    _, reasons = vf._claim_matches({"claimed_frames": claim_frames}, _obs(), obs_frames)
    assert reasons == []


def test_claim_validate_rejects_empty_frames_and_bad_fields():
    errs = vf.validate_claim({"target": "kv_config", "artifact": "c", "claimed_frames": [""]})
    assert any("claimed_frames" in e for e in errs)
    errs = vf.validate_claim({"target": "kv_config", "artifact": "c", "claimed_frames": []})
    assert any("claimed_frames" in e for e in errs)
    errs = vf.validate_claim({"target": "kv_config", "artifact": "c", "artifact_sha256": "xyz"})
    assert any("artifact_sha256" in e for e in errs)
    errs = vf.validate_claim({"target": "kv_config", "artifact": "c", "sanitizer": "memory"})
    assert any("sanitizer" in e for e in errs)
    errs = vf.validate_claim({"target": "../kv_config", "artifact": "c"})
    assert any("plain target name" in e for e in errs)
    errs = vf.validate_claim({"target": "kv_config", "artifact": "c", "notes": 5})
    assert any("notes" in e for e in errs)


def test_patch_target_files_parses_unified_diff_headers():
    txt = ("--- a/fuzz_target.c\n+++ b/fuzz_target.c\n@@ -1 +1 @@\n-x\n+y\n"
           "--- a/other.c\n+++ b/other.c\n")
    assert vf._patch_target_files(txt) == ["fuzz_target.c", "other.c"]
    assert vf._patch_target_files("no headers here") == []
    assert vf._patch_target_files("+++ b/a.c\n+++ b/a.c\n") == ["a.c"]


def test_patch_paths_checks_both_sides_and_forbidden_forms():
    trick = "--- a/fuzz_target.c\n+++ b/pngread.c\n@@ -1 +1 @@\n-x\n+y\n"
    p = vf._patch_paths(trick)
    assert p["old"] == ["fuzz_target.c"] and p["new"] == ["pngread.c"]
    assert set(p["files"]) == {"fuzz_target.c", "pngread.c"}
    assert p["forbidden"] == []
    d = vf._patch_paths("--- a/fuzz_target.c\n+++ /dev/null\n@@ -1 +0,0 @@\n-x\n")
    assert d["devnull"] is True and any("/dev/null" in r for r in d["forbidden"])
    r = vf._patch_paths("diff --git a/a.c b/b.c\nrename from a.c\nrename to b.c\n")
    assert any("rename" in x for x in r["forbidden"])
    u = vf._patch_paths("--- a/../evil.c\n+++ b/../evil.c\n")
    assert any("unsafe patch path" in x for x in u["forbidden"])
    b = vf._patch_paths("GIT binary patch\n")
    assert any("binary" in x for x in b["forbidden"])


def test_claim_validate_fix_requires_patch():
    base = {"type": "fix", "target": "kv_config", "artifact": "crash.bin"}
    errs = vf.validate_claim(base)
    assert any("fix_patch" in e for e in errs)
    ok = dict(base, fix_patch="fix.patch")
    assert vf.validate_claim(ok) == []
    bad = dict(ok, fix_patch="")
    assert any("fix_patch" in e for e in vf.validate_claim(bad))


def test_find_known_bug_matches_dedup_key():
    scope = {"known_bugs": [{"dedup_key": "dk1234567890abcd", "id": "DK-1", "status": "open"}]}
    m = vf._find_known_bug({}, "differentstack", scope, None, dedup_key="dk1234567890abcd")
    assert m["id"] == "DK-1" and m["matched_on"] == "dedup_key"
    assert vf._find_known_bug({}, "differentstack", scope, None, dedup_key="zzz") is None
    reg = Path(__file__).resolve().parent / "_tmp_dedup_registry.json"
    try:
        reg.write_text(json.dumps([{"dedup_key": "dkreg1234567890", "id": "REG-1"}]), encoding="utf-8")
        m = vf._find_known_bug({}, "x", {"known_bugs": []}, str(reg), dedup_key="dkreg1234567890")
        assert m["id"] == "REG-1"
    finally:
        reg.unlink(missing_ok=True)


def test_level_names_include_l5():
    v = vf._base_verdict({}, None, None)
    vf._finish(v, "verified", "L5", "x")
    assert v["level_name"] == "fix_verified"


def test_claim_validate_coverage_requires_quantitative_descriptor():
    base = {"type": "coverage", "target": "x", "baseline_corpus": "a", "candidate_corpus": "b"}
    errs = vf.validate_claim(base)
    assert any("quantitative descriptor" in e for e in errs)
    bad = dict(base, claimed_reached=-5)
    assert any("claimed_reached" in e for e in vf.validate_claim(bad))
    bad = dict(base, claimed_pct=float("nan"))
    assert any("claimed_pct" in e for e in vf.validate_claim(bad))
    bad = dict(base, claimed_pct=120)
    assert any("claimed_pct" in e for e in vf.validate_claim(bad))
    bad = dict(base, claimed_functions=[""])
    assert any("claimed_functions" in e for e in vf.validate_claim(bad))


def test_crash_evidence_python_exception():
    out = " === Uncaught Python exception: ===\nValueError: x\n==1== ERROR: libFuzzer: fuzz target exited\n"
    assert vf._crash_evidence(77, out, "python-exception") is True
    assert vf._crash_evidence(0, out, "python-exception") is False
    assert vf._severity({"class": "python-exception", "replays_tail": ""})["severity"] == "medium"


def test_claim_validate_python_sanitizer():
    c = {"target": "python_semantic", "artifact": "crash", "sanitizer": "python"}
    assert vf.validate_claim(c) == []


def test_crash_evidence_requires_nonzero_rc_and_structured_output():
    asan = ("==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x1\n"
            "SUMMARY: AddressSanitizer: heap-buffer-overflow fuzz_target.c:42\n")
    assert vf._crash_evidence(1, asan, "asan-heap-buffer-overflow") is True
    assert vf._crash_evidence(0, asan, "asan-heap-buffer-overflow") is False
    assert vf._crash_evidence(1, "ERROR: AddressSanitizer: heap-buffer-overflow\n",
                              "asan-heap-buffer-overflow") is False  # no SUMMARY
    assert vf._crash_evidence(1, "ERROR: AddressSanitizer: out-of-memory\n"
                                 "SUMMARY: AddressSanitizer: out-of-memory\n",
                              "asan-out-of-memory") is False
    ubsan = "x.c:1:2: runtime error: signed integer overflow\nSUMMARY: UndefinedBehaviorSanitizer: signed-integer-overflow\n"
    assert vf._crash_evidence(1, ubsan, "ubsan") is True
    assert vf._crash_evidence(0, ubsan, "ubsan") is False
    assert vf._crash_evidence(1, "ERROR: libFuzzer: deadly signal\n", "signal") is True


def test_classify_asan_oom_as_resource_not_crash():
    from aifuzz import validator as hc
    out = "==1==ERROR: AddressSanitizer: out-of-memory (malloc(0x10000000000))\n"
    assert hc.classify_crash_output(out)[0] == "oom"
    out2 = "==1==ERROR: AddressSanitizer: allocator is out of memory trying to allocate 0x10\n"
    assert hc.classify_crash_output(out2)[0] == "oom"
    assert hc.classify_run(1, out) == "oom"
    assert hc.classify_run(1, out2) == "oom"


def test_known_bug_fixed_status_and_malformed_registry(tmp_path):
    reg = tmp_path / "reg.json"
    reg.write_text(json.dumps([{"stack_hash": "abcdef0123456789", "id": "OLD", "status": "fixed"}]),
                   encoding="utf-8")
    m = vf._find_known_bug({}, "abcdef0123456789", {"known_bugs": []}, str(reg))
    assert m["id"] == "OLD" and m["status"] == "fixed"
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps(["junk", {"stack_hash": "abcdef0123456789", "id": "B"}]), encoding="utf-8")
    with pytest.raises(vf.RegistryError):
        vf._find_known_bug({}, "abcdef0123456789", {"known_bugs": []}, str(bad))
    with pytest.raises(vf.RegistryError):
        vf._find_known_bug({}, "abcdef0123456789", {"known_bugs": []}, str(tmp_path / "missing.json"))
    # short prefixes are not used for fuzzy matching
    assert vf._find_known_bug({}, "abcdef0123456789", {"known_bugs": [{"stack_hash": "abcdef01"}]}, None) is None


def test_minimize_artifact_bytes_bounded_ddmin():
    best, attempts, reduced = vf.minimize_artifact_bytes(b"abcXdefgh", lambda c: b"X" in c)
    assert best == b"X" and reduced is True and attempts > 0
    best, attempts, reduced = vf.minimize_artifact_bytes(b"abcdef", lambda c: b"Z" in c)
    assert best == b"abcdef" and reduced is False and attempts == 0
    best, attempts, reduced = vf.minimize_artifact_bytes(b"Xabc", lambda c: True, max_attempts=2)
    assert len(best) < 4 and attempts == 2


def test_severity_heuristic():
    s = vf._severity({"class": "asan-heap-buffer-overflow",
                      "replays_tail": "WRITE of size 8 at 0x... in fill_buffer"})
    assert s["severity"] == "high"
    s = vf._severity({"class": "asan-heap-buffer-overflow",
                      "replays_tail": "READ of size 8 at 0x... in split_line"})
    assert s["severity"] == "medium"
    assert vf._severity({"class": "ubsan", "replays_tail": ""})["severity"] == "medium"
    assert vf._severity({"class": "signal", "replays_tail": ""})["severity"] == "medium"


def test_verify_invalid_claim_is_rejected_not_exception():
    verdict = vf.verify_claim_data({"target": "kv_config", "artifact": "x", "oops": True})
    assert verdict["status"] == "rejected"
    assert verdict["verified"] is False
    assert verdict["verification_level"] == "L0"
    assert any("unknown claim key" in r for r in verdict["reasons"])


def test_verify_missing_artifact_rejected_before_toolchain():
    verdict = vf.verify_claim_data({"schema": vf.CLAIM_SCHEMA, "type": "crash",
                                    "target": "kv_config", "artifact": "no_such_artifact.bin"},
                                   base_dir=str(ROOT))
    assert verdict["status"] == "rejected"
    assert any("artifact not found" in r for r in verdict["reasons"])
    assert verdict["verification_level"] == "L0"


def test_verify_unknown_target_is_error():
    verdict = vf.verify_claim_data({"target": "does_not_exist", "artifact": "x"})
    assert verdict["status"] == "error"


def test_verify_claim_file_bad_json(tmp_path):
    p = tmp_path / "claim.json"
    p.write_text("{not json", encoding="utf-8")
    verdict = vf.verify_claim_file(p)
    assert verdict["status"] == "rejected"
    assert any("not valid JSON" in r for r in verdict["reasons"])


def test_verify_claim_file_accepts_utf8_bom(tmp_path):
    p = tmp_path / "claim.json"
    p.write_bytes(b"\xef\xbb\xbf" + json.dumps({"target": "kv_config", "artifact": "missing.bin"}).encode("utf-8"))
    verdict = vf.verify_claim_file(p)
    assert verdict["status"] == "rejected"
    assert any("artifact not found" in r for r in verdict["reasons"])


def test_verify_claim_file_missing_returns_error_verdict(tmp_path):
    verdict = vf.verify_claim_file(tmp_path / "nope.json")
    assert verdict["status"] == "error"
    assert any("claim file not found" in r for r in verdict["reasons"])


def test_verify_non_dict_claim_root_is_rejected_not_crash():
    verdict = vf.verify_claim_data(["not", "a", "claim"])
    assert verdict["status"] == "rejected"
    assert verdict["claim"]["data"] == {}
    md = vf.render_verdict_markdown(verdict)
    assert "# Verification Verdict" in md
    text = vf.render_verdict_text(verdict)
    assert "rejected" in text


def test_render_verdict_text_and_markdown():
    verdict = vf.verify_claim_data({"target": "kv_config", "artifact": "missing.bin"},
                                   base_dir=str(ROOT))
    text = vf.render_verdict_text(verdict)
    assert "VERIFICATION" in text and "status: rejected" in text
    md = vf.render_verdict_markdown(verdict)
    assert "# Verification Verdict" in md and "rejected" in md


def test_find_known_bug_from_registry(tmp_path):
    reg = tmp_path / "registry.json"
    reg.write_text(json.dumps([{"stack_hash": "abc123", "id": "BUG-1"}]), encoding="utf-8")
    dup = vf._find_known_bug({}, "abc123", {"known_bugs": []}, str(reg))
    assert dup["id"] == "BUG-1"
    dup = vf._find_known_bug({}, "abc123", {"known_bugs": [{"stack_hash": "abc123", "id": "K"}]}, None)
    assert dup["id"] == "K"
    assert vf._find_known_bug({}, "zzz", {"known_bugs": []}, None) is None
