import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from aifuzz import dedup as dd  # noqa: E402
from aifuzz import scope as sc  # noqa: E402


def test_normalize_frame_strips_paths_addresses_buildids():
    a = "fill_buffer /tmp/build-a/fuzz_target.c:42:12"
    b = "fill_buffer /home/x/build-b/fuzz_target.c:42:7"
    assert dd.normalize_frame(a) == "fill_buffer fuzz_target.c:42"
    assert dd.normalize_frame(a) == dd.normalize_frame(b)
    rt = "fuzzer::Fuzzer::ExecuteCallback(unsigned char const*, unsigned long) (/tmp/a/fuzz_target+0x4cca4) (BuildId: aaa)"
    assert "0x4cca4" not in dd.normalize_frame(rt) and "BuildId" not in dd.normalize_frame(rt)


def test_dedup_key_stable_across_paths_and_differs_on_fault_or_deeper_frame():
    f_a = ["fill_buffer /tmp/a/fuzz_target.c:42", "apply_setting /tmp/a/fuzz_target.c:65",
           "fuzzer::Fuzzer::ExecuteCallback (/tmp/a/fuzz_target+0x1) (BuildId: a)"]
    f_b = ["fill_buffer /tmp/b/fuzz_target.c:42", "apply_setting /tmp/b/fuzz_target.c:65",
           "fuzzer::Fuzzer::ExecuteCallback (/tmp/b/fuzz_target+0x9) (BuildId: b)"]
    assert dd.dedup_key("asan-heap-buffer-overflow", f_a) == dd.dedup_key("asan-heap-buffer-overflow", f_b)
    f_other_line = ["fill_buffer /tmp/a/fuzz_target.c:43", "apply_setting /tmp/a/fuzz_target.c:65"]
    assert dd.dedup_key("asan-heap-buffer-overflow", f_a) != dd.dedup_key("asan-heap-buffer-overflow", f_other_line)
    f_deeper = ["f1 a.c:1", "f2 a.c:2", "f3 a.c:3", "f4 a.c:4", "f5 a.c:5",
                "f6 a.c:6", "f7 a.c:7", "f8 a.c:8", "f9 a.c:9"]
    f_deeper2 = ["f1 a.c:1", "f2 a.c:2", "f3 a.c:3", "f4 a.c:4", "f5 a.c:5",
                 "f6 a.c:6", "f7 a.c:7", "f8 a.c:8", "f9 DIFFERENT.c:9"]
    assert dd.dedup_key("x", f_deeper) == dd.dedup_key("x", f_deeper2)  # top 8 only
    assert dd.dedup_key("x", f_a) != dd.dedup_key("y", f_a)  # class matters


def test_cluster_reports_stack_hash_collision_candidates():
    entries = [
        {"class": "asan-heap-buffer-overflow", "frames": ["a a.c:1", "b a.c:2"], "stack_hash": "samehash"},
        {"class": "asan-heap-buffer-overflow", "frames": ["a a.c:1", "b a.c:2", "c b.c:3"], "stack_hash": "samehash"},
        {"class": "asan-heap-buffer-overflow", "frames": ["a a.c:1", "b a.c:2"], "stack_hash": "samehash"},
    ]
    groups, collisions = dd.cluster(entries)
    assert len(groups) == 2
    assert len(collisions) == 1 and collisions[0]["stack_hash"] == "samehash"
    assert len(collisions[0]["dedup_keys"]) == 2


def test_scope_known_bug_accepts_dedup_key_only():
    manifest = {"name": "t", "sources": ["a.c"]}
    base = {"schema": sc.SCOPE_SCHEMA, "target": "t",
            "in_scope": [{"pattern": "a.c", "reason": "core"}], "out_of_scope": [],
            "entry_points": [], "oracles": [], "focus": {}, "limits": {},
            "known_bugs": [{"dedup_key": "abcd1234abcd1234", "id": "B-1", "status": "open"}]}
    assert sc.validate_scope(base, manifest) == []
    bad = dict(base)
    bad["known_bugs"] = [{"id": "no-hash"}]
    assert any("stack_hash or dedup_key" in e for e in sc.validate_scope(bad, manifest))
