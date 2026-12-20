import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from aifuzz import cluster as cl  # noqa: E402


def _entry(cls, frames, artifact="a", stack_hash=None, dedup_key=None):
    return {
        "class": cls,
        "frames": frames,
        "artifact": artifact,
        "stack_hash": stack_hash if stack_hash is not None else "sh-" + artifact,
        "dedup_key": dedup_key if dedup_key is not None else "dk-" + artifact,
    }


def test_normalize_stack_skips_runtime_and_unparseable_frames():
    frames = [
        "#0 0x7f00 in __asan_memcpy (/lib/libasan.so+0x1) (BuildId: aaa)",
        "fill_buffer /tmp/build-a/fuzz_target.c:42:12",
        "fuzzer::Fuzzer::ExecuteCallback(unsigned char const*, unsigned long) (/tmp/a/fuzz_target+0x4cca4) (BuildId: bbb)",
        "not a parseable frame",
        "apply_setting /home/x/build-b/fuzz_target.c:65",
    ]
    assert cl.normalize_stack(frames) == ["fill_buffer", "apply_setting"]
    detailed = cl.normalize_frames_detailed(frames)
    assert [d["function"] for d in detailed] == ["fill_buffer", "apply_setting"]
    assert detailed[0]["location"] == "fuzz_target.c:42"


def test_class_family_normalization():
    assert cl.class_family("ASan: heap-buffer-overflow") == "heap-buffer-overflow"
    assert cl.class_family("asan-heap-buffer-overflow") == "heap-buffer-overflow"
    assert cl.class_family("ubsan: null") == "ubsan"
    assert cl.class_family("ubsan-unsigned-integer-overflow") == "ubsan"
    assert cl.class_family("undefined") != "ubsan"


def test_similarity_scores_and_class_gate():
    a = ["f1 a.c:1", "f2 a.c:2", "f3 a.c:3"]
    assert cl.similarity(a, a) == 1.0
    assert cl.similarity({"class": "asan-heap-buffer-overflow", "frames": a},
                         {"class": "asan-heap-buffer-overflow", "frames": a}) == 1.0
    assert cl.similarity({"class": "asan-heap-buffer-overflow", "frames": a},
                         {"class": "ubsan-null", "frames": a}) == 0.0
    assert cl.similarity([], []) == 0.0
    assert cl.similarity(["f1 a.c:1"], []) == 0.0


def test_identical_traces_cluster_together():
    frames = ["fill_buffer fuzz_target.c:42", "apply_setting fuzz_target.c:65"]
    entries = [
        _entry("asan-heap-buffer-overflow", frames, artifact="art1"),
        _entry("asan-heap-buffer-overflow", list(frames), artifact="art2"),
    ]
    res = cl.cluster_crashes(entries)
    assert res["method"] == "casr-inspired-weighted-lcs-complete-linkage"
    assert res["threshold"] == 0.7
    assert len(res["clusters"]) == 1
    c = res["clusters"][0]
    assert c["size"] == 2
    assert c["members"] == [0, 1]
    assert c["similarity_min"] == 1.0
    assert c["artifacts"] == ["art1", "art2"]
    assert c["representative"]["artifact"] == "art1"
    assert c["representative"]["frames"] == frames
    assert c["representative"]["normalized_frames"] == ["fill_buffer", "apply_setting"]
    assert c["top_frames"] == frames[:5]
    assert c["cluster_id"].startswith("C-") and len(c["cluster_id"]) == 14
    assert res["assignments"] == {0: c["cluster_id"], 1: c["cluster_id"]}


def test_runtime_addresses_build_paths_buildids_normalized_away():
    a = [
        "#0 0x7f1234 in __asan_memcpy (/lib/libasan.so+0x1) (BuildId: aaa)",
        "fill_buffer /tmp/build-a/fuzz_target.c:42:12",
        "fuzzer::Fuzzer::ExecuteCallback (/tmp/a/fuzz_target+0x4cca4) (BuildId: aaa)",
        "apply_setting /tmp/build-a/fuzz_target.c:65",
    ]
    b = [
        "__interceptor_memcpy /src/asan_interceptors.cpp:100",
        "fill_buffer /home/ci/build-b/fuzz_target.c:42:7",
        "fuzzer::Fuzzer::ExecuteCallback (/home/b/fuzz_target+0x9999) (BuildId: bbb)",
        "apply_setting /home/ci/build-b/fuzz_target.c:65",
    ]
    entries = [
        _entry("asan-heap-buffer-overflow", a, artifact="art1"),
        _entry("asan-heap-buffer-overflow", b, artifact="art2"),
    ]
    res = cl.cluster_crashes(entries)
    assert len(res["clusters"]) == 1
    assert res["clusters"][0]["members"] == [0, 1]


def test_different_top_frame_makes_separate_clusters():
    a = ["fill_buffer a.c:1", "apply_setting a.c:2", "main a.c:3"]
    b = ["other_root a.c:9", "apply_setting a.c:2", "main a.c:3"]
    res = cl.cluster_crashes([
        _entry("asan-heap-buffer-overflow", a, artifact="art1"),
        _entry("asan-heap-buffer-overflow", b, artifact="art2"),
    ])
    assert len(res["clusters"]) == 2
    assert res["clusters"][0]["members"] == [0]
    assert res["clusters"][1]["members"] == [1]


def test_deeper_frame_difference_beyond_top_two_still_clusters():
    a = ["f1 a.c:1", "f2 a.c:2", "f3 a.c:3", "f4 a.c:4", "f5 a.c:5"]
    b = ["f1 a.c:1", "f2 a.c:2", "f3 a.c:3", "f4 a.c:4", "different_tail a.c:9"]
    res = cl.cluster_crashes([
        _entry("asan-heap-buffer-overflow", a, artifact="art1"),
        _entry("asan-heap-buffer-overflow", b, artifact="art2"),
    ])
    assert len(res["clusters"]) == 1
    c = res["clusters"][0]
    assert c["members"] == [0, 1]
    assert 0.75 <= c["similarity_min"] < 1.0


def test_different_crash_class_family_never_clusters():
    frames = ["fill_buffer a.c:1", "apply_setting a.c:2"]
    res = cl.cluster_crashes([
        _entry("asan-heap-buffer-overflow", frames, artifact="art1"),
        _entry("ubsan-null", frames, artifact="art2"),
        _entry("ubsan: null", frames, artifact="art3"),
    ])
    assert len(res["clusters"]) == 2
    assert res["clusters"][0]["members"] == [0]
    assert res["clusters"][1]["members"] == [1, 2]
    assert res["clusters"][1]["classes"] == ["ubsan-null", "ubsan: null"]


def test_greedy_clustering_stability_and_assignments_cover_all():
    rep1 = ["root_a a.c:1", "helper a.c:2", "deep a.c:3", "tail a.c:4"]
    rep2 = ["root_b b.c:1", "other b.c:2", "deep b.c:3", "tail b.c:4"]
    entries = [
        _entry("asan-heap-buffer-overflow", rep1, artifact="art1"),
        _entry("asan-heap-buffer-overflow", rep2, artifact="art2"),
        _entry("asan-heap-buffer-overflow", rep1 + ["extra a.c:5"], artifact="art3"),
    ]
    first = cl.cluster_crashes(entries)
    second = cl.cluster_crashes(entries)
    assert first == second
    assert len(first["clusters"]) == 2
    assert first["assignments"][0] == first["clusters"][0]["cluster_id"]
    assert first["assignments"][1] == first["clusters"][1]["cluster_id"]
    assert first["assignments"][2] == first["clusters"][0]["cluster_id"]
    assert sorted(first["assignments"]) == [0, 1, 2]


def test_invalid_threshold_and_bare_runtime_names():
    import math
    import pytest
    for bad in (float("nan"), float("inf"), -0.1, 1.5, True):
        with pytest.raises(ValueError):
            cl.cluster_crashes([], threshold=bad)
    assert cl._normalize_for_similarity(["__asan_memcpy", "fill_buffer fuzz_target.c:42"]) == ["fill_buffer"]


def test_empty_input_and_singleton_similarity_min():
    res = cl.cluster_crashes([])
    assert res == {
        "method": "casr-inspired-weighted-lcs-complete-linkage",
        "threshold": 0.7,
        "clusters": [],
        "assignments": {},
    }
    res = cl.cluster_crashes([_entry("asan-heap-buffer-overflow", ["f1 a.c:1"])])
    assert len(res["clusters"]) == 1
    assert res["clusters"][0]["size"] == 1
    assert res["clusters"][0]["similarity_min"] == 1.0


def test_missing_frames_handled_gracefully():
    res = cl.cluster_crashes([
        {"class": "asan-heap-buffer-overflow", "artifact": "art1"},
        {"class": "asan-heap-buffer-overflow", "frames": [], "artifact": "art2"},
        {"class": "asan-heap-buffer-overflow", "top_frames": ["f1 a.c:1"], "artifact": "art3"},
    ])
    assert sorted(res["assignments"]) == [0, 1, 2]
    assert len(res["clusters"]) == 3
    for c in res["clusters"]:
        assert c["representative"]["frames"] == [] or isinstance(c["representative"]["frames"], list)
        assert c["similarity_min"] == 1.0
