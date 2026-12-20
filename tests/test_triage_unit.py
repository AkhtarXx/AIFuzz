import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from aifuzz import triage as tr  # noqa: E402


def test_collect_artifacts_filters_noise_and_dedups(tmp_path):
    d = tmp_path / "crashes"
    d.mkdir()
    (d / "id-000000_orig-seed").write_bytes(b"A")
    (d / "id-000001_orig-seed").write_bytes(b"B")
    (d / "README.txt").write_text("hi")
    (d / "fuzzer_stats").write_text("x")
    (d / "run.log").write_text("x")
    (d / "meta.json").write_text("{}")
    (d / ".hidden").write_bytes(b"C")
    out = tr.collect_artifacts([d, d / "id-000000_orig-seed"])
    names = [p.name for p in out]
    assert names == ["id-000000_orig-seed", "id-000001_orig-seed"]
    assert len(tr.collect_artifacts([d], max_artifacts=1)) == 1
    assert tr.collect_artifacts([tmp_path / "missing"]) == []


def _report():
    return {
        "schema": tr.TRIAGE_SCHEMA, "target": "kv_config",
        "generated": "2026-12-20T00:00:00Z",
        "summary": {"artifacts_scanned": 3, "unique_bugs": 1, "confirmed_crashes": 2,
                    "non_crashes": 1, "in_scope_bugs": 1, "out_of_scope_bugs": 0,
                    "known_duplicates": 0, "truncated": False},
        "bugs": [{
            "artifact": "/tmp/a", "artifact_count": 2, "class": "asan-heap-buffer-overflow",
            "frames": ["fill_buffer fuzz_target.c:42", "apply_setting fuzz_target.c:65"],
            "stack_hash": "abc123", "deterministic": True,
            "minimized": {"attempted": True, "ok": True, "size": 10, "original_size": 40,
                          "sha256": "f" * 64, "path": "/tmp/min"},
            "repro_artifact": "/tmp/min", "repro_cmd": "/tmp/bin /tmp/min",
            "scope": {"ok": True, "verdict": "in_scope", "reason": "top frame in scope"},
            "root_cause": {"function": "fill_buffer", "file": "fuzz_target.c", "line": 42,
                           "source_line": {"file": "fuzz_target.c", "line": 42, "text": "buf[i] = 1;"}},
            "severity_guess": {"severity": "high", "rationale": "memory write corruption"},
            "duplicate_of": None,
        }],
        "non_crashes": [{"artifact": "/tmp/o", "class": "oom", "deterministic": True,
                         "reason": "resource class"}],
    }


def test_python_exception_is_crash_like_in_triage(tmp_path, monkeypatch):
    # Regression test for H4: triage must not drop python-exception artifacts.
    from aifuzz import verify as vf
    assert vf.is_crash_like("python-exception") is True
    assert vf.is_crash_like("asan-heap-buffer-overflow") is True
    assert vf.is_crash_like("oom") is False

    target_dir = tmp_path / "py_target"
    target_dir.mkdir()
    manifest = {
        "name": "py_target", "language": "python", "sources": ["fuzz.py"],
        "sanitizers": ["python"], "engines": ["libfuzzer"],
        "fuzz": {"timeout_sec": 5, "rss_limit_mb": 1024, "malloc_limit_mb": 1024},
        "build": {},
    }
    (target_dir / "manifest.yaml").write_text("name: py_target\n", encoding="utf-8")
    binary = tmp_path / "fakebin"
    binary.write_text("", encoding="utf-8")
    artifact = tmp_path / "crash.bin"
    artifact.write_bytes(b"boom")
    monkeypatch.setattr(tr, "find_target_dir", lambda name: target_dir)
    monkeypatch.setattr(tr.hc, "load_env_file", lambda: None)
    monkeypatch.setattr(tr.hc, "load_manifest", lambda d: manifest)
    monkeypatch.setattr(tr.hc, "detect_engines", lambda: {"libfuzzer": {"detail": "fake"}})
    monkeypatch.setattr(tr.hc, "build_target", lambda *a, **k: (binary, None))
    monkeypatch.setattr(tr.hc, "sanitizer_env", lambda *a, **k: {})
    monkeypatch.setattr(tr.hc, "git_info", lambda: {})
    monkeypatch.setattr(tr.scope_mod, "load_scope", lambda d, m: {})
    monkeypatch.setattr(tr.scope_mod, "check_frames_scope", lambda frames, scope, m: {
        "ok": True, "verdict": "in_scope", "reason": "test",
        "top_frame": {"function": "target", "file": "fuzz.py", "line": 1}})
    monkeypatch.setattr(tr.verify_mod, "_replay", lambda *a, **k: {
        "rc": 1, "class": "python-exception",
        "frames": ["target fuzz.py:1"], "stack_hash": "h" * 16,
        "crashed": True, "crash_like": True, "tail": "Uncaught Python exception: boom"})
    monkeypatch.setattr(tr.verify_mod, "_find_known_bug", lambda *a, **k: None)
    monkeypatch.setattr(tr.verify_mod, "_read_source_line", lambda *a, **k: None)

    report = tr.triage_artifacts("py_target", [artifact], workdir=str(tmp_path / "work"),
                                 minimize=False, replay_count=2, sanitizer="python")
    assert report["summary"]["unique_bugs"] == 1, report
    assert report["summary"]["non_crashes"] == 0
    assert report["bugs"][0]["class"] == "python-exception"


def test_apply_clustering_assigns_cluster_ids_and_summary():
    report = {
        "summary": {},
        "bugs": [
            {"class": "asan-heap-buffer-overflow",
             "frames": ["fill_buffer fuzz_target.c:42", "apply_setting fuzz_target.c:65"],
             "stack_hash": "h1", "dedup_key": "d1", "artifact": "/tmp/a"},
            {"class": "asan-heap-buffer-overflow",
             "frames": ["fill_buffer fuzz_target.c:42", "apply_setting fuzz_target.c:65"],
             "stack_hash": "h1", "dedup_key": "d1", "artifact": "/tmp/b"},
            {"class": "asan-stack-buffer-overflow",
             "frames": ["other x.c:1", "main x.c:2"],
             "stack_hash": "h2", "dedup_key": "d2", "artifact": "/tmp/c"},
        ],
    }
    tr.apply_clustering(report)
    assert report["summary"]["clusters"] == 2
    assert report["bugs"][0]["cluster_id"] == report["bugs"][1]["cluster_id"]
    assert report["bugs"][0]["cluster_id"] != report["bugs"][2]["cluster_id"]
    assert len(report["clustering"]["clusters"]) == 2
    assert report["clustering"]["method"] == "casr-inspired-weighted-lcs-complete-linkage"


def test_render_triage_text_and_markdown():
    rep = _report()
    text = tr.render_triage_text(rep)
    assert "TRIAGE: kv_config" in text and "asan-heap-buffer-overflow" in text
    assert "repro: /tmp/bin /tmp/min" in text
    md = tr.render_triage_markdown(rep)
    assert "# Crash Triage Report" in md and "IN SCOPE" in md and "Minimized" in md
    assert "Rejected / non-crash artifacts" in md
