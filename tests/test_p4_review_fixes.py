"""Regression tests for Pass 4 adversarial review findings."""
import json
import os
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from aifuzz import benchmark as bench  # noqa: E402
from aifuzz import campaign as camp  # noqa: E402
from aifuzz import corpus_store as cs  # noqa: E402
from aifuzz import distributed as dist  # noqa: E402
from aifuzz import rust_adapter as ra  # noqa: E402
from aifuzz import scope as sc  # noqa: E402
from aifuzz import validator as hc  # noqa: E402
from aifuzz import verify as vf  # noqa: E402


def test_stack_hash_stable_across_workdirs_and_buildids():
    a = [
        "fill_buffer /content/aifuzz/harness/examples/kv_config/fuzz_target.c:42:12",
        "fuzzer::Fuzzer::ExecuteCallback(unsigned char const*, unsigned long) "
        "(/tmp/work-a/build-libfuzzer/fuzz_target+0x4cca4) (BuildId: aaaa)",
        "fuzzer::RunOneTest(fuzzer::Fuzzer*, char const*, unsigned long) "
        "(/tmp/work-a/build-libfuzzer/fuzz_target+0x35dd6) (BuildId: aaaa)",
    ]
    b = [
        "fill_buffer /content/aifuzz/harness/examples/kv_config/fuzz_target.c:42:12",
        "fuzzer::Fuzzer::ExecuteCallback(unsigned char const*, unsigned long) "
        "(/tmp/work-b/build-libfuzzer/fuzz_target+0x4cca4) (BuildId: bbbb)",
        "fuzzer::RunOneTest(fuzzer::Fuzzer*, char const*, unsigned long) "
        "(/tmp/work-b/build-libfuzzer/fuzz_target+0x35dd6) (BuildId: bbbb)",
    ]
    assert hc.stack_hash("asan-heap-buffer-overflow", a) == hc.stack_hash(
        "asan-heap-buffer-overflow", b)
    c = [x.replace("fuzz_target.c:42", "fuzz_target.c:99") for x in a]
    assert hc.stack_hash("asan-heap-buffer-overflow", a) != hc.stack_hash(
        "asan-heap-buffer-overflow", c)


def test_rust_scope_skips_stdlib_and_maps_cargo_copy():
    manifest = {
        "name": "rust_demo", "language": "rust", "sources": ["fuzz_target.rs"],
        "engines": ["libfuzzer"], "sanitizers": ["address"], "fuzz": {}, "build": {},
    }
    scope = {
        "schema": sc.SCOPE_SCHEMA, "target": "rust_demo",
        "in_scope": [{"pattern": "fuzz_target.rs", "reason": "target logic",
                      "priority": "high"}],
        "out_of_scope": [], "entry_points": [], "oracles": [], "known_bugs": [],
        "focus": {}, "limits": {},
    }
    frames = [
        "write_volatile<u8> /rustc/abc/library/core/src/ptr/mod.rs:2304:9",
        "process_input /tmp/build-libfuzzer-address/fuzz/fuzz_targets/rust_demo.rs:22:9",
    ]
    assert sc._is_runtime_frame(sc.parse_frame(frames[0])) is True
    res = sc.check_frames_scope(frames, scope, manifest)
    assert res["ok"] is True and res["verdict"] == "in_scope"
    assert res["top_frame"]["function"] == "process_input"
    assert sc.classify_function(
        "process_input", "/tmp/build/fuzz/fuzz_targets/rust_demo.rs",
        scope, manifest)["in_scope"] is True


def test_l6_variant_min_zero_rejected_and_variant_runner_requires_one(tmp_path):
    m = {
        "name": "t", "description": "d", "language": "c",
        "sources": ["fuzz_target.c"], "engines": ["libfuzzer"],
        "sanitizers": ["address"],
        "verify": {"variant_pocs": True, "variant_count": 4, "variant_min": 0},
    }
    errs = hc.validate_manifest(m)
    assert any("variant_min" in e for e in errs)
    # Even if called directly with variant_min=0, zero valid variants is a failure.
    res = vf._run_variant_pocs(
        b"artifact", "orig", "fixed", "asan-heap-buffer-overflow", "abc123",
        timeout_sec=1, env={}, fuzz={}, work=tmp_path, variant_count=2,
        variant_min=0, budget_sec=5,
        replay_fn=lambda *a, **k: {"rc": 0, "class": "unknown",
                                   "stack_hash": None, "crashed": False},
        max_candidates=4)
    assert res["ok"] is False and res["valid_variants"] == 0


def test_rust_lint_aliases_wildcards_and_cargo_dep_provenance(tmp_path):
    td = tmp_path / "r"
    td.mkdir()
    (td / "fuzz_target.rs").write_text(
        "#![no_main]\nuse libfuzzer_sys::fuzz_target;\n"
        "use std::process as p;\nuse std::process::*;\n"
        "fuzz_target!(|data: &[u8]| {\n"
        "    p::exit(1);\n    Command::new(\"sh\");\n    let _ = data;\n});\n",
        encoding="utf-8")
    manifest = {
        "name": "r", "language": "rust", "sources": ["fuzz_target.rs"],
        "engines": ["libfuzzer"], "sanitizers": ["address"],
        "fuzz": {"max_input": 1}, "build": {},
    }
    msgs = [f["message"] for f in ra.lint_rust_target(td, manifest)]
    assert any("process::exit" in m for m in msgs)
    assert any("std::process::Command" in m for m in msgs)
    assert ra._valid_cargo_dep_spec('serde = { path = "../../outside" }') is False
    assert ra._valid_cargo_dep_spec('evil = { git = "https://example.invalid/evil" }') is False
    assert ra._valid_cargo_dep_spec('serde = { version = "1", features = ["derive"] }') is True


def test_distributed_worker_rejects_traversal_and_scrubs_token(monkeypatch, tmp_path):
    monkeypatch.setenv("AIFUZZ_COORDINATOR_TOKEN", "secret-token")
    env = dist._campaign_env()
    assert "AIFUZZ_COORDINATOR_TOKEN" not in env
    worker = dist.Worker("http://127.0.0.1:1", "tok", workdir=str(tmp_path / "w"))
    monkeypatch.setattr(worker, "_ensure_registered", lambda: None)
    monkeypatch.setattr(worker, "_json_request", lambda *a, **k: {
        "job_id": "../../../../escaped", "attempt": 1, "target": "kv_config",
        "engines": ["libfuzzer"], "duration_sec": 1, "params": {}})
    with pytest.raises(dist.CoordinatorClientError):
        worker.run_once()
    assert not (tmp_path / "escaped").exists()


def test_distributed_heartbeat_does_not_revive_expired_lease(tmp_path):
    with dist.Coordinator(tmp_path / "c", token="t", lease_sec=0.05) as coord:
        coord.start()
        w = coord.register_worker({"worker_id": "w1", "status": "idle"})
        job = coord.enqueue_job({"target": "kv_config", "duration_sec": 1})
        leased = coord.lease_job("w1")
        assert leased["job_id"] == job["job_id"]
        time.sleep(0.15)
        hb = coord.heartbeat_worker("w1", {"status": "busy",
                                           "current_job": job["job_id"]})
        assert hb["lease_extended"] is False
        fetched = coord.get_job(job["job_id"])
        assert fetched["state"] in ("queued", "leased")
        if fetched["state"] == "queued":
            assert fetched["attempts"] == 1


def test_benchmark_zero_expected_bugs_and_unscored_aggregate(tmp_path):
    def report_with_bugs(bugs):
        return {"unique_bugs": bugs, "crashes": bugs,
                "campaign": {"elapsed_sec": 1.0}, "final_coverage": {}}

    clean = bench.score_target(
        {"name": "clean", "duration_min": 1, "expected_bugs": 0},
        report_with_bugs([]), {"returncode": 0})
    assert clean["bug_count_ok"] is True and clean["status"] == "passed"
    assert clean["precision"] == 1.0 and clean["recall"] == 1.0
    dirty = bench.score_target(
        {"name": "dirty", "duration_min": 1, "expected_bugs": 0},
        report_with_bugs([{"class": "asan-heap-buffer-overflow"}]),
        {"returncode": 0})
    assert dirty["bug_count_ok"] is False and dirty["status"] == "failed"
    assert dirty["false_positives"] == 1 and dirty["precision"] == 0.0
    agg = bench.aggregate_results([
        bench.score_target({"name": "u", "duration_min": 1},
                           report_with_bugs([]), {"returncode": 0})])
    assert agg["precision"] is None and agg["recall"] is None
    assert agg["score"] is not None and agg["score"] < 100.0


def test_worker_cli_unreachable_coordinator_returns_2(monkeypatch):
    from types import SimpleNamespace
    from aifuzz import cli
    args = SimpleNamespace(
        coordinator="http://127.0.0.1:1", token="t", worker_id="w",
        workdir=None, poll_interval=0.01, once=True, max_jobs=None)
    assert cli.cmd_worker(args) == 2


def test_adaptive_campaign_reports_errors_and_nonzero_when_all_slices_fail(tmp_path):
    def failing_slice(ctx):
        return {"seconds": ctx["seconds"], "error": "engine launch failed"}

    report_path = tmp_path / "err_report.json"
    rc = camp.run_campaign(
        "chunked_format", 0.05, ["libfuzzer"], str(tmp_path), 5, True,
        str(report_path), scheduler="adaptive", slice_sec=1.0,
        slice_runner=failing_slice)
    assert rc == 1
    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert report["errors"] and report["errors"][0]["error"] == "engine launch failed"
    assert report["corpus"]["synced_from_other_engines"] == 0
