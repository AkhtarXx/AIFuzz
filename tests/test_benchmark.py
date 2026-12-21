import json
import os
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from aifuzz import benchmark as bench  # noqa: E402
from aifuzz.benchmark import (  # noqa: E402
    SuiteError,
    default_runner,
    load_suite,
    main,
    render_markdown,
    run_suite,
    score_target,
    write_json_report,
    write_markdown_report,
)


def _report(classes, *, elapsed=12.0, corpus=17, reached=25, pct=62.5,
            allocations=None, crashes=None, scheduler_mode=None):
    report = {
        "schema_version": 1,
        "campaign": {
            "target": "demo",
            "elapsed_sec": elapsed,
        },
        "corpus": {"final_files": corpus, "minimized_files": corpus},
        "final_coverage": {
            "all_functions": {"reached": reached, "pct": pct, "total": 40}
        },
        "engine_stats": {"libfuzzer": {"execs_done": 1000}},
        "unique_bugs": [
            {"class": cls, "stack_hash": "h%d" % i, "artifact": "art%d" % i}
            for i, cls in enumerate(classes)
        ],
        "crashes": [],
    }
    if allocations is not None:
        report["campaign"]["scheduler_mode"] = scheduler_mode or "adaptive"
        report["campaign"]["scheduler"] = {
            "mode": scheduler_mode or "adaptive",
            "allocations": allocations,
            "total_seconds": sum(a.get("seconds", 0) for a in allocations.values()),
        }
    if crashes is not None:
        report["crashes"] = crashes
    return report


def _suite_dict(targets, **extra):
    suite = {"name": "unit-suite", "description": "test suite", "targets": targets}
    suite.update(extra)
    return suite


def _write_yaml(path, text):
    path.write_text(text, encoding="utf-8")
    return path


def test_load_suite_yaml_json_and_self_test_spec(tmp_path):
    yaml_path = _write_yaml(tmp_path / "suite.yaml", """
name: yaml-suite
description: demo
duration_min: 2
engines: [libfuzzer, aflplusplus]
targets:
  - name: t1
    duration_min: 0.5
    expected:
      - class: asan-heap-buffer-overflow
        required: true
      - class: asan-stack-buffer-overflow
        required: false
  - name: t2
    expected_bugs: 2
    required: false
""")
    suite = load_suite(yaml_path)
    assert suite["name"] == "yaml-suite"
    assert [t["name"] for t in suite["targets"]] == ["t1", "t2"]
    t1, t2 = suite["targets"]
    assert t1["duration_min"] == 0.5
    assert t1["engines"] == ["libfuzzer", "aflplusplus"]
    assert t1["expected"] == [
        {"class": "asan-heap-buffer-overflow", "required": True},
        {"class": "asan-stack-buffer-overflow", "required": False},
    ]
    assert t2["duration_min"] == 2.0
    assert t2["expected_bugs"] == 2
    assert t2["required"] is False

    json_path = tmp_path / "suite.json"
    json_path.write_text(json.dumps({
        "name": "json-suite",
        "targets": [{"name": "a", "duration_min": 1,
                     "expected": ["asan-heap-buffer-overflow"]}],
    }), encoding="utf-8")
    js = load_suite(json_path)
    assert js["name"] == "json-suite"
    assert js["targets"][0]["expected"] == [
        {"class": "asan-heap-buffer-overflow", "required": True}
    ]

    spec = load_suite(ROOT / "specs" / "benchmark_self_test.yaml")
    names = [t["name"] for t in spec["targets"]]
    assert names == ["chunked_format", "kv_config"]
    by_name = {t["name"]: t for t in spec["targets"]}
    assert any(e["class"] == "asan-stack-buffer-overflow"
               for e in by_name["chunked_format"]["expected"])
    assert any(e["class"] == "asan-heap-buffer-overflow"
               for e in by_name["kv_config"]["expected"])
    assert all(t["duration_min"] <= 1 for t in spec["targets"])


@pytest.mark.parametrize("payload", [
    "targets: []\n",
    "name: x\n",
    "targets:\n  - duration_min: 1\n",
    "targets:\n  - name: a\n",
    "targets:\n  - name: a\n    duration_min: 0\n",
    "targets:\n  - name: a\n    duration_min: 1\n    expected: [{required: true}]\n",
    "targets:\n  - name: a\n    duration_min: 1\n    expected: [1]\n",
    "targets:\n  - name: a\n    duration_min: 1\n    expected_bugs: -1\n",
    "targets:\n  - name: a\n    duration_min: 1\n    expected_bugs: true\n",
    "targets:\n  - name: a\n    duration_min: 1\n  - name: a\n    duration_min: 1\n",
    "targets:\n  - name: ../escape\n    duration_min: 1\n",
    "targets:\n  - name: a\n    duration_min: 1\n    engines: []\n",
    "targets:\n  - name: a\n    duration_min: 1\n    scheduler: bogus\n",
])
def test_load_suite_rejects_bad_config(tmp_path, payload):
    p = tmp_path / "bad.yaml"
    p.write_text(payload, encoding="utf-8")
    with pytest.raises(SuiteError):
        load_suite(p)
    with pytest.raises(SuiteError):
        load_suite(tmp_path / "missing.yaml")


def test_score_target_class_precision_recall_fp_fn_and_metadata(tmp_path):
    suite = _suite_dict([
        {
            "name": "demo",
            "duration_min": 1,
            "engines": ["libfuzzer"],
            "expected": [
                {"class": "asan-heap-buffer-overflow", "required": True},
                {"class": "asan-stack-buffer-overflow", "required": False},
            ],
        }
    ])
    report = _report(
        ["asan-heap-buffer-overflow", "asan-use-after-free"],
        elapsed=33.5, corpus=42, reached=30, pct=75.0,
        allocations={
            "libfuzzer": {"seconds": 20.0, "allocation_pct": 66.7,
                          "slices": 2, "mean_reward": 0.5},
            "aflplusplus": {"seconds": 10.0, "allocation_pct": 33.3,
                            "slices": 1, "mean_reward": 0.2},
        },
    )
    report["time_to_first_crash_sec"] = 4.25
    result = run_suite(suite, tmp_path, runner=lambda target, wd, dur: {
        "report": report, "returncode": 0, "elapsed_sec": 34.0,
    })
    t = result["targets"][0]
    assert t["status"] == "passed"
    assert t["run_ok"] is True
    assert t["unique_bugs"] == 2
    assert t["found_classes"] == [
        "asan-heap-buffer-overflow", "asan-use-after-free"
    ]
    assert t["matched_expected"] == ["asan-heap-buffer-overflow"]
    assert t["missed_expected"] == ["asan-stack-buffer-overflow"]
    assert t["unexpected_classes"] == ["asan-use-after-free"]
    assert t["missing_required"] == []
    assert (t["true_positives"], t["false_negatives"], t["false_positives"]) == (1, 1, 1)
    assert t["precision"] == pytest.approx(0.5)
    assert t["recall"] == pytest.approx(0.5)
    assert t["f1"] == pytest.approx(0.5)
    assert t["coverage_reached"] == 30.0
    assert t["coverage_pct"] == 75.0
    assert t["corpus_size"] == 42
    assert t["wall_duration_sec"] == 33.5
    assert t["time_to_first_crash_sec"] == 4.25
    assert t["engine_allocations"]["libfuzzer"]["seconds"] == 20.0
    assert t["engine_allocations"]["aflplusplus"]["slices"] == 1
    assert t["scheduler_mode"] == "adaptive"
    assert t["engine_stats"]["libfuzzer"]["execs_done"] == 1000
    agg = result["aggregate"]
    assert agg["targets_total"] == 1 and agg["targets_passed"] == 1
    assert agg["true_positives"] == 1
    assert agg["false_negatives"] == 1
    assert agg["false_positives"] == 1
    assert agg["precision"] == pytest.approx(0.5)
    assert agg["recall"] == pytest.approx(0.5)
    assert agg["score"] == pytest.approx(100 * (0.5 * 0.5 + 0.3 * 0.5 + 0.2 * 0.75))
    assert result["exit_code"] == 0


def test_score_target_required_failure_and_exit_codes(tmp_path):
    suite = _suite_dict([
        {"name": "req_fail", "duration_min": 1,
         "expected": [{"class": "asan-heap-buffer-overflow", "required": True}]},
        {"name": "optional_fail", "duration_min": 1, "required": False,
         "expected": [{"class": "asan-heap-buffer-overflow", "required": True}]},
    ])

    def runner(target, wd, dur):
        if target["name"] == "req_fail":
            return {"report": _report(["asan-stack-buffer-overflow"])}
        return {"error": "simulated failure"}

    result = run_suite(suite, tmp_path, runner=runner)
    by_name = {t["name"]: t for t in result["targets"]}
    assert by_name["req_fail"]["status"] == "failed"
    assert by_name["req_fail"]["missing_required"] == ["asan-heap-buffer-overflow"]
    assert by_name["req_fail"]["precision"] == 0.0
    assert by_name["req_fail"]["recall"] == 0.0
    assert by_name["optional_fail"]["status"] == "failed"
    assert by_name["optional_fail"]["error"] == "simulated failure"
    assert result["aggregate"]["required_failed"] == 1
    assert result["aggregate"]["required_failed_targets"] == ["req_fail"]
    assert result["exit_code"] == 1

    # Only a non-required target failing still exits 0.
    optional_only = _suite_dict([
        {"name": "optional_fail", "duration_min": 1, "required": False,
         "expected": [{"class": "asan-heap-buffer-overflow", "required": True}]},
    ])
    result2 = run_suite(optional_only, tmp_path, runner=lambda t, w, d: {
        "report": _report([])
    })
    assert result2["targets"][0]["status"] == "failed"
    assert result2["aggregate"]["required_failed"] == 0
    assert result2["exit_code"] == 0


def test_expected_bugs_count_scoring_and_no_expectations(tmp_path):
    suite = _suite_dict([
        {"name": "more", "duration_min": 1, "expected_bugs": 2},
        {"name": "fewer", "duration_min": 1, "expected_bugs": 3},
        {"name": "unscored", "duration_min": 1},
    ])

    def runner(target, wd, dur):
        if target["name"] == "more":
            return _report(["asan-a", "asan-b", "asan-c"])
        if target["name"] == "fewer":
            return _report(["asan-a"])
        return _report([])

    result = run_suite(suite, tmp_path, runner=runner)
    more, fewer, unscored = result["targets"]
    assert more["scoring_mode"] == "count"
    assert (more["true_positives"], more["false_negatives"], more["false_positives"]) == (2, 0, 1)
    assert more["precision"] == pytest.approx(2 / 3)
    assert more["recall"] == pytest.approx(1.0)
    assert more["bug_count_ok"] is True
    assert more["status"] == "passed"
    assert (fewer["true_positives"], fewer["false_negatives"], fewer["false_positives"]) == (1, 2, 0)
    assert fewer["precision"] == pytest.approx(1.0)
    assert fewer["recall"] == pytest.approx(1 / 3)
    assert fewer["bug_count_ok"] is False
    assert fewer["status"] == "failed"
    assert unscored["scoring_mode"] == "none"
    assert unscored["precision"] == 1.0 and unscored["recall"] == 1.0
    assert unscored["status"] == "passed"
    assert result["exit_code"] == 1


def test_missing_report_exception_and_nonzero_exit_are_failed_entries(tmp_path):
    suite = _suite_dict([
        {"name": "missing", "duration_min": 1},
        {"name": "raises", "duration_min": 1},
        {"name": "nonzero", "duration_min": 1},
    ])

    def runner(target, wd, dur):
        if target["name"] == "missing":
            return {"error": "report missing", "returncode": 2}
        if target["name"] == "raises":
            raise RuntimeError("boom")
        return {"report": _report(["asan-heap-buffer-overflow"]), "returncode": 3}

    result = run_suite(suite, tmp_path, runner=runner)
    missing, raises, nonzero = result["targets"]
    assert missing["status"] == "failed"
    assert "report missing" in missing["error"]
    assert raises["status"] == "failed"
    assert "RuntimeError" in raises["error"]
    assert nonzero["status"] == "failed"
    assert "code 3" in nonzero["error"]
    assert nonzero["unique_bugs"] == 1
    assert result["aggregate"]["required_failed"] == 3
    assert result["exit_code"] == 1


def test_time_to_first_crash_from_artifact_mtime_and_runner_fields(tmp_path):
    artifact = tmp_path / "crash.bin"
    artifact.write_bytes(b"boom")
    started_at = time.time() - 100.0
    os.utime(artifact, (started_at + 3.25, started_at + 3.25))
    report = _report(["asan-heap-buffer-overflow"],
                     crashes=[{"class": "asan-heap-buffer-overflow",
                               "artifact": str(artifact)}])
    # No explicit time fields; score uses artifact mtime relative to started_at.
    scored = score_target(
        {"name": "t", "duration_min": 1, "engines": ["libfuzzer"]},
        report,
        {"started_at": started_at, "returncode": 0, "elapsed_sec": 10.0},
    )
    assert scored["time_to_first_crash_sec"] == pytest.approx(3.25, abs=0.05)
    # Explicit runner field takes precedence.
    scored2 = score_target(
        {"name": "t", "duration_min": 1},
        report,
        {"started_at": started_at, "time_to_first_crash_sec": 1.5},
    )
    assert scored2["time_to_first_crash_sec"] == 1.5
    # Explicit report/campaign field takes precedence too.
    report3 = dict(report)
    report3["campaign"] = dict(report["campaign"], first_crash_sec=2.0)
    scored3 = score_target({"name": "t", "duration_min": 1}, report3,
                           {"time_to_first_crash_sec": 1.5})
    assert scored3["time_to_first_crash_sec"] == 2.0
    # No crashes/time -> None.
    scored4 = score_target({"name": "t", "duration_min": 1},
                           _report([]), {"started_at": started_at})
    assert scored4["time_to_first_crash_sec"] is None


def test_run_suite_duration_scale_and_determinism(tmp_path):
    suite = _suite_dict([
        {"name": "b_target", "duration_min": 2,
         "expected": [{"class": "asan-heap-buffer-overflow"}]},
        {"name": "a_target", "duration_min": 1,
         "expected_bugs": 1},
    ], duration_min=1, engines=["libfuzzer"])
    calls = []

    def runner(target, wd, dur):
        calls.append((target["name"], dur))
        if target["name"] == "b_target":
            return {"report": _report(["asan-heap-buffer-overflow"], elapsed=4.0)}
        return {"report": _report(["asan-heap-buffer-overflow"], elapsed=2.0)}

    r1 = run_suite(suite, tmp_path / "w1", runner=runner, duration_scale=0.5)
    r2 = run_suite(suite, tmp_path / "w2", runner=runner, duration_scale=0.5)
    assert calls[:2] == [("b_target", 1.0), ("a_target", 0.5)]
    assert calls[2:] == calls[:2]
    # Suite order is preserved deterministically.
    assert [t["name"] for t in r1["targets"]] == ["b_target", "a_target"]
    assert r1["targets"][0]["duration_min"] == 1.0
    assert r1["targets"][1]["duration_min"] == 0.5
    assert json.dumps(r1, sort_keys=True) == json.dumps(r2, sort_keys=True)
    assert r1["aggregate"]["targets_total"] == 2
    assert r1["aggregate"]["targets_passed"] == 2
    assert r1["exit_code"] == 0
    for bad_scale in (0, -1, float("nan"), float("inf"), "2", True):
        with pytest.raises(SuiteError):
            run_suite(suite, tmp_path, runner=runner, duration_scale=bad_scale)


def test_report_writers_and_markdown_content(tmp_path):
    suite = _suite_dict([
        {"name": "demo", "duration_min": 1, "engines": ["libfuzzer"],
         "expected": [
             {"class": "asan-heap-buffer-overflow", "required": True},
             {"class": "asan-stack-buffer-overflow", "required": True},
         ]},
    ])
    report = _report(
        ["asan-heap-buffer-overflow", "asan-use-after-free"],
        elapsed=10.0, corpus=7, reached=12, pct=50.0,
        allocations={"libfuzzer": {"seconds": 10.0, "allocation_pct": 100.0,
                                   "slices": 2, "mean_reward": 0.4}},
    )
    report["time_to_first_crash_sec"] = 2.5
    result = run_suite(suite, tmp_path, runner=lambda t, w, d: {
        "report": report, "returncode": 0,
    })
    json_path = tmp_path / "out" / "bench.json"
    md_path = tmp_path / "out" / "bench.md"
    written = bench.write_report(result, json_path=json_path, md_path=md_path)
    assert Path(written["json"]) == json_path
    assert Path(written["md"]) == md_path
    parsed = json.loads(json_path.read_text(encoding="utf-8"))
    assert parsed["suite"]["name"] == "unit-suite"
    assert parsed["aggregate"]["targets_total"] == 1
    assert parsed["targets"][0]["matched_expected"] == ["asan-heap-buffer-overflow"]
    assert parsed["targets"][0]["missed_expected"] == ["asan-stack-buffer-overflow"]
    assert parsed["targets"][0]["unexpected_classes"] == ["asan-use-after-free"]
    md = md_path.read_text(encoding="utf-8")
    assert md == render_markdown(result)
    assert "AIFuzz Benchmark Report: unit-suite" in md
    assert "Suite score:" in md
    assert "demo" in md
    assert "asan-heap-buffer-overflow" in md
    assert "asan-stack-buffer-overflow" in md
    assert "asan-use-after-free" in md
    assert "Engine allocations: libfuzzer" in md
    assert "Precision" in md and "Recall" in md
    # JSON output is deterministic across repeated writes.
    json_path2 = tmp_path / "out" / "bench2.json"
    write_json_report(result, json_path2)
    assert json_path.read_bytes() == json_path2.read_bytes()
    # Markdown writer standalone works too.
    md2 = tmp_path / "out" / "bench2.md"
    write_markdown_report(result, md2)
    assert md2.read_text(encoding="utf-8") == md


def test_main_cli_success_failure_and_config_errors(tmp_path, monkeypatch):
    suite_path = _write_yaml(tmp_path / "suite.yaml", """
name: cli-suite
duration_min: 1
targets:
  - name: good
    expected:
      - class: asan-heap-buffer-overflow
        required: true
  - name: bad
    required: false
    expected:
      - class: asan-stack-buffer-overflow
        required: true
""")
    seen = []

    def fake_runner(target, workdir, duration_min):
        seen.append((target["name"], duration_min, Path(workdir).name))
        if target["name"] == "good":
            return {"report": _report(["asan-heap-buffer-overflow"])}
        return {"report": _report([])}

    monkeypatch.setattr(bench, "default_runner", fake_runner)
    json_out = tmp_path / "cli.json"
    md_out = tmp_path / "cli.md"
    rc = main(["--suite", str(suite_path), "--workdir", str(tmp_path / "wd"),
               "--json", str(json_out), "--md", str(md_out),
               "--duration-scale", "0.5"])
    assert rc == 0
    assert seen == [("good", 0.5, "good"), ("bad", 0.5, "bad")]
    assert json_out.is_file() and md_out.is_file()
    data = json.loads(json_out.read_text(encoding="utf-8"))
    assert data["aggregate"]["targets_passed"] == 1
    assert data["aggregate"]["targets_failed"] == 1
    assert data["aggregate"]["required_failed"] == 0

    # Required target failure returns 1.
    suite_req = _write_yaml(tmp_path / "suite_req.yaml", """
name: cli-req
duration_min: 1
targets:
  - name: good
    expected:
      - class: asan-stack-buffer-overflow
        required: true
""")
    rc = main(["--suite", str(suite_req), "--workdir", str(tmp_path / "wd2")])
    assert rc == 1

    # Suite config errors and bad duration scale return 2.
    bad_suite = _write_yaml(tmp_path / "bad.yaml", "targets: []\n")
    assert main(["--suite", str(bad_suite), "--workdir", str(tmp_path / "wd3")]) == 2
    assert main(["--suite", str(suite_path), "--workdir", str(tmp_path / "wd3"),
                 "--duration-scale", "0"]) == 2
    assert main(["--suite", str(tmp_path / "missing.yaml")]) == 2


def test_default_runner_invokes_campaign_and_reads_report(tmp_path, monkeypatch):
    target = {"name": "demo", "engines": ["libfuzzer", "aflplusplus"],
              "duration_min": 2.0, "scheduler": "adaptive", "slice_sec": 5.0,
              "fresh": True}
    captured = {}

    def fake_subprocess_run(cmd, **kwargs):
        captured["cmd"] = cmd
        captured["kwargs"] = kwargs
        json_idx = cmd.index("--json")
        report_path = Path(cmd[json_idx + 1])
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(json.dumps(_report(["asan-heap-buffer-overflow"])),
                               encoding="utf-8")
        return SimpleNamespace(returncode=0, stdout="ok", stderr="")

    monkeypatch.setattr(bench.subprocess, "run", fake_subprocess_run)
    result = default_runner(target, tmp_path / "wd", 2.0)
    cmd = captured["cmd"]
    assert cmd[:3] == [sys.executable, "-m", "aifuzz.campaign"]
    assert cmd[cmd.index("--target") + 1] == "demo"
    assert cmd[cmd.index("--duration") + 1] == "2.0"
    assert cmd[cmd.index("--engines") + 1] == "libfuzzer,aflplusplus"
    assert cmd[cmd.index("--scheduler") + 1] == "adaptive"
    assert cmd[cmd.index("--slice-sec") + 1] == "5.0"
    assert "--fresh" in cmd
    assert result["returncode"] == 0
    assert result["error"] is None
    assert result["report"]["unique_bugs"][0]["class"] == "asan-heap-buffer-overflow"
    assert isinstance(result["started_at"], float)
    assert result["report_path"].endswith("last_report.json")
    assert "PYTHONPATH" in captured["kwargs"]["env"]

    # Missing report is reported as an error and scored as a failed target.
    monkeypatch.setattr(bench.subprocess, "run", lambda cmd, **kw: SimpleNamespace(
        returncode=0, stdout="", stderr=""))
    missing = default_runner({"name": "demo"}, tmp_path / "wd_missing", 1.0)
    assert missing["report"] is None
    assert "report missing" in missing["error"]
    suite = _suite_dict([{"name": "demo", "duration_min": 1}])
    scored = run_suite(suite, tmp_path / "wd_suite", runner=default_runner)
    assert scored["targets"][0]["status"] == "failed"
    assert "report missing" in scored["targets"][0]["error"]
