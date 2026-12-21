import json
import math
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from aifuzz import scheduler as sch  # noqa: E402
from aifuzz.scheduler import (  # noqa: E402
    AdaptiveScheduler,
    EngineScheduler,
    Scheduler,
    compute_reward,
    reward_from_metrics,
)


def test_aliases_and_basic_constructor():
    assert Scheduler is EngineScheduler
    assert AdaptiveScheduler is EngineScheduler
    assert sch.UCBScheduler is EngineScheduler
    s = EngineScheduler(["libfuzzer", "aflplusplus"], seed=42,
                        min_slice_sec=2, max_slice_sec=8, decay=0.9)
    assert s.engine_names == ["libfuzzer", "aflplusplus"]
    state = s.state()
    assert state["engine_names"] == ["libfuzzer", "aflplusplus"]
    assert state["total_slices"] == 0
    assert state["total_seconds"] == 0.0
    assert state["config"]["decay"] == 0.9
    json.dumps(state, allow_nan=False)


def test_unvisited_explored_before_repeats_and_seed_determinism():
    engines = ["libfuzzer", "aflplusplus", "honggfuzz"]
    s1 = EngineScheduler(engines, seed=7, min_slice_sec=1, max_slice_sec=4)
    s2 = EngineScheduler(engines, seed=7, min_slice_sec=1, max_slice_sec=4)
    seq1, seq2 = [], []
    for i in range(9):
        e1 = s1.select()
        e2 = s2.select()
        seq1.append(e1)
        seq2.append(e2)
        assert e1 == e2
        reward = {"libfuzzer": 0.7, "aflplusplus": 0.4, "honggfuzz": 0.2}[e1]
        s1.update(e1, reward, 1.5, meta={"i": i})
        s2.update(e2, reward, 1.5, meta={"i": i})
    assert seq1[:3] == seq2[:3]
    assert set(seq1[:3]) == set(engines)
    assert s1.state() == s2.state()
    # Same seed and same update history reproduces the exact state and summary.
    assert s1.summary() == s2.summary()


def test_deterministic_tie_break_and_available_filter():
    s = EngineScheduler(["a", "b", "c"], seed="seed-1")
    first = s.select()
    assert first in {"a", "b", "c"}
    assert s.select() == first  # select() is side-effect free
    assert s.select(available=["b"]) == "b"
    s.update(first, 0.5, 1.0)
    assert s.select(available=["b", "c"]) in {"b", "c"}
    # Available subset never returns excluded engines.
    for _ in range(5):
        assert s.select(available=["c"]) == "c"


def test_exploration_picks_under_sampled_engine_and_exploitation_picks_winner():
    # Default exploration: a well-rewarded arm does not starve a newly tried arm.
    s = EngineScheduler(["a", "b"], seed=3, decay=1.0)
    for _ in range(5):
        s.update("a", 1.0, 1.0)
    s.update("b", 0.0, 1.0)
    assert s.select() == "b"

    # Low exploration: clearly better arm is exploited.
    s2 = EngineScheduler(["a", "b"], seed=3, decay=1.0, exploration=0.01)
    for _ in range(6):
        s2.update("a", 1.0, 1.0)
        s2.update("b", 0.0, 1.0)
    picks = [s2.select() for _ in range(10)]
    assert picks.count("a") == 10

    # Simulated adaptive loop allocates more slices to the rewarding engine.
    s3 = EngineScheduler(["good", "bad"], seed=5, decay=1.0)
    counts = {"good": 0, "bad": 0}
    for _ in range(40):
        engine = s3.select()
        counts[engine] += 1
        s3.update(engine, 0.9 if engine == "good" else 0.05, 1.0)
    assert counts["good"] > counts["bad"]
    assert counts["good"] + counts["bad"] == 40


def test_reward_is_bounded_monotonic_and_finite():
    assert compute_reward(0, 0, 0, 10) == 0.0
    base = compute_reward(coverage_gain=5, crashes=1, execs=1000, seconds=10)
    assert 0.0 <= base <= 1.0 and math.isfinite(base)
    assert reward_from_metrics is compute_reward
    assert compute_reward(coverage_delta=20, crashes=1, execs=1000, seconds=10) > base
    assert compute_reward(coverage_gain=5, crash_count=3, execs=1000, seconds=10) > base
    assert compute_reward(coverage_gain=5, crashes=1, execs=9000, seconds=10) > base
    huge = compute_reward(coverage_gain=1e12, crashes=1e9, execs=1e15, seconds=0.001)
    assert 0.0 <= huge <= 1.0 and math.isfinite(huge)
    # Missing execs contributes zero throughput but stays bounded/finite.
    r = compute_reward(coverage_gain=2, crashes=0, seconds=4)
    assert 0.0 <= r <= 1.0 and math.isfinite(r)


def test_update_state_decay_allocations_and_slice_bounds():
    s = EngineScheduler(["a", "b"], seed=1, min_slice_sec=2,
                        max_slice_sec=10, decay=0.5)
    assert s.slice_seconds("a") == pytest.approx(2.0)
    s.update("a", 0.8, 2.0, meta={"note": "first"})
    s.update("a", 0.4, 4.0, meta={"note": "second"})
    st = s.state()
    assert st["engines"]["a"]["pulls"] == 2
    assert st["engines"]["a"]["total_seconds"] == 6.0
    assert st["engines"]["a"]["total_reward"] == pytest.approx(1.2)
    # decayed_reward = (0.8*0.5 + 0.4) = 0.8; decayed_pulls = (1*0.5 + 1) = 1.5
    assert st["engines"]["a"]["decayed_reward"] == pytest.approx(0.8)
    assert st["engines"]["a"]["decayed_pulls"] == pytest.approx(1.5)
    assert st["engines"]["a"]["mean_reward"] == pytest.approx(0.8 / 1.5)
    assert st["engines"]["a"]["last_meta"] == {"note": "second"}
    assert st["allocations"]["a"]["seconds"] == 6.0
    assert st["allocations"]["a"]["allocation_pct"] == 100.0
    assert st["total_slices"] == 2
    assert st["total_seconds"] == 6.0
    slice_a = s.slice_seconds("a")
    assert 2.0 <= slice_a <= 10.0
    assert slice_a > 2.0
    assert s.slice_seconds("b") == pytest.approx(2.0)
    assert 2.0 <= s.slice_seconds() <= 10.0

    s.update("b", 0.2, 2.0)
    st = s.state()
    # Updating b decays a's discounted sums too.
    assert st["engines"]["a"]["decayed_reward"] == pytest.approx(0.4)
    assert st["engines"]["a"]["decayed_pulls"] == pytest.approx(0.75)
    assert st["engines"]["b"]["total_reward"] == pytest.approx(0.2)
    assert st["allocations"]["a"]["allocation_pct"] == pytest.approx(75.0)
    assert st["allocations"]["b"]["allocation_pct"] == pytest.approx(25.0)
    json.dumps(st, allow_nan=False)
    summary = s.summary()
    assert isinstance(summary, str)
    assert "a" in summary and "b" in summary and "slices=3" in summary

    # Fixed min == max slice duration is respected.
    fixed = EngineScheduler(["x"], min_slice_sec=5, max_slice_sec=5)
    assert fixed.slice_seconds("x") == 5.0
    assert fixed.next_slice() == {"engine": "x", "seconds": 5.0}


def test_update_accepts_metric_mapping_and_clamps_reward():
    s = EngineScheduler(["a"])
    s.update("a", {"coverage_gain": 10, "crashes": 1, "execs": 500}, 10.0)
    st = s.state()
    assert st["engines"]["a"]["pulls"] == 1
    assert 0.0 <= st["engines"]["a"]["last_reward"] <= 1.0
    s.update("a", 99.0, 1.0)
    assert s.state()["engines"]["a"]["last_reward"] == 1.0


@pytest.mark.parametrize("kwargs", [
    {"engines": []},
    {"engines": "abc"},
    {"engines": ["a", "a"]},
    {"engines": ["a", ""]},
    {"engines": ["a"], "seed": 1.5},
    {"engines": ["a"], "min_slice_sec": 0},
    {"engines": ["a"], "min_slice_sec": float("nan")},
    {"engines": ["a"], "min_slice_sec": 10, "max_slice_sec": 5},
    {"engines": ["a"], "decay": 0},
    {"engines": ["a"], "decay": 1.5},
    {"engines": ["a"], "decay": float("inf")},
    {"engines": ["a"], "exploration": -1},
])
def test_invalid_constructor_inputs(kwargs):
    with pytest.raises(ValueError):
        EngineScheduler(**kwargs)


def test_invalid_select_and_update_inputs():
    s = EngineScheduler(["a", "b"])
    with pytest.raises(ValueError):
        s.select(available=[])
    with pytest.raises(ValueError):
        s.select(available=["unknown"])
    with pytest.raises(ValueError):
        s.select(available="a")
    with pytest.raises(ValueError):
        s.select(available=[1])
    with pytest.raises(ValueError):
        s.slice_seconds("unknown")
    for bad_reward in (-0.1, float("nan"), float("inf"), "high", True):
        with pytest.raises(ValueError):
            s.update("a", bad_reward, 1.0)
    for bad_seconds in (0, -1, float("nan"), float("inf"), True, "1"):
        with pytest.raises(ValueError):
            s.update("a", 0.5, bad_seconds)
    with pytest.raises(ValueError):
        s.update("unknown", 0.5, 1.0)
    with pytest.raises(ValueError):
        s.update("a", 0.5, 1.0, meta=["not", "mapping"])
    with pytest.raises(ValueError):
        s.update("a", 0.5, 1.0, meta={"bad": float("nan")})
    with pytest.raises(ValueError):
        s.update("a", 0.5, 1.0, meta={"bad": object()})
    with pytest.raises(ValueError):
        s.update("a", {"bogus": 1}, 1.0)
    # Failed updates must not change state.
    assert s.state()["total_slices"] == 0


def test_run_adaptive_slices_fake_clock_and_metrics():
    from aifuzz import campaign as camp

    def make_runner(now):
        def runner(ctx):
            now[0] += ctx["seconds"]
            if ctx["engine"] == "a":
                return {"seconds": ctx["seconds"], "coverage_gain": 2,
                        "crashes": 1, "execs": 100,
                        "meta": {"slice": ctx["slice_index"]}}
            return {"seconds": ctx["seconds"], "coverage_gain": 0,
                    "crashes": 0, "execs": 10,
                    "meta": {"slice": ctx["slice_index"]}}

        return runner

    results = []
    for _ in range(2):
        s = EngineScheduler(["a", "b"], seed=11, min_slice_sec=1,
                            max_slice_sec=1, decay=0.9)
        now = [0.0]
        res = camp.run_adaptive_slices(s, make_runner(now), total_sec=6,
                                       clock=lambda: now[0])
        results.append(res)
        assert res["elapsed_sec"] == pytest.approx(6.0)
        assert len(res["slices"]) == 6
        assert res["coverage_reached"] == pytest.approx(
            sum(x["coverage_gain"] for x in res["slices"]))
        assert sum(x["seconds"] for x in res["slices"]) == pytest.approx(6.0)
        assert set(res["scheduler"]["allocations"]) == {"a", "b"}
        assert res["scheduler"]["total_slices"] == 6
        assert all(x["reward"] > 0 for x in res["slices"])
        # Engine a produces coverage/crashes, so it should get more time.
        assert res["scheduler"]["allocations"]["a"]["slices"] >= \
            res["scheduler"]["allocations"]["b"]["slices"]
        assert "a" in s.summary()
    assert json.dumps(results[0], sort_keys=True) == json.dumps(results[1], sort_keys=True)

    with pytest.raises(ValueError):
        camp.run_adaptive_slices(EngineScheduler(["a"]), lambda ctx: 42, 1)
    with pytest.raises(ValueError):
        camp.run_adaptive_slices(EngineScheduler(["a"]), lambda ctx: {}, 0)


def test_campaign_adaptive_injected_runner_and_cli_flags(tmp_path, monkeypatch):
    from aifuzz import campaign as camp

    calls = []

    def fake_slice(ctx):
        calls.append(dict(ctx))
        idx = ctx["slice_index"]
        result = {
            "seconds": ctx["seconds"],
            "coverage_gain": 1 if idx == 0 else 0,
            "crashes": 1 if idx == 1 else 0,
            "execs": 50,
            "meta": {"slice": idx},
        }
        if idx == 1:
            result["crash_records"] = [{
                "class": "asan-heap-buffer-overflow",
                "stack_hash": "deadbeef",
                "artifact": "art1",
            }]
            result["crash_events"] = [{
                "class": "asan-heap-buffer-overflow",
                "stack_hash": "deadbeef",
                "artifact": "art1",
            }]
            result["crash_files"] = 1
        if idx == 0:
            result["coverage"] = {"reached": 10, "pct": 25.0}
        return result

    report_path = tmp_path / "adaptive_report.json"
    rc = camp.run_campaign(
        "chunked_format", 0.05, ["libfuzzer", "aflplusplus"],
        str(tmp_path), 5, True, str(report_path),
        scheduler="adaptive", slice_sec=1.0, slice_runner=fake_slice)
    assert rc == 0
    report = json.loads(report_path.read_text(encoding="utf-8"))
    c = report["campaign"]
    assert c["scheduler_mode"] == "adaptive"
    assert c["slice_sec"] == 1.0
    sched = c["scheduler"]
    assert sched["mode"] == "adaptive"
    assert set(sched["allocations"]) == {"libfuzzer", "aflplusplus"}
    assert len(sched["slices"]) == 3
    assert sched["total_slices"] == 3
    assert all(s["seconds"] <= 1.0 for s in sched["slices"])
    assert sched["allocations"]["libfuzzer"]["slices"] + \
        sched["allocations"]["aflplusplus"]["slices"] == 3
    assert report["unique_bugs"][0]["class"] == "asan-heap-buffer-overflow"
    assert len(report["crashes"]) == 1
    assert report["engine_stats"]["libfuzzer"]["slices"] >= 1
    assert (tmp_path / "chunked_format" / "latest_corpus").is_dir()
    # Injected runner contexts carry scheduling fields and are bounded.
    assert [c["slice_index"] for c in calls] == [0, 1, 2]
    assert all(c["seconds"] <= 1.0 for c in calls)

    captured = {}

    def fake_run_campaign(*args, **kwargs):
        captured["args"] = args
        captured["kwargs"] = kwargs
        return 0

    monkeypatch.setattr(camp, "run_campaign", fake_run_campaign)
    assert camp.main(["--target", "kv_config", "--duration", "0.1"]) == 0
    assert captured["kwargs"]["scheduler"] == "parallel"
    assert captured["kwargs"]["slice_sec"] == 30.0
    assert camp.main(["--target", "kv_config", "--duration", "0.1",
                      "--scheduler", "adaptive", "--slice-sec", "5"]) == 0
    assert captured["kwargs"]["scheduler"] == "adaptive"
    assert captured["kwargs"]["slice_sec"] == 5.0
    with pytest.raises(SystemExit):
        camp.main(["--target", "kv_config", "--duration", "0.1",
                   "--scheduler", "bogus"])


@pytest.mark.parametrize("kwargs", [
    {"coverage_gain": -1},
    {"coverage_gain": float("nan")},
    {"crashes": -1},
    {"crashes": float("inf")},
    {"execs": -5},
    {"seconds": 0},
    {"seconds": -2},
    {"seconds": float("nan")},
    {"throughput": -1},
    {"throughput": float("nan")},
    {"coverage_weight": 0, "crash_weight": 0, "throughput_weight": 0},
    {"throughput_scale": 0},
])
def test_invalid_reward_inputs(kwargs):
    with pytest.raises(ValueError):
        compute_reward(**kwargs)
