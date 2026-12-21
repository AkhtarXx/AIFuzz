#!/usr/bin/env python3
"""Reproducible benchmark / evaluation harness with ground-truth scoring.

A benchmark suite is a YAML or JSON document describing targets, engines,
durations, and expected crash classes (or an expected bug count) per target::

    name: benchmark_self_test
    duration_min: 1
    engines: [libfuzzer]
    targets:
      - name: kv_config
        expected:
          - class: asan-heap-buffer-overflow
            required: true

The runner abstraction :func:`run_suite` accepts an injectable ``runner``
callable ``runner(target, workdir, duration_min) -> mapping``.  The mapping may
contain ``report`` (a parsed campaign report or a path to one), ``returncode``,
``elapsed_sec``, ``started_at``, ``time_to_first_crash_sec`` and ``error``; a
campaign report mapping may also be returned directly.  When ``runner`` is
omitted, :func:`default_runner` invokes
``python -m aifuzz.campaign`` in a subprocess and reads the JSON report written
to ``workdir/campaign_report.json`` (falling back to
``workdir/<target>/last_report.json``).

Scoring
-------
For each target:

* ``expected`` classes produce class-based true positives (matched), false
  negatives (missed) and false positives (unexpected classes), plus
  precision/recall/F1.
* If no ``expected`` classes are declared but ``expected_bugs`` is set, bug
  count ground truth is used: matched = min(found, expected), false negatives =
  missing bugs, false positives = extra unique bugs. ``expected_bugs: 0``
  requires zero bugs (any found bug is a false positive and fails the target).
* Required expectations (classes with ``required: true`` by default, or
  ``expected_bugs``) must be satisfied for the target to pass.  A target with
  no expectations passes as long as the campaign run itself succeeded.

Exit codes from :func:`main`: ``0`` when every required target passed, ``1``
when at least one required target failed (missing target/report, non-zero
campaign exit, or unmet required expectations), and ``2`` on suite
configuration/load errors (including an invalid ``--duration-scale``).
Non-required targets (``required: false``) are scored and reported but do not
make the suite exit non-zero.

The aggregate suite score is a bounded 0-100 value combining micro recall
(50%), micro precision (30%) and average coverage percentage (20%).
"""
from __future__ import annotations

import argparse
import copy
import json
import math
import os
import subprocess
import sys
import time
from collections.abc import Mapping
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BENCHMARK_SCHEMA = "aifuzz.benchmark.v1"

try:
    from .common import load_yaml_file
except Exception:  # pragma: no cover
    load_yaml_file = None

__all__ = [
    "SuiteError",
    "BenchmarkError",
    "load_suite",
    "run_suite",
    "default_runner",
    "score_target",
    "aggregate_results",
    "render_markdown",
    "BENCHMARK_SCHEMA",
    "write_json_report",
    "write_markdown_report",
    "write_report",
    "main",
]

SUITE_SCORE_WEIGHTS = {
    "recall": 0.5,
    "precision": 0.3,
    "coverage": 0.2,
}
DEFAULT_EXPLORATION_SCORE_WEIGHTS = SUITE_SCORE_WEIGHTS


class SuiteError(ValueError):
    """Raised when a benchmark suite is malformed or cannot be loaded."""


BenchmarkError = SuiteError


def _is_number(value):
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _positive_number(name, value):
    if not _is_number(value):
        raise SuiteError("%s must be a finite positive number" % name)
    value = float(value)
    if not math.isfinite(value) or value <= 0.0:
        raise SuiteError("%s must be a finite positive number" % name)
    return value


def _finite_optional_number(value):
    if _is_number(value) and math.isfinite(float(value)):
        return float(value)
    return None


def _safe_name(name):
    if (not isinstance(name, str) or not name.strip() or "/" in name
            or "\\" in name or ".." in name or Path(name).is_absolute()
            or name in (".", "..")):
        raise SuiteError("invalid target name: %r" % (name,))
    return name


def _normalize_engines(value, where):
    if value is None:
        return None
    if isinstance(value, str):
        parts = [p.strip() for p in value.split(",") if p.strip()]
        if not parts:
            raise SuiteError("%s engines must not be empty" % where)
        return parts
    if not isinstance(value, (list, tuple)):
        raise SuiteError("%s engines must be a list of engine names" % where)
    out = []
    for item in value:
        if not isinstance(item, str) or not item.strip():
            raise SuiteError("%s engines must contain non-empty strings" % where)
        if item not in out:
            out.append(item)
    if not out:
        raise SuiteError("%s engines must not be empty" % where)
    return out


def _normalize_expected(value, where):
    if value is None:
        return []
    if not isinstance(value, (list, tuple)):
        raise SuiteError("%s expected must be a list" % where)
    merged = {}
    order = []
    for idx, entry in enumerate(value):
        if isinstance(entry, str):
            cls = entry.strip()
            required = True
        elif isinstance(entry, Mapping):
            raw_cls = entry.get("class", entry.get("crash_class"))
            if not isinstance(raw_cls, str) or not raw_cls.strip():
                raise SuiteError("%s expected[%d].class must be a non-empty string"
                                 % (where, idx))
            cls = raw_cls.strip()
            required = entry.get("required", True)
            if not isinstance(required, bool):
                raise SuiteError("%s expected[%d].required must be a boolean"
                                 % (where, idx))
        else:
            raise SuiteError("%s expected[%d] must be a string or mapping"
                             % (where, idx))
        if not cls:
            raise SuiteError("%s expected[%d].class must be a non-empty string"
                             % (where, idx))
        if cls not in merged:
            merged[cls] = required
            order.append(cls)
        else:
            merged[cls] = bool(merged[cls] or required)
    return [{"class": cls, "required": merged[cls]} for cls in order]


def _normalize_suite(raw, source=None):
    if not isinstance(raw, Mapping):
        raise SuiteError("suite must be a mapping/object")
    name = raw.get("name", "benchmark")
    if not isinstance(name, str) or not name.strip():
        raise SuiteError("suite name must be a non-empty string")
    description = raw.get("description", "")
    if description is None:
        description = ""
    if not isinstance(description, str):
        raise SuiteError("suite description must be a string")

    suite_duration = raw.get("duration_min", raw.get("duration"))
    if suite_duration is not None:
        suite_duration = _positive_number("duration_min", suite_duration)
    suite_engines = _normalize_engines(raw.get("engines"), "suite")

    targets_raw = raw.get("targets")
    if not isinstance(targets_raw, (list, tuple)) or not targets_raw:
        raise SuiteError("suite targets must be a non-empty list")

    targets = []
    seen_names = set()
    for idx, item in enumerate(targets_raw):
        where = "targets[%d]" % idx
        if not isinstance(item, Mapping):
            raise SuiteError("%s must be a mapping" % where)
        tname = _safe_name(item.get("name"))
        if tname in seen_names:
            raise SuiteError("duplicate target name: %s" % tname)
        seen_names.add(tname)
        engines = _normalize_engines(item.get("engines"), where)
        if engines is None:
            engines = list(suite_engines) if suite_engines is not None else None
        duration = item.get("duration_min", item.get("duration", suite_duration))
        if duration is None:
            raise SuiteError("%s is missing duration_min (and no suite default)"
                             % where)
        duration = _positive_number("%s.duration_min" % where, duration)
        expected = _normalize_expected(item.get("expected"), where)
        expected_bugs = item.get("expected_bugs")
        if expected_bugs is not None:
            if (isinstance(expected_bugs, bool)
                    or not isinstance(expected_bugs, int) or expected_bugs < 0):
                raise SuiteError("%s.expected_bugs must be a non-negative integer"
                                 % where)
        required = item.get("required", True)
        if not isinstance(required, bool):
            raise SuiteError("%s.required must be a boolean" % where)
        scheduler = item.get("scheduler")
        if scheduler is not None and scheduler not in ("parallel", "adaptive"):
            raise SuiteError("%s.scheduler must be 'parallel' or 'adaptive'"
                             % where)
        slice_sec = item.get("slice_sec")
        if slice_sec is not None:
            slice_sec = _positive_number("%s.slice_sec" % where, slice_sec)
        cov_sample = item.get("cov_sample")
        if cov_sample is not None:
            cov_sample = _positive_number("%s.cov_sample" % where, cov_sample)
        fresh = item.get("fresh", True)
        if not isinstance(fresh, bool):
            raise SuiteError("%s.fresh must be a boolean" % where)
        target = {
            "name": tname,
            "engines": engines,
            "duration_min": duration,
            "expected": expected,
            "expected_bugs": expected_bugs,
            "required": required,
            "scheduler": scheduler,
            "slice_sec": slice_sec,
            "cov_sample": cov_sample,
            "fresh": fresh,
        }
        targets.append(target)

    return {
        "name": name,
        "description": description,
        "duration_min": suite_duration,
        "engines": suite_engines,
        "targets": targets,
        "source": str(source) if source is not None else None,
    }


def load_suite(path):
    """Load and validate a YAML or JSON benchmark suite file."""
    path = Path(path)
    if not path.is_file():
        raise SuiteError("suite file not found: %s" % path)
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise SuiteError("cannot read suite file %s: %s" % (path, exc))
    suffix = path.suffix.lower()
    try:
        if suffix == ".json":
            raw = json.loads(text)
        elif suffix in (".yaml", ".yml"):
            if load_yaml_file is not None:
                raw = load_yaml_file(path)
            else:  # pragma: no cover
                import yaml
                raw = yaml.safe_load(text)
        else:
            try:
                raw = json.loads(text)
            except ValueError:
                if load_yaml_file is not None:
                    raw = load_yaml_file(path)
                else:  # pragma: no cover
                    import yaml
                    raw = yaml.safe_load(text)
    except Exception as exc:
        raise SuiteError("cannot parse suite file %s: %s" % (path, exc))
    return _normalize_suite(raw, source=path)


def _load_report_value(report, base_dir=None):
    if report is None:
        return None
    if isinstance(report, Mapping):
        return copy.deepcopy(dict(report))
    if isinstance(report, (str, Path)):
        p = Path(report)
        if not p.is_absolute() and base_dir is not None:
            p = Path(base_dir) / p
        if not p.is_file():
            raise ValueError("report file not found: %s" % p)
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise ValueError("cannot read report %s: %s" % (p, exc))
        if not isinstance(data, Mapping):
            raise ValueError("report %s is not a JSON object" % p)
        return dict(data)
    raise ValueError("runner report must be a mapping or path, got %s"
                     % type(report).__name__)


def _normalize_runner_result(raw, call_wall=0.0):
    meta = {
        "returncode": None,
        "elapsed_sec": call_wall if call_wall > 0 else None,
        "started_at": None,
        "time_to_first_crash_sec": None,
        "error": None,
        "report": None,
    }
    if raw is None:
        meta["error"] = "runner returned no result"
        return meta
    if not isinstance(raw, Mapping):
        meta["error"] = "runner must return a mapping, got %s" % type(raw).__name__
        return meta
    meta.update(dict(raw))
    if "report" not in raw and "report_path" not in raw:
        report_keys = ("campaign", "unique_bugs", "final_coverage",
                       "engine_stats", "corpus", "crashes")
        if any(k in raw for k in report_keys):
            meta["report"] = dict(raw)
            if meta.get("returncode") is None:
                meta["returncode"] = 0
            return meta
    report = raw.get("report")
    if report is None and raw.get("report_path") is not None:
        report = raw.get("report_path")
    try:
        meta["report"] = _load_report_value(report)
    except ValueError as exc:
        if meta.get("error") is None:
            meta["error"] = str(exc)
        meta["report"] = None
    return meta


def default_runner(target, workdir, duration_min):
    """Run one benchmark target via ``python -m aifuzz.campaign``.

    The campaign report is read from ``workdir/last_report.json`` (also passed
    explicitly via ``--json``).  Returns a result mapping with ``report``,
    ``returncode``, ``elapsed_sec``, ``started_at``, ``report_path``, ``stdout``
    and ``stderr`` (tails), and ``error`` when the report is missing.
    """
    workdir = Path(workdir)
    workdir.mkdir(parents=True, exist_ok=True)
    report_path = workdir / "last_report.json"
    cmd = [
        sys.executable, "-m", "aifuzz.campaign",
        "--target", target["name"],
        "--duration", str(duration_min),
        "--workdir", str(workdir),
        "--json", str(report_path),
    ]
    engines = target.get("engines")
    if engines:
        cmd += ["--engines", ",".join(engines)]
    if target.get("scheduler"):
        cmd += ["--scheduler", str(target["scheduler"])]
    if target.get("slice_sec") is not None:
        cmd += ["--slice-sec", str(target["slice_sec"])]
    if target.get("cov_sample") is not None:
        cmd += ["--cov-sample", str(target["cov_sample"])]
    if target.get("fresh", True):
        cmd += ["--fresh"]

    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT) + os.pathsep + env.get("PYTHONPATH", "")
    timeout = max(60.0, float(duration_min) * 60.0 + 600.0)
    started_at = time.time()
    result = {
        "report": None,
        "report_path": str(report_path),
        "returncode": None,
        "elapsed_sec": 0.0,
        "started_at": started_at,
        "stdout": "",
        "stderr": "",
        "error": None,
    }
    try:
        r = subprocess.run(cmd, cwd=str(ROOT), env=env, capture_output=True,
                           text=True, encoding="utf-8", errors="replace",
                           timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        result["elapsed_sec"] = round(time.time() - started_at, 3)
        result["returncode"] = -1
        result["error"] = "campaign timed out after %.0fs" % timeout
        result["stdout"] = (exc.stdout or "")[-2000:] if isinstance(exc.stdout, str) else ""
        result["stderr"] = (exc.stderr or "")[-2000:] if isinstance(exc.stderr, str) else ""
        return result
    except OSError as exc:
        result["elapsed_sec"] = round(time.time() - started_at, 3)
        result["returncode"] = -1
        result["error"] = "campaign launch failed: %s" % exc
        return result
    result["elapsed_sec"] = round(time.time() - started_at, 3)
    result["returncode"] = r.returncode
    result["stdout"] = (r.stdout or "")[-2000:]
    result["stderr"] = (r.stderr or "")[-2000:]
    candidates = [report_path,
                  workdir / target["name"] / "last_report.json"]
    found_path = next((p for p in candidates if p.is_file()), None)
    if found_path is not None:
        result["report_path"] = str(found_path)
        try:
            data = json.loads(found_path.read_text(encoding="utf-8"))
            if isinstance(data, Mapping):
                result["report"] = dict(data)
            else:
                result["error"] = "report is not a JSON object: %s" % found_path
        except (OSError, ValueError) as exc:
            result["error"] = "cannot parse report %s: %s" % (found_path, exc)
    else:
        result["error"] = "report missing: %s" % report_path
    return result


def _extract_bugs(report):
    raw = report.get("unique_bugs")
    if isinstance(raw, list):
        bugs = []
        for item in raw:
            if isinstance(item, Mapping):
                bugs.append(dict(item))
            elif isinstance(item, str):
                bugs.append({"class": item})
        return bugs
    crashes = report.get("crashes")
    if isinstance(crashes, list):
        bugs = []
        seen = set()
        for item in crashes:
            if not isinstance(item, Mapping):
                continue
            key = item.get("stack_hash")
            if key is None:
                key = (item.get("class"), tuple(item.get("top_frames") or []))
            if key in seen:
                continue
            seen.add(key)
            bugs.append(dict(item))
        return bugs
    return []


def _extract_coverage(report):
    final_cov = report.get("final_coverage")
    reached = None
    pct = None
    total = None
    if isinstance(final_cov, Mapping):
        af = final_cov.get("all_functions")
        src = af if isinstance(af, Mapping) else final_cov
        reached = _finite_optional_number(src.get("reached"))
        pct = _finite_optional_number(src.get("pct"))
        total = _finite_optional_number(src.get("total"))
        if pct is None and reached is not None and total is not None and total > 0:
            pct = round(reached / total * 100.0, 2)
    return reached, pct, total


def _extract_corpus_size(report):
    corpus = report.get("corpus")
    value = None
    if isinstance(corpus, Mapping):
        for key in ("final_files", "minimized_files", "corpus_size", "files"):
            if _is_number(corpus.get(key)):
                value = corpus.get(key)
                break
    if value is None and _is_number(report.get("corpus_size")):
        value = report.get("corpus_size")
    if value is None:
        return 0
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def _extract_engine_info(report):
    campaign = report.get("campaign")
    campaign = campaign if isinstance(campaign, Mapping) else {}
    scheduler = campaign.get("scheduler")
    allocations = {}
    scheduler_mode = campaign.get("scheduler_mode")
    if isinstance(scheduler, Mapping):
        if isinstance(scheduler.get("allocations"), Mapping):
            allocations = copy.deepcopy(dict(scheduler["allocations"]))
        elif isinstance(scheduler.get("engines"), Mapping):
            for name, stats in scheduler["engines"].items():
                if isinstance(stats, Mapping):
                    allocations[name] = {
                        "seconds": stats.get("total_seconds", stats.get("seconds", 0.0)),
                        "slices": stats.get("pulls", stats.get("slices", 0)),
                        "mean_reward": stats.get("mean_reward", 0.0),
                    }
        if scheduler.get("mode") is not None:
            scheduler_mode = scheduler.get("mode")
    engine_stats = report.get("engine_stats")
    if not isinstance(engine_stats, Mapping):
        engine_stats = {}
    else:
        engine_stats = copy.deepcopy(dict(engine_stats))
    if not allocations:
        for name, stats in engine_stats.items():
            if isinstance(stats, Mapping) and any(
                    k in stats for k in ("seconds", "allocation_pct", "slices")):
                allocations[name] = {
                    "seconds": stats.get("seconds", 0.0),
                    "allocation_pct": stats.get("allocation_pct", 0.0),
                    "slices": stats.get("slices", 0),
                    "mean_reward": stats.get("mean_reward", 0.0),
                }
    return allocations, engine_stats, scheduler_mode


def _explicit_time_to_crash(mapping):
    if not isinstance(mapping, Mapping):
        return None
    for key in ("time_to_first_crash_sec", "first_crash_sec",
                "time_to_first_crash", "ttfc_sec"):
        value = _finite_optional_number(mapping.get(key))
        if value is not None and value >= 0.0:
            return value
    return None


def _time_to_first_crash(report, runner_meta, bugs):
    for source in (report, report.get("campaign"), runner_meta):
        value = _explicit_time_to_crash(source)
        if value is not None:
            return round(value, 3)
    crash_entries = []
    for key in ("crashes", "unique_bugs"):
        raw = report.get(key)
        if isinstance(raw, list):
            crash_entries += [x for x in raw if isinstance(x, Mapping)]
    for entry in crash_entries:
        for key in ("time_to_first_crash_sec", "found_at_sec", "time_sec",
                    "elapsed_sec", "time_to_crash_sec", "t_sec"):
            value = _finite_optional_number(entry.get(key))
            if value is not None and value >= 0.0:
                return round(value, 3)
    started_at = None
    for source in (runner_meta, report, report.get("campaign")):
        if isinstance(source, Mapping):
            value = _finite_optional_number(source.get("started_at"))
            if value is not None and value > 0:
                started_at = value
                break
    if started_at is None:
        return None
    paths = []
    campaign = report.get("campaign")
    campaign = campaign if isinstance(campaign, Mapping) else {}
    campaign_dir = report.get("campaign_dir")
    for entry in crash_entries + bugs:
        artifact = entry.get("artifact") or entry.get("path")
        if isinstance(artifact, (str, Path)):
            p = Path(artifact)
            if not p.is_absolute() and isinstance(campaign_dir, str):
                p = Path(campaign_dir) / p
            paths.append(p)
    if not paths and isinstance(campaign_dir, str):
        crash_root = Path(campaign_dir) / "crashes"
        if crash_root.is_dir():
            try:
                paths = [p for p in crash_root.rglob("*") if p.is_file()]
            except OSError:
                paths = []
    mtimes = []
    for p in paths:
        try:
            if p.is_file():
                mtimes.append(p.stat().st_mtime)
        except OSError:
            continue
    if not mtimes:
        return None
    delta = max(0.0, min(mtimes) - float(started_at))
    if not math.isfinite(delta):
        return None
    return round(delta, 3)


def _round6(value):
    if value is None:
        return None
    if not math.isfinite(float(value)):
        return 0.0
    return round(float(value), 6)


def score_target(target, report, runner_meta=None):
    """Score one target report against its ground-truth expectations."""
    runner_meta = runner_meta if isinstance(runner_meta, Mapping) else {}
    report = report if isinstance(report, Mapping) else {}
    expected_entries = target.get("expected") or []
    expected_classes = sorted({e["class"] for e in expected_entries})
    required_classes = sorted({e["class"] for e in expected_entries
                               if e.get("required", True)})
    expected_bugs = target.get("expected_bugs")
    bugs = _extract_bugs(report)
    found_classes = sorted({str(b.get("class")).strip()
                            for b in bugs
                            if b.get("class") is not None
                            and str(b.get("class")).strip()})
    unique_bug_count = len(bugs)

    matched = sorted(set(found_classes) & set(expected_classes))
    missed = sorted(set(expected_classes) - set(found_classes))
    unexpected = sorted(set(found_classes) - set(expected_classes))
    missing_required = sorted(set(required_classes) - set(found_classes))

    if expected_classes:
        scoring_mode = "class"
        tp = len(matched)
        fn = len(missed)
        fp = len(unexpected)
        precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
        recall = tp / (tp + fn) if (tp + fn) > 0 else 1.0
    elif expected_bugs is not None:
        scoring_mode = "count"
        expected_n = int(expected_bugs)
        found_count = unique_bug_count
        tp = min(found_count, expected_n)
        fn = max(0, expected_n - found_count)
        fp = max(0, found_count - expected_n)
        precision = (tp / (tp + fp)) if (tp + fp) > 0 else 1.0
        recall = (tp / (tp + fn)) if (tp + fn) > 0 else 1.0
    else:
        scoring_mode = "none"
        tp = fn = fp = 0
        precision = 1.0
        recall = 1.0
    f1 = (2.0 * precision * recall / (precision + recall)
          if (precision + recall) > 0 else 0.0)

    bug_count_ok = None
    if expected_bugs is not None:
        expected_n = int(expected_bugs)
        bug_count_ok = (unique_bug_count == 0) if expected_n == 0 else (
            unique_bug_count >= expected_n)
    expectations_ok = not missing_required
    if bug_count_ok is not None:
        expectations_ok = expectations_ok and bug_count_ok

    error = runner_meta.get("error")
    returncode = runner_meta.get("returncode")
    run_ok = True
    if error:
        run_ok = False
    if returncode is not None and returncode != 0:
        run_ok = False
        if not error:
            error = "campaign exited with code %s" % returncode
    status = "passed" if (run_ok and expectations_ok) else "failed"

    coverage_reached, coverage_pct, coverage_total = _extract_coverage(report)
    corpus_size = _extract_corpus_size(report)
    campaign = report.get("campaign")
    campaign = campaign if isinstance(campaign, Mapping) else {}
    wall = _finite_optional_number(campaign.get("elapsed_sec"))
    if wall is None:
        wall = _finite_optional_number(runner_meta.get("elapsed_sec"))
    if wall is None:
        wall = 0.0
    allocations, engine_stats, scheduler_mode = _extract_engine_info(report)
    ttfc = _time_to_first_crash(report, runner_meta, bugs)
    engines = target.get("engines")
    duration_min = target.get("duration_min")

    return {
        "name": target.get("name"),
        "engines": list(engines) if engines else [],
        "duration_min": duration_min,
        "required": bool(target.get("required", True)),
        "status": status,
        "run_ok": run_ok,
        "error": str(error) if error else None,
        "returncode": returncode,
        "scoring_mode": scoring_mode,
        "expected": copy.deepcopy(expected_entries),
        "expected_classes": expected_classes,
        "required_classes": required_classes,
        "expected_bugs": expected_bugs,
        "found_classes": found_classes,
        "unique_bugs": unique_bug_count,
        "unique_bug_classes": found_classes,
        "matched_expected": matched,
        "missed_expected": missed,
        "unexpected_classes": unexpected,
        "missing_required": missing_required,
        "true_positives": tp,
        "false_negatives": fn,
        "false_positives": fp,
        "precision": _round6(precision),
        "recall": _round6(recall),
        "f1": _round6(f1),
        "required_satisfied": bool(run_ok and expectations_ok),
        "bug_count_ok": bug_count_ok,
        "coverage_reached": coverage_reached,
        "coverage_pct": coverage_pct,
        "coverage_total": coverage_total,
        "corpus_size": corpus_size,
        "wall_duration_sec": _round6(wall),
        "time_to_first_crash_sec": ttfc,
        "engine_allocations": allocations,
        "engine_stats": engine_stats,
        "scheduler_mode": scheduler_mode,
    }


def aggregate_results(target_results):
    """Aggregate per-target scored results into suite-level metrics."""
    targets = list(target_results)
    passed = sum(1 for t in targets if t.get("status") == "passed")
    failed = len(targets) - passed
    required_failed = sum(1 for t in targets
                          if t.get("required", True) and t.get("status") != "passed")
    required_failed_names = sorted(
        str(t.get("name")) for t in targets
        if t.get("required", True) and t.get("status") != "passed")
    tp = sum(int(t.get("true_positives", 0)) for t in targets)
    fn = sum(int(t.get("false_negatives", 0)) for t in targets)
    fp = sum(int(t.get("false_positives", 0)) for t in targets)
    scored = [t for t in targets if t.get("scoring_mode") != "none"]
    has_ground_truth = bool(scored)
    if scored:
        macro_precision = sum(float(t.get("precision", 0.0)) for t in scored) / len(scored)
        macro_recall = sum(float(t.get("recall", 0.0)) for t in scored) / len(scored)
        macro_f1 = sum(float(t.get("f1", 0.0)) for t in scored) / len(scored)
    else:
        macro_precision = macro_recall = macro_f1 = None
    if has_ground_truth:
        if tp + fp > 0:
            precision = tp / (tp + fp)
        else:
            precision = macro_precision
        if tp + fn > 0:
            recall = tp / (tp + fn)
        else:
            recall = macro_recall
        f1 = (2.0 * precision * recall / (precision + recall)
              if (precision + recall) > 0 else 0.0)
    else:
        precision = recall = f1 = None

    cov_values = [float(t["coverage_pct"]) for t in targets
                  if _is_number(t.get("coverage_pct"))]
    avg_coverage_pct = (sum(cov_values) / len(cov_values)) if cov_values else 0.0
    reached_values = [float(t["coverage_reached"]) for t in targets
                      if _is_number(t.get("coverage_reached"))]
    avg_coverage_reached = (sum(reached_values) / len(reached_values)
                            if reached_values else 0.0)
    corpus_total = sum(int(t.get("corpus_size", 0) or 0) for t in targets)
    wall_total = sum(float(t.get("wall_duration_sec", 0.0) or 0.0) for t in targets)
    ttfc_values = [float(t["time_to_first_crash_sec"]) for t in targets
                   if _is_number(t.get("time_to_first_crash_sec"))]
    ttfc_min = min(ttfc_values) if ttfc_values else None
    ttfc_avg = (sum(ttfc_values) / len(ttfc_values)) if ttfc_values else None

    weights = SUITE_SCORE_WEIGHTS
    coverage_fraction = max(0.0, min(1.0, avg_coverage_pct / 100.0))
    if has_ground_truth:
        score = 100.0 * (
            weights["recall"] * recall
            + weights["precision"] * precision
            + weights["coverage"] * coverage_fraction
        )
        score = max(0.0, min(100.0, score))
        score_formula = "100 * (0.5*recall + 0.3*precision + 0.2*coverage_avg_pct/100)"
    else:
        # No ground-truth expectations: report coverage-only score, never a perfect
        # precision/recall score.
        score = 100.0 * coverage_fraction
        score_formula = "100 * coverage_avg_pct/100 (no ground truth; precision/recall N/A)"

    return {
        "targets_total": len(targets),
        "targets_passed": passed,
        "targets_failed": failed,
        "required_failed": required_failed,
        "required_failed_targets": required_failed_names,
        "targets_with_ground_truth": len(scored),
        "unique_bugs_total": sum(int(t.get("unique_bugs", 0) or 0) for t in targets),
        "true_positives": tp,
        "false_negatives": fn,
        "false_positives": fp,
        "precision": _round6(precision) if precision is not None else None,
        "recall": _round6(recall) if recall is not None else None,
        "f1": _round6(f1) if f1 is not None else None,
        "macro_precision": _round6(macro_precision) if macro_precision is not None else None,
        "macro_recall": _round6(macro_recall) if macro_recall is not None else None,
        "macro_f1": _round6(macro_f1) if macro_f1 is not None else None,
        "coverage_avg_pct": _round6(avg_coverage_pct),
        "coverage_avg_reached": _round6(avg_coverage_reached),
        "corpus_size_total": corpus_total,
        "wall_duration_sec_total": _round6(wall_total),
        "time_to_first_crash_sec": round(ttfc_min, 3) if ttfc_min is not None else None,
        "time_to_first_crash_sec_avg": round(ttfc_avg, 3) if ttfc_avg is not None else None,
        "score": round(score, 2),
        "score_weights": dict(weights),
        "score_formula": score_formula,
    }


def run_suite(suite, workdir, runner=None, duration_scale=1.0):
    """Execute a benchmark suite and return a scored result mapping.

    ``suite`` may be a path to a YAML/JSON suite or an already-loaded mapping.
    ``workdir`` is the base directory; each target gets
    ``workdir/<target_name>``.  ``runner`` is injectable (see module
    docstring); when None, :func:`default_runner` is used.  ``duration_scale``
    multiplies each target's ``duration_min`` and must be a finite positive
    number.  Target results are ordered exactly as declared in the suite;
    class lists are sorted alphabetically for deterministic reports.
    """
    if isinstance(suite, (str, Path)):
        suite = load_suite(suite)
    else:
        suite = _normalize_suite(suite)
    if not _is_number(duration_scale):
        raise SuiteError("duration_scale must be a finite positive number")
    duration_scale = float(duration_scale)
    if not math.isfinite(duration_scale) or duration_scale <= 0.0:
        raise SuiteError("duration_scale must be a finite positive number")
    workdir = Path(workdir)
    workdir.mkdir(parents=True, exist_ok=True)
    if runner is None:
        runner = default_runner
    if not callable(runner):
        raise SuiteError("runner must be callable or None")

    results = []
    for target in suite["targets"]:
        scaled_duration = float(target["duration_min"]) * duration_scale
        target_copy = copy.deepcopy(target)
        target_copy["duration_min"] = scaled_duration
        target_workdir = workdir / target["name"]
        target_workdir.mkdir(parents=True, exist_ok=True)
        started = time.time()
        raw = None
        exception = None
        try:
            raw = runner(target_copy, target_workdir, scaled_duration)
        except Exception as exc:  # noqa: BLE001 - runner failure is data
            exception = exc
        call_wall = max(0.0, time.time() - started)
        if exception is not None:
            meta = {
                "returncode": None,
                "elapsed_sec": call_wall,
                "started_at": None,
                "time_to_first_crash_sec": None,
                "error": "runner exception: %s: %s" % (
                    type(exception).__name__, exception),
                "report": None,
            }
        else:
            meta = _normalize_runner_result(raw, call_wall=call_wall)
        report = meta.get("report")
        if report is None:
            if not meta.get("error"):
                meta["error"] = "runner did not provide a report"
            scored = score_target(target_copy, {}, meta)
        else:
            scored = score_target(target_copy, report, meta)
        scored["duration_min"] = _round6(scaled_duration)
        results.append(scored)

    aggregate = aggregate_results(results)
    exit_code = 0 if aggregate["required_failed"] == 0 else 1
    return {
        "schema": BENCHMARK_SCHEMA,
        "schema_version": 1,
        "suite": {
            "name": suite["name"],
            "description": suite["description"],
            "duration_scale": duration_scale,
            "targets_total": len(suite["targets"]),
        },
        "targets": results,
        "aggregate": aggregate,
        "exit_code": exit_code,
    }


def _fmt_num(value, digits=3):
    if value is None:
        return "-"
    if isinstance(value, bool):
        return "yes" if value else "no"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        if math.isfinite(value):
            if value.is_integer():
                return str(int(value))
            return ("%." + str(digits) + "f") % value
        return str(value)
    return str(value)


def _fmt_list(values):
    if not values:
        return "-"
    return ", ".join(str(v) for v in values)


def _fmt_allocations(allocations):
    if not isinstance(allocations, Mapping) or not allocations:
        return "-"
    parts = []
    for name in sorted(allocations):
        stats = allocations[name]
        if isinstance(stats, Mapping):
            secs = stats.get("seconds", stats.get("total_seconds", 0.0))
            slices = stats.get("slices", stats.get("pulls", 0))
            pct = stats.get("allocation_pct")
            reward = stats.get("mean_reward")
            text = "%s: %ss/%s slices" % (name, _fmt_num(secs, 2), _fmt_num(slices))
            if pct is not None:
                text += " (%s%%)" % _fmt_num(pct, 1)
            if reward is not None:
                text += " reward=%s" % _fmt_num(reward, 4)
            parts.append(text)
        else:
            parts.append("%s: %s" % (name, stats))
    return "; ".join(parts)


def render_markdown(result):
    """Render a deterministic Markdown benchmark report."""
    suite = result.get("suite", {})
    agg = result.get("aggregate", {})
    targets = result.get("targets", [])
    lines = []
    lines.append("# AIFuzz Benchmark Report: %s" % suite.get("name", "benchmark"))
    desc = suite.get("description") or ""
    if desc:
        lines.append("")
        lines.append(desc)
    lines.append("")
    lines.append("## Summary")
    lines.append("")
    lines.append("- Targets: %s total, %s passed, %s failed (required failed: %s)"
                 % (_fmt_num(agg.get("targets_total")),
                    _fmt_num(agg.get("targets_passed")),
                    _fmt_num(agg.get("targets_failed")),
                    _fmt_num(agg.get("required_failed"))))
    lines.append("- Suite score: %s / 100" % _fmt_num(agg.get("score"), 2))
    lines.append("- Precision: %s | Recall: %s | F1: %s"
                 % (_fmt_num(agg.get("precision")),
                    _fmt_num(agg.get("recall")),
                    _fmt_num(agg.get("f1"))))
    lines.append("- TP/FN/FP: %s / %s / %s"
                 % (_fmt_num(agg.get("true_positives")),
                    _fmt_num(agg.get("false_negatives")),
                    _fmt_num(agg.get("false_positives"))))
    lines.append("- Coverage average: %s%% | Corpus size total: %s"
                 % (_fmt_num(agg.get("coverage_avg_pct"), 2),
                    _fmt_num(agg.get("corpus_size_total"))))
    lines.append("- Wall duration total: %ss | Time to first crash: %ss"
                 % (_fmt_num(agg.get("wall_duration_sec_total"), 2),
                    _fmt_num(agg.get("time_to_first_crash_sec"), 3)))
    lines.append("- Duration scale: %s | Exit code: %s"
                 % (_fmt_num(suite.get("duration_scale")),
                    _fmt_num(result.get("exit_code"))))
    lines.append("")
    lines.append("## Targets")
    lines.append("")
    lines.append("| Target | Status | Required | Bugs | TP | FN | FP | Precision | Recall | Coverage | Corpus | Duration (s) | First crash (s) |")
    lines.append("| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |")
    for t in targets:
        cov = t.get("coverage_pct")
        cov_text = ("%s%%" % _fmt_num(cov, 2)) if cov is not None else "-"
        lines.append("| %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s |"
                     % (t.get("name"),
                        t.get("status"),
                        _fmt_num(t.get("required")),
                        _fmt_num(t.get("unique_bugs")),
                        _fmt_num(t.get("true_positives")),
                        _fmt_num(t.get("false_negatives")),
                        _fmt_num(t.get("false_positives")),
                        _fmt_num(t.get("precision")),
                        _fmt_num(t.get("recall")),
                        cov_text,
                        _fmt_num(t.get("corpus_size")),
                        _fmt_num(t.get("wall_duration_sec"), 2),
                        _fmt_num(t.get("time_to_first_crash_sec"), 3)))
    lines.append("")
    lines.append("## Target Details")
    for t in targets:
        lines.append("")
        lines.append("### %s (%s)" % (t.get("name"), t.get("status")))
        lines.append("")
        lines.append("- Engines: %s | Duration: %s min | Scheduler: %s"
                     % (_fmt_list(t.get("engines")),
                        _fmt_num(t.get("duration_min")),
                        t.get("scheduler_mode") or "-"))
        lines.append("- Expected classes: %s"
                     % _fmt_list(t.get("expected_classes")))
        lines.append("- Found classes: %s" % _fmt_list(t.get("found_classes")))
        lines.append("- Matched expected (TP): %s"
                     % _fmt_list(t.get("matched_expected")))
        lines.append("- Missed expected (FN): %s"
                     % _fmt_list(t.get("missed_expected")))
        lines.append("- Unexpected classes (FP): %s"
                     % _fmt_list(t.get("unexpected_classes")))
        if t.get("expected_bugs") is not None:
            lines.append("- Expected bugs: %s | Found unique bugs: %s | Bug count ok: %s"
                         % (_fmt_num(t.get("expected_bugs")),
                            _fmt_num(t.get("unique_bugs")),
                            _fmt_num(t.get("bug_count_ok"))))
        lines.append("- Coverage reached: %s | Corpus size: %s"
                     % (_fmt_num(t.get("coverage_reached")),
                        _fmt_num(t.get("corpus_size"))))
        lines.append("- Engine allocations: %s"
                     % _fmt_allocations(t.get("engine_allocations")))
        if t.get("error"):
            lines.append("- Error: %s" % t.get("error"))
    lines.append("")
    return "\n".join(lines)


def write_json_report(report, path):
    """Write a benchmark result as deterministic, pretty-printed JSON."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, sort_keys=True, default=str)
        f.write("\n")
    return path


def write_markdown_report(report, path):
    """Write a benchmark result as Markdown."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_markdown(report), encoding="utf-8")
    return path


def write_report(report, json_path=None, md_path=None):
    """Write JSON and/or Markdown report files; returns written paths."""
    written = {}
    if json_path:
        written["json"] = str(write_json_report(report, json_path))
    if md_path:
        written["md"] = str(write_markdown_report(report, md_path))
    return written


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="aifuzz benchmark",
        description="AIFuzz benchmark harness: run a YAML/JSON suite and score "
                    "campaign results against ground-truth expected crash classes")
    ap.add_argument("--suite", required=True, help="YAML or JSON benchmark suite")
    ap.add_argument("--workdir", default=str(Path.home() / ".aifuzz" / "benchmarks"),
                    help="base work directory for target campaign runs")
    ap.add_argument("--json", default=None, help="write JSON report to this path")
    ap.add_argument("--md", default=None, help="write Markdown report to this path")
    ap.add_argument("--duration-scale", type=float, default=1.0,
                    help="multiply every target duration_min by this factor")
    opts = ap.parse_args(argv)
    try:
        suite = load_suite(opts.suite)
        result = run_suite(suite, opts.workdir, duration_scale=opts.duration_scale)
    except SuiteError as exc:
        print("suite error: %s" % exc, file=sys.stderr)
        return 2
    if opts.json:
        write_json_report(result, opts.json)
    if opts.md:
        write_markdown_report(result, opts.md)
    agg = result["aggregate"]
    print("benchmark %s: score=%s precision=%s recall=%s targets=%d passed=%d failed=%d"
          % (result["suite"]["name"], _fmt_num(agg["score"], 2),
             _fmt_num(agg["precision"]), _fmt_num(agg["recall"]),
             agg["targets_total"], agg["targets_passed"],
             agg["targets_failed"]))
    for t in result["targets"]:
        print("  %-20s %-6s bugs=%s tp=%s fn=%s fp=%s precision=%s recall=%s%s"
              % (t["name"], t["status"], t["unique_bugs"],
                 t["true_positives"], t["false_negatives"],
                 t["false_positives"], _fmt_num(t["precision"]),
                 _fmt_num(t["recall"]),
                 (" error=%s" % t["error"]) if t.get("error") else ""))
    if opts.json:
        print("json: %s" % opts.json)
    if opts.md:
        print("md: %s" % opts.md)
    return int(result["exit_code"])


if __name__ == "__main__":
    sys.exit(main())
