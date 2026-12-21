#!/usr/bin/env python3
import argparse
import hashlib
import json
import math
import os
import re
import shutil
import subprocess
import sys
import threading
import time
from collections.abc import Mapping
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

from . import validator as hc
from .common import find_target_dir
from .scheduler import EngineScheduler, compute_reward


def file_hash(path):
    h = hashlib.sha1()
    with open(path, "rb") as f:
        h.update(f.read(65536))
    return h.hexdigest()


def copy_new(source_dirs, corpus_dir, seen, max_size):
    copied = 0
    for src in source_dirs:
        src = Path(src)
        if not src.is_dir():
            continue
        for f in src.rglob("*"):
            if not f.is_file():
                continue
            try:
                if f.stat().st_size > max_size:
                    continue
                h = file_hash(f)
            except OSError:
                continue
            if h in seen:
                continue
            seen.add(h)
            shutil.copy2(f, corpus_dir / (h[:20] + "-sync"))
            copied += 1
    return copied


def engine_cmd_libfuzzer(binary, corpus_dir, crash_dir, fuzz, seconds, crashy):
    cmd = [str(binary), "-max_total_time=%d" % seconds,
           "-timeout=%d" % fuzz["timeout_sec"],
           "-rss_limit_mb=%d" % fuzz["rss_limit_mb"],
           "-malloc_limit_mb=%d" % fuzz["malloc_limit_mb"],
           "-max_len=%d" % fuzz["max_len"],
           "-print_final_stats=1",
           "-artifact_prefix=" + str(crash_dir) + os.sep,
           str(corpus_dir)]
    if crashy:
        cmd += ["-fork=1", "-ignore_crashes=1", "-ignore_ooms=1", "-ignore_timeouts=1"]
    return cmd


def engine_cmd_afl(binary, in_dir, out_dir, dict_path, fuzz, seconds, sanitizer):
    cmd = ["afl-fuzz", "-i", str(in_dir), "-o", str(out_dir),
           "-V", str(seconds)]
    if sanitizer == "address":
        cmd += ["-m", "none"]
    else:
        cmd += ["-m", str(fuzz["rss_limit_mb"])]
    cmd += ["-t", str(fuzz["timeout_sec"] * 1000)]
    if dict_path:
        cmd += ["-x", str(dict_path)]
    cmd += ["--", str(binary)]
    return cmd


def engine_cmd_honggfuzz(binary, in_dir, out_dir, crash_dir, ws_dir, dict_path,
                          fuzz, seconds, sanitizer):
    cmd = ["honggfuzz", "-i", str(in_dir), "-P",
           "--run_time", str(seconds), "-t", str(fuzz["timeout_sec"]),
           "-n", "1", "-W", str(ws_dir), "--crashdir", str(crash_dir),
           "--output", str(out_dir), "-F", str(fuzz["max_len"])]
    if dict_path:
        cmd += ["-w", str(dict_path)]
    if sanitizer != "address":
        cmd += ["--rlimit_as", str(fuzz["rss_limit_mb"])]
    cmd += ["-S", "--", str(binary)]
    return cmd


def run_campaign(target_name, duration_min, engines_wanted, workdir, cov_sample_min,
                 fresh, report_path, scheduler="parallel", slice_sec=30.0,
                 slice_runner=None, scheduler_obj=None):
    if scheduler not in ("parallel", "adaptive"):
        print("unknown scheduler: %s" % scheduler)
        return 2
    if scheduler == "adaptive":
        return run_adaptive_campaign(
            target_name, duration_min, engines_wanted, workdir, cov_sample_min,
            fresh, report_path, slice_sec=slice_sec, slice_runner=slice_runner,
            scheduler_obj=scheduler_obj)
    hc.load_env_file()
    target_dir = find_target_dir(target_name)
    if target_dir is None:
        print("target not found: %s" % target_name)
        return 2
    try:
        manifest = hc.load_manifest(target_dir)
    except hc.ManifestError as e:
        print("manifest error: %s" % e)
        return 2
    fuzz = manifest["fuzz"]
    engines_avail = hc.detect_engines()
    engines = [e for e in (engines_wanted or manifest["engines"])
               if engines_avail.get(e)]
    if not engines:
        print("no available engines for %s" % target_name)
        return 2

    if (isinstance(duration_min, bool)
            or not isinstance(duration_min, (int, float))
            or not math.isfinite(float(duration_min)) or float(duration_min) <= 0):
        print("invalid duration: %r" % (duration_min,))
        return 2
    seconds = max(1, int(round(duration_min * 60)))
    run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    camp_root = Path(workdir) / target_name / run_id
    camp_root.mkdir(parents=True, exist_ok=True)
    corpus_dir = camp_root / "corpus"
    corpus_dir.mkdir()
    logs_dir = camp_root / "logs"
    logs_dir.mkdir()
    crash_root = camp_root / "crashes"
    crash_root.mkdir()

    corpus_dir, notes, seed_err = hc.ensure_seeds(target_dir, manifest, camp_root)
    if seed_err:
        print("seed error: %s" % seed_err)
        return 2
    seen = set()
    for f in corpus_dir.iterdir():
        if f.is_file():
            seen.add(file_hash(f))
    if not fresh:
        prev = Path(workdir) / target_name / "latest_corpus"
        if prev.is_dir():
            copied = copy_new([prev], corpus_dir, seen, fuzz["max_len"] * 8)
            print("resumed corpus: %d new inputs from %s" % (copied, prev))
    initial_files = len(list(corpus_dir.iterdir()))
    print("[%s] target=%s engines=%s duration=%dmin corpus=%d files"
          % (run_id, target_name, ",".join(engines), duration_min, initial_files))

    binaries = {}
    for engine in engines:
        build_dir = camp_root / ("build-%s" % engine)
        binary, err = hc.build_target(target_dir, manifest, engine, "address",
                                      build_dir, engines_avail)
        if binary is None:
            print("build failed for %s: %s" % (engine, (err or "")[-500:]))
            return 2
        binaries[engine] = binary

    cv_binary, cv_err = hc.build_coverage_binary(target_dir, manifest,
                                                camp_root / "build-coverage",
                                                engines_avail)
    dict_path = target_dir / fuzz["dict"] if fuzz["dict"] else None
    crashy = bool(fuzz["expected_crash"])

    procs = {}
    envs = {}
    sync_sources = []
    if "libfuzzer" in engines:
        crash_dir = crash_root / "libfuzzer"
        crash_dir.mkdir()
        cmd = engine_cmd_libfuzzer(binaries["libfuzzer"], corpus_dir, crash_dir,
                                   fuzz, seconds, crashy)
        envs["libfuzzer"] = hc.sanitizer_env("address", fuzz)
        log = open(logs_dir / "libfuzzer.log", "w")
        procs["libfuzzer"] = subprocess.Popen(cmd, stdout=log, stderr=log,
                                              env={**os.environ,
                                                   **(envs["libfuzzer"] or {})})
    if "aflplusplus" in engines:
        afl_in = camp_root / "afl_in"
        shutil.copytree(corpus_dir, afl_in)
        out_dir = camp_root / "afl_out"
        crash_dir = crash_root / "aflplusplus"
        crash_dir.mkdir()
        cmd = engine_cmd_afl(binaries["aflplusplus"], afl_in, out_dir, dict_path,
                              fuzz, seconds, "address")
        envs["aflplusplus"] = {**hc.AFL_ENV,
                               **(hc.sanitizer_env("address", fuzz, afl=True) or {})}
        log = open(logs_dir / "aflplusplus.log", "w")
        procs["aflplusplus"] = subprocess.Popen(cmd, stdout=log, stderr=log,
                                                env={**os.environ, **envs["aflplusplus"]})
        sync_sources.append(out_dir)
    if "honggfuzz" in engines:
        hf_in = camp_root / "hf_in"
        shutil.copytree(corpus_dir, hf_in)
        hf_out = camp_root / "hf_out"
        hf_ws = camp_root / "hf_ws"
        crash_dir = crash_root / "honggfuzz"
        crash_dir.mkdir()
        cmd = engine_cmd_honggfuzz(binaries["honggfuzz"], hf_in, hf_out, crash_dir,
                                    hf_ws, dict_path, fuzz, seconds, "address")
        log = open(logs_dir / "honggfuzz.log", "w")
        procs["honggfuzz"] = subprocess.Popen(cmd, stdout=log, stderr=log,
                                              env=dict(os.environ))
        sync_sources.append(hf_out)

    start_time = time.time()
    stop = threading.Event()
    sync_state = {"copied": 0}

    def sync_loop():
        while not stop.is_set():
            time.sleep(30)
            sources = []
            for s in sync_sources:
                if "afl" in str(s):
                    for inst in Path(s).iterdir() if Path(s).is_dir() else []:
                        sources.append(inst / "queue")
                else:
                    sources.append(s)
            try:
                sync_state["copied"] += copy_new(sources, corpus_dir, seen,
                                                 fuzz["max_len"] * 4)
            except Exception as e:
                print("sync error: %s" % e)

    samples = []

    def cov_loop():
        if cv_binary is None:
            return
        while not stop.is_set():
            time.sleep(cov_sample_min * 60)
            try:
                r = hc.measure_coverage(cv_binary, corpus_dir,
                                       camp_root / "build-coverage", manifest)
                af = r.get("all_functions")
                if af:
                    samples.append({"t_min": round((time.time() - start_time) / 60, 1),
                                   "reached": af["reached"], "pct": af["pct"],
                                   "corpus_files": len(list(corpus_dir.iterdir()))})
                    print("  [cov t+%.0fmin] reached=%d (%s%%) corpus=%d"
                          % ((time.time() - start_time) / 60, af["reached"], af["pct"],
                             samples[-1]["corpus_files"]))
            except Exception as e:
                print("cov sample error: %s" % e)

    threads = [threading.Thread(target=sync_loop, daemon=True),
               threading.Thread(target=cov_loop, daemon=True)]
    for t in threads:
        t.start()

    deadline = start_time + seconds + 300
    for name, p in procs.items():
        try:
            p.wait(timeout=max(1, deadline - time.time()))
        except subprocess.TimeoutExpired:
            p.kill()
    stop.set()
    for t in threads:
        t.join(timeout=10)
    elapsed = round(time.time() - start_time, 1)

    sources = []
    for s in sync_sources:
        if "afl" in str(s):
            for inst in Path(s).iterdir() if Path(s).is_dir() else []:
                sources.append(inst / "queue")
        else:
            sources.append(s)
    try:
        sync_state["copied"] += copy_new(sources, corpus_dir, seen, fuzz["max_len"] * 4)
    except Exception as e:
        print("final sync error: %s" % e)
    final_files = len(list(corpus_dir.iterdir()))

    final_cov = {}
    if cv_binary is not None:
        try:
            final_cov = hc.measure_coverage(cv_binary, corpus_dir,
                                            camp_root / "build-coverage", manifest)
        except Exception as e:
            final_cov = {"skipped": str(e)}

    engine_stats = {}
    crash_artifacts = {}
    for name in engines:
        log_file = logs_dir / ("%s.log" % name)
        log_text = log_file.read_text(errors="replace") if log_file.is_file() else ""
        stats = {"execs_done": hc.achieved_runs(log_text)}
        if name == "aflplusplus":
            fs = hc.parse_fuzzer_stats(camp_root / "afl_out")
            for k in ("execs_done", "execs_per_sec", "corpus_count", "saved_crashes",
                      "saved_hangs", "stability"):
                if k in fs:
                    stats[k] = fs[k]
        if name == "libfuzzer":
            rates = [int(x) for x in re.findall(r"exec/s:\s*(\d+)", log_text)]
            avg = re.findall(r"stat::average_exec_per_sec:\s*(\d+)", log_text)
            if avg:
                rates.append(int(avg[-1]))
            if rates and max(rates) > 0:
                stats["execs_per_sec"] = max(rates)
            elif stats.get("execs_done") and elapsed > 0:
                stats["execs_per_sec"] = round(stats["execs_done"] / elapsed, 2)
        engine_stats[name] = stats
        artifacts = []
        ecrash = crash_root / name
        if ecrash.is_dir():
            artifacts = sorted(p for p in ecrash.iterdir() if p.is_file())
        if name == "aflplusplus":
            artifacts = []
            out_dir = camp_root / "afl_out"
            for inst in out_dir.iterdir() if out_dir.is_dir() else []:
                cd = inst / "crashes"
                if cd.is_dir():
                    artifacts += sorted(p for p in cd.iterdir() if p.name.startswith("id:"))
        crash_artifacts[name] = artifacts

    unique_bugs = {}
    all_crashes = []
    for name in engines:
        artifacts = crash_artifacts[name]
        if not artifacts:
            continue
        uniq, crashes, non_crashes, truncated = hc.crash_lifecycle(
            binaries[name], artifacts, fuzz["timeout_sec"],
            env=hc.sanitizer_env("address", fuzz))
        for c in uniq:
            key = c["stack_hash"]
            if key not in unique_bugs:
                c2 = dict(c)
                c2["engine"] = name
                unique_bugs[key] = c2
        for c in crashes:
            c2 = dict(c)
            c2["engine"] = name
            all_crashes.append(c2)
        engine_stats[name]["crash_files"] = len(artifacts)
        engine_stats[name]["non_reproducible_or_resource"] = len(non_crashes)

    minimized_dir = camp_root / "corpus_min"
    if "libfuzzer" in engines:
        minimized_dir.mkdir()
        cmd = [str(binaries["libfuzzer"]), "-merge=1", "-rss_limit_mb=%d" % fuzz["rss_limit_mb"],
               "-max_total_time=180", "-timeout=%d" % fuzz["timeout_sec"],
               str(minimized_dir), str(corpus_dir)]
        subprocess.run(cmd, capture_output=True, timeout=400,
                       env={**os.environ, **(envs.get("libfuzzer") or {})})
    else:
        shutil.copytree(corpus_dir, minimized_dir)
    minimized_files = len(list(minimized_dir.iterdir()))

    latest = Path(workdir) / target_name / "latest_corpus"
    if latest.exists():
        shutil.rmtree(latest)
    shutil.copytree(minimized_dir, latest)

    report = {
        "schema_version": 1,
        "campaign": {"target": target_name, "run_id": run_id,
                     "duration_min": duration_min, "elapsed_sec": elapsed,
                     "engines": engines, "crashy_target": crashy,
                     "resumed": not fresh and initial_files > 0},
        "corpus": {"initial_files": initial_files, "final_files": final_files,
                   "synced_from_other_engines": sync_state["copied"],
                   "minimized_files": minimized_files},
        "coverage_samples": samples,
        "final_coverage": final_cov,
        "engine_stats": engine_stats,
        "crashes": all_crashes,
        "unique_bugs": list(unique_bugs.values()),
        "campaign_dir": str(camp_root),
    }
    out = Path(report_path) if report_path else Path(workdir) / target_name / "last_report.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    with open(out, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, default=str)

    print("\n==== CAMPAIGN %s (%s) ====" % (target_name, run_id))
    print("duration: %.1f min (%ss)" % (elapsed / 60, elapsed))
    print("corpus: %d -> %d files (%d synced) -> %d minimized"
          % (initial_files, final_files, sync_state["copied"], minimized_files))
    cov0 = samples[0] if samples else None
    af_final = (final_cov or {}).get("all_functions") or {}
    if cov0 and af_final:
        print("coverage: %s%% (t+%.0fmin) -> %s%% final | reached %d -> %d"
              % (cov0["pct"], cov0["t_min"], af_final.get("pct"), cov0["reached"],
                 af_final.get("reached")))
    for name in engines:
        print("  %-12s %s" % (name, engine_stats[name]))
    if unique_bugs:
        print("unique bugs: %d" % len(unique_bugs))
        for b in unique_bugs.values():
            print("  [%s] %s: %s" % (b["engine"], b["class"], b["artifact"]))
            print("    repro: %s %s" % (binaries[b["engine"]], b["artifact"]))
    else:
        print("unique bugs: 0")
    print("report: %s" % out)
    print("campaign dir: %s" % camp_root)
    return 0


def _dir_files(path):
    p = Path(path)
    if not p.is_dir():
        return []
    try:
        return sorted(f for f in p.iterdir() if f.is_file())
    except OSError:
        return []


def _metric_nonneg(value, default=0.0):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return default
    value = float(value)
    if not math.isfinite(value) or value < 0.0:
        return default
    return value


def run_engine_slice(ctx):
    """Run one bounded engine slice for adaptive campaign mode.

    ``ctx`` is a mapping with keys: ``engine``, ``seconds``, ``slice_index``,
    ``target_dir``, ``manifest``, ``fuzz``, ``binary``, ``cv_binary``,
    ``cov_build_dir``, ``corpus_dir``, ``camp_root``, ``crash_root``,
    ``logs_dir``, ``dict_path``, ``crashy``, ``prev_coverage_reached`` and
    ``seen`` (shared set of corpus input hashes).  Returns a metrics mapping
    consumed by :func:`run_adaptive_slices`.
    """
    engine = ctx["engine"]
    seconds = float(ctx["seconds"])
    run_seconds = max(1, int(math.ceil(seconds)))
    slice_index = int(ctx["slice_index"])
    fuzz = ctx["fuzz"]
    binary = ctx["binary"]
    cv_binary = ctx.get("cv_binary")
    corpus_dir = Path(ctx["corpus_dir"])
    camp_root = Path(ctx["camp_root"])
    crash_root = Path(ctx["crash_root"])
    logs_dir = Path(ctx["logs_dir"])
    dict_path = ctx.get("dict_path")
    crashy = bool(ctx.get("crashy"))
    seen = ctx["seen"]
    manifest = ctx["manifest"]
    cov_build_dir = Path(ctx.get("cov_build_dir") or (camp_root / "build-coverage"))

    result = {
        "coverage_gain": 0,
        "crashes": 0,
        "crash_files": 0,
        "execs": 0,
        "crash_records": [],
        "crash_events": [],
        "non_reproducible": 0,
    }
    log_path = logs_dir / ("%s-slice-%03d.log" % (engine, slice_index))
    slice_root = camp_root / "slices" / ("%03d-%s" % (slice_index, engine))
    slice_root.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ)
    sync_sources = []
    artifact_dirs = []
    libfuzzer_crash_dir = None
    before_artifacts = set()

    if engine == "libfuzzer":
        libfuzzer_crash_dir = crash_root / "libfuzzer"
        libfuzzer_crash_dir.mkdir(parents=True, exist_ok=True)
        before_artifacts = set(_dir_files(libfuzzer_crash_dir))
        cmd = engine_cmd_libfuzzer(binary, corpus_dir, libfuzzer_crash_dir,
                                   fuzz, run_seconds, crashy)
        senv = hc.sanitizer_env("address", fuzz)
        if senv:
            env.update(senv)
    elif engine == "aflplusplus":
        afl_in = slice_root / "in"
        shutil.copytree(corpus_dir, afl_in)
        afl_out = slice_root / "out"
        cmd = engine_cmd_afl(binary, afl_in, afl_out, dict_path, fuzz,
                             run_seconds, "address")
        env.update(hc.AFL_ENV)
        senv = hc.sanitizer_env("address", fuzz, afl=True)
        if senv:
            env.update(senv)
        sync_sources.append(afl_out)
        artifact_dirs.append(afl_out)
    elif engine == "honggfuzz":
        hf_in = slice_root / "in"
        shutil.copytree(corpus_dir, hf_in)
        hf_out = slice_root / "out"
        hf_ws = slice_root / "ws"
        hf_crash = slice_root / "crashes"
        hf_crash.mkdir(parents=True, exist_ok=True)
        cmd = engine_cmd_honggfuzz(binary, hf_in, hf_out, hf_crash, hf_ws,
                                   dict_path, fuzz, run_seconds, "address")
        sync_sources.append(hf_out)
        artifact_dirs.append(hf_crash)
    else:
        result["error"] = "unsupported engine: %s" % engine
        return result

    run_error = None
    engine_t0 = time.time()
    try:
        with open(log_path, "w", encoding="utf-8", errors="replace") as log_f:
            r = subprocess.run(cmd, stdout=log_f, stderr=log_f, env=env,
                               timeout=run_seconds + 120)
        if r.returncode != 0:
            run_error = "engine exited with code %d" % r.returncode
    except subprocess.TimeoutExpired:
        run_error = "engine slice timed out"
    except OSError as exc:
        run_error = "engine launch failed: %s" % exc
    result["seconds"] = max(0.001, time.time() - engine_t0)

    # Sync newly discovered inputs back into the shared corpus.
    sources = []
    for src in sync_sources:
        src = Path(src)
        if engine == "aflplusplus":
            if src.is_dir():
                for inst in sorted(src.iterdir()):
                    queue = inst / "queue"
                    if queue.is_dir():
                        sources.append(queue)
        else:
            sources.append(src)
    synced = 0
    try:
        for f in _dir_files(corpus_dir):
            seen.add(file_hash(f))
        synced = copy_new(sources, corpus_dir, seen, fuzz["max_len"] * 4)
        result["synced_from_other_engines"] = synced
    except Exception as exc:  # pragma: no cover - defensive
        result.setdefault("error", "sync error: %s" % exc)

    artifacts = []
    if engine == "libfuzzer" and libfuzzer_crash_dir is not None:
        artifacts = [p for p in _dir_files(libfuzzer_crash_dir)
                     if p not in before_artifacts]
    elif engine == "aflplusplus":
        for out_dir in artifact_dirs:
            if out_dir.is_dir():
                for inst in sorted(out_dir.iterdir()):
                    cdir = inst / "crashes"
                    if cdir.is_dir():
                        artifacts += [p for p in _dir_files(cdir)
                                      if p.name.startswith("id:")]
    else:
        for cdir in artifact_dirs:
            artifacts += _dir_files(cdir)
    artifacts = sorted(set(artifacts))
    result["crash_files"] = len(artifacts)
    if run_error and not (crashy and artifacts):
        result["error"] = run_error
    elif run_error:
        result["expected_crash_exit"] = run_error

    if artifacts and binary is not None:
        try:
            uniq, crashes, non_crashes, truncated = hc.crash_lifecycle(
                binary, artifacts, fuzz["timeout_sec"],
                env=hc.sanitizer_env("address", fuzz))
            for c in uniq:
                c2 = dict(c)
                c2["engine"] = engine
                c2["slice_index"] = slice_index
                result["crash_records"].append(c2)
            for c in crashes:
                c2 = dict(c)
                c2["engine"] = engine
                c2["slice_index"] = slice_index
                result["crash_events"].append(c2)
            result["non_reproducible"] = len(non_crashes)
        except Exception as exc:  # pragma: no cover - defensive
            result.setdefault("error", "crash replay error: %s" % exc)
    # Reward unique reproduced bugs, not raw crash-file volume (expected-crash
    # targets can emit hundreds of files for one root cause).
    result["crashes"] = len(result["crash_records"])

    if cv_binary is not None:
        try:
            cov = hc.measure_coverage(cv_binary, corpus_dir, cov_build_dir,
                                      manifest)
            af = (cov or {}).get("all_functions") or {}
            if af:
                reached = af.get("reached")
                if isinstance(reached, (int, float)) and not isinstance(reached, bool):
                    reached = float(reached)
                    result["coverage"] = {"reached": reached, "pct": af.get("pct")}
                    result["coverage_gain"] = max(
                        0.0, reached - _metric_nonneg(ctx.get("prev_coverage_reached"), 0.0))
        except Exception as exc:  # pragma: no cover - defensive
            result.setdefault("error", "coverage error: %s" % exc)

    try:
        log_text = log_path.read_text(encoding="utf-8", errors="replace")
        execs = hc.achieved_runs(log_text)
        if engine == "aflplusplus" and artifact_dirs:
            try:
                fs = hc.parse_fuzzer_stats(artifact_dirs[0])
                if "execs_done" in fs:
                    execs = max(execs, int(float(fs["execs_done"])))
            except Exception:
                pass
        result["execs"] = execs
    except OSError:
        pass
    return result


def run_adaptive_slices(scheduler, slice_runner, total_sec, available=None,
                        clock=time.monotonic, max_slices=None,
                        prev_coverage_reached=0):
    """Run adaptive engine slices until ``total_sec`` of logical time elapses.

    ``slice_runner(ctx)`` receives a context mapping with ``engine``,
    ``seconds``, ``slice_index``, ``prev_coverage_reached``, ``elapsed_sec``
    and ``remaining_sec`` and returns a metrics mapping (keys such as
    ``coverage``, ``coverage_gain``, ``crashes``, ``execs``, ``seconds``,
    ``reward``, ``meta``, ``crash_records``, ``crash_events``, ``error``).
    The scheduler is updated after every slice.  The function is independent
    of wall-clock speed when a deterministic ``clock`` and/or explicit
    ``seconds`` are supplied by the runner.
    """
    if isinstance(total_sec, bool) or not isinstance(total_sec, (int, float)):
        raise ValueError("total_sec must be a positive finite number")
    total_sec = float(total_sec)
    if not math.isfinite(total_sec) or total_sec <= 0.0:
        raise ValueError("total_sec must be a positive finite number")
    if not callable(slice_runner):
        raise ValueError("slice_runner must be callable")
    if max_slices is not None:
        if isinstance(max_slices, bool) or not isinstance(max_slices, int) or max_slices <= 0:
            raise ValueError("max_slices must be a positive integer or None")

    elapsed = 0.0
    last_reached = _metric_nonneg(prev_coverage_reached, 0.0)
    slices = []
    unique_bugs = {}
    all_crashes = []
    crash_files_total = 0.0
    non_repro_total = 0.0
    errors = []

    while elapsed < total_sec - 1e-9:
        if max_slices is not None and len(slices) >= max_slices:
            break
        remaining = total_sec - elapsed
        if remaining <= 0.0:
            break
        engine = scheduler.select(available=available)
        requested = scheduler.slice_seconds(engine)
        slice_sec = min(requested, remaining)
        if slice_sec <= 0.0:
            break
        ctx = {
            "engine": engine,
            "seconds": slice_sec,
            "slice_index": len(slices),
            "prev_coverage_reached": last_reached,
            "elapsed_sec": elapsed,
            "remaining_sec": remaining,
        }
        t0 = clock()
        res = slice_runner(ctx)
        wall = max(0.0, clock() - t0)
        if res is None:
            res = {}
        if not isinstance(res, Mapping):
            raise ValueError("slice_runner must return a mapping")
        raw_seconds = res.get("seconds")
        spent = 0.0
        if raw_seconds is not None:
            try:
                spent = float(raw_seconds)
            except (TypeError, ValueError):
                spent = 0.0
            if not math.isfinite(spent) or spent <= 0.0:
                spent = 0.0
        if spent <= 0.0:
            spent = wall if wall > 1e-9 else slice_sec
        spent = min(spent, remaining)
        if spent <= 0.0:
            spent = min(slice_sec, remaining)

        coverage = res.get("coverage")
        coverage_record = None
        raw_gain = res.get("coverage_gain")
        if isinstance(coverage, Mapping):
            reached_raw = coverage.get("reached")
            if (isinstance(reached_raw, (int, float)) and not isinstance(reached_raw, bool)
                    and math.isfinite(float(reached_raw)) and float(reached_raw) >= 0.0):
                reached = float(reached_raw)
                if raw_gain is None:
                    cov_gain = max(0.0, reached - last_reached)
                else:
                    cov_gain = _metric_nonneg(raw_gain, 0.0)
                last_reached = max(last_reached, reached)
            else:
                cov_gain = _metric_nonneg(raw_gain, 0.0) if raw_gain is not None else 0.0
                last_reached = last_reached + cov_gain
            coverage_record = dict(coverage)
        else:
            cov_gain = _metric_nonneg(raw_gain, 0.0) if raw_gain is not None else 0.0
            last_reached = last_reached + cov_gain

        crashes_raw = res.get("crashes", 0)
        if isinstance(crashes_raw, (list, tuple)):
            crashes_count = float(len(crashes_raw))
        else:
            crashes_count = _metric_nonneg(crashes_raw, 0.0)
        execs = _metric_nonneg(res.get("execs", 0), 0.0)

        crash_records = res.get("crash_records") or []
        if isinstance(crash_records, Mapping):
            crash_records = [crash_records]
        for c in crash_records:
            if isinstance(c, Mapping):
                c2 = dict(c)
                c2.setdefault("engine", engine)
                key = c2.get("stack_hash") or "%s|%s|%s" % (
                    c2.get("class"), c2.get("artifact"), c2.get("top_frames"))
                unique_bugs.setdefault(key, c2)
        crash_events = res.get("crash_events") or []
        if isinstance(crash_events, Mapping):
            crash_events = [crash_events]
        for c in crash_events:
            if isinstance(c, Mapping):
                c2 = dict(c)
                c2.setdefault("engine", engine)
                all_crashes.append(c2)

        crash_files = res.get("crash_files")
        if crash_files is None:
            crash_files = crashes_count
        crash_files = _metric_nonneg(crash_files, 0.0)
        crash_files_total += crash_files
        non_repro = _metric_nonneg(res.get("non_reproducible", 0), 0.0)
        non_repro_total += non_repro

        reward_raw = res.get("reward")
        if reward_raw is None:
            reward = compute_reward(coverage_gain=cov_gain, crashes=crashes_count,
                                    execs=execs, seconds=spent)
        elif isinstance(reward_raw, Mapping):
            metrics = dict(reward_raw)
            metrics.pop("seconds", None)
            reward = compute_reward(seconds=spent, **metrics)
        else:
            if isinstance(reward_raw, bool) or not isinstance(reward_raw, (int, float)):
                raise ValueError("slice reward must be a finite non-negative number")
            reward = float(reward_raw)
            if not math.isfinite(reward) or reward < 0.0:
                raise ValueError("slice reward must be a finite non-negative number")
        meta = res.get("meta")
        if meta is not None and not isinstance(meta, Mapping):
            raise ValueError("slice meta must be a mapping or None")
        meta_copy = dict(meta) if isinstance(meta, Mapping) else None
        scheduler.update(engine, reward, spent, meta=meta_copy)

        record = {
            "index": len(slices),
            "engine": engine,
            "seconds": spent,
            "requested_seconds": slice_sec,
            "reward": min(1.0, max(0.0, float(reward))),
            "coverage_gain": cov_gain,
            "crashes": int(crashes_count) if float(crashes_count).is_integer() else crashes_count,
            "crash_files": int(crash_files) if float(crash_files).is_integer() else crash_files,
            "execs": int(execs) if float(execs).is_integer() else execs,
            "non_reproducible": int(non_repro) if float(non_repro).is_integer() else non_repro,
            "synced_from_other_engines": int(_metric_nonneg(
                res.get("synced_from_other_engines", 0), 0.0)),
            "meta": meta_copy,
        }
        if coverage_record is not None:
            record["coverage"] = coverage_record
        err = res.get("error")
        if err:
            record["error"] = str(err)
            errors.append({"slice": len(slices), "engine": engine,
                           "error": str(err)})
        slices.append(record)
        elapsed += spent

    return {
        "slices": slices,
        "elapsed_sec": elapsed,
        "coverage_reached": last_reached,
        "unique_bugs": list(unique_bugs.values()),
        "crashes": all_crashes,
        "crash_files": crash_files_total,
        "non_reproducible": non_repro_total,
        "errors": errors,
        "scheduler": scheduler.state(),
    }


def run_adaptive_campaign(target_name, duration_min, engines_wanted, workdir,
                          cov_sample_min, fresh, report_path, slice_sec=30.0,
                          slice_runner=None, scheduler_obj=None, seed=None):
    """Sequential adaptive multi-engine campaign sharing one corpus.

    Each slice selects an engine with :class:`EngineScheduler`, runs a bounded
    slice (or invokes the injected ``slice_runner``), syncs new inputs into the
    shared corpus, measures coverage/crash metrics, updates the scheduler, and
    repeats until ``duration_min`` is exhausted.  ``slice_runner`` injection
    bypasses engine builds/detection for tests and custom harnesses; the real
    CLI path uses :func:`run_engine_slice`.
    """
    if isinstance(slice_sec, bool) or not isinstance(slice_sec, (int, float)):
        print("invalid slice-sec: %r" % (slice_sec,))
        return 2
    slice_sec = float(slice_sec)
    if not math.isfinite(slice_sec) or slice_sec <= 0.0:
        print("invalid slice-sec: %r" % (slice_sec,))
        return 2
    if isinstance(duration_min, bool) or not isinstance(duration_min, (int, float)):
        print("invalid duration: %r" % (duration_min,))
        return 2
    if not math.isfinite(float(duration_min)) or duration_min <= 0.0:
        print("invalid duration: %r" % (duration_min,))
        return 2

    hc.load_env_file()
    target_dir = find_target_dir(target_name)
    if target_dir is None:
        print("target not found: %s" % target_name)
        return 2
    try:
        manifest = hc.load_manifest(target_dir)
    except hc.ManifestError as e:
        print("manifest error: %s" % e)
        return 2
    fuzz = manifest["fuzz"]
    injected = slice_runner is not None
    if injected:
        engines = [e for e in (engines_wanted or manifest["engines"])]
        if not engines:
            print("no engines requested for %s" % target_name)
            return 2
        engines_avail = {}
    else:
        engines_avail = hc.detect_engines()
        engines = [e for e in (engines_wanted or manifest["engines"])
                   if engines_avail.get(e)]
        if not engines:
            print("no available engines for %s" % target_name)
            return 2

    seconds = max(1, int(round(duration_min * 60)))
    run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    camp_root = Path(workdir) / target_name / run_id
    camp_root.mkdir(parents=True, exist_ok=True)
    corpus_dir = camp_root / "corpus"
    corpus_dir.mkdir()
    logs_dir = camp_root / "logs"
    logs_dir.mkdir()
    crash_root = camp_root / "crashes"
    crash_root.mkdir()

    corpus_dir, notes, seed_err = hc.ensure_seeds(target_dir, manifest, camp_root)
    if seed_err:
        print("seed error: %s" % seed_err)
        return 2
    seen = set()
    for f in corpus_dir.iterdir():
        if f.is_file():
            seen.add(file_hash(f))
    if not fresh:
        prev = Path(workdir) / target_name / "latest_corpus"
        if prev.is_dir():
            copied = copy_new([prev], corpus_dir, seen, fuzz["max_len"] * 8)
            print("resumed corpus: %d new inputs from %s" % (copied, prev))
    initial_files = len(list(corpus_dir.iterdir()))
    print("[%s] target=%s engines=%s duration=%dmin scheduler=adaptive slice=%.1fs corpus=%d files"
          % (run_id, target_name, ",".join(engines), duration_min, slice_sec,
             initial_files))

    binaries = {}
    if not injected:
        for engine in engines:
            build_dir = camp_root / ("build-%s" % engine)
            binary, err = hc.build_target(target_dir, manifest, engine, "address",
                                          build_dir, engines_avail)
            if binary is None:
                print("build failed for %s: %s" % (engine, (err or "")[-500:]))
                return 2
            binaries[engine] = binary
    else:
        binaries = {engine: None for engine in engines}

    cv_binary = None
    if not injected:
        cv_binary, cv_err = hc.build_coverage_binary(
            target_dir, manifest, camp_root / "build-coverage", engines_avail)
    dict_path = target_dir / fuzz["dict"] if fuzz["dict"] else None
    crashy = bool(fuzz["expected_crash"])

    if scheduler_obj is not None:
        scheduler = scheduler_obj
    else:
        # --slice-sec bounds each slice; min == max keeps CLI slices predictable.
        try:
            scheduler = EngineScheduler(
                engines, seed=seed, min_slice_sec=slice_sec,
                max_slice_sec=slice_sec)
        except ValueError as e:
            print("scheduler error: %s" % e)
            return 2

    cov_build_dir = camp_root / "build-coverage"
    baseline_cov = 0.0
    if cv_binary is not None:
        try:
            cov = hc.measure_coverage(cv_binary, corpus_dir, cov_build_dir, manifest)
            af = (cov or {}).get("all_functions") or {}
            if af and isinstance(af.get("reached"), (int, float)):
                baseline_cov = float(af["reached"])
        except Exception:
            baseline_cov = 0.0

    def _runner(ctx):
        if injected:
            return slice_runner(ctx)
        full_ctx = dict(ctx)
        full_ctx.update({
            "target_dir": target_dir,
            "manifest": manifest,
            "fuzz": fuzz,
            "binary": binaries.get(ctx["engine"]),
            "cv_binary": cv_binary,
            "cov_build_dir": cov_build_dir,
            "corpus_dir": corpus_dir,
            "camp_root": camp_root,
            "crash_root": crash_root,
            "logs_dir": logs_dir,
            "dict_path": dict_path,
            "crashy": crashy,
            "seen": seen,
        })
        return run_engine_slice(full_ctx)

    adaptive = run_adaptive_slices(
        scheduler, _runner, seconds, available=engines,
        prev_coverage_reached=baseline_cov)
    elapsed = round(adaptive["elapsed_sec"], 1)
    slices = adaptive["slices"]
    unique_bugs = adaptive["unique_bugs"]
    all_crashes = adaptive["crashes"]
    adaptive_errors = adaptive.get("errors") or []
    successful_slices = [s for s in slices if not s.get("error")]
    final_files = len(list(corpus_dir.iterdir()))
    synced_total = sum(int(s.get("synced_from_other_engines", 0) or 0) for s in slices)

    final_cov = {}
    if cv_binary is not None:
        try:
            final_cov = hc.measure_coverage(cv_binary, corpus_dir, cov_build_dir,
                                            manifest)
        except Exception as e:
            final_cov = {"skipped": str(e)}

    samples = []
    t_cum = 0.0
    for s in slices:
        t_cum += float(s.get("seconds", 0.0))
        cov_rec = s.get("coverage")
        if isinstance(cov_rec, Mapping) and cov_rec.get("reached") is not None:
            samples.append({
                "t_min": round(t_cum / 60.0, 1),
                "reached": cov_rec.get("reached"),
                "pct": cov_rec.get("pct"),
                "engine": s.get("engine"),
            })

    engine_stats = {}
    for name in engines:
        eslices = [s for s in slices if s.get("engine") == name]
        execs_done = sum(_metric_nonneg(s.get("execs", 0), 0.0) for s in eslices)
        eng_seconds = sum(float(s.get("seconds", 0.0)) for s in eslices)
        crash_files = sum(_metric_nonneg(s.get("crash_files", 0), 0.0) for s in eslices)
        non_repro = sum(_metric_nonneg(s.get("non_reproducible", 0), 0.0) for s in eslices)
        stats = {
            "execs_done": int(execs_done) if float(execs_done).is_integer() else execs_done,
            "slices": len(eslices),
            "seconds": eng_seconds,
            "crash_files": int(crash_files) if float(crash_files).is_integer() else crash_files,
            "non_reproducible_or_resource": int(non_repro) if float(non_repro).is_integer() else non_repro,
        }
        if eng_seconds > 0:
            stats["execs_per_sec"] = round(execs_done / eng_seconds, 2)
        engine_stats[name] = stats

    minimized_dir = camp_root / "corpus_min"
    if "libfuzzer" in engines and binaries.get("libfuzzer") is not None:
        minimized_dir.mkdir()
        cmd = [str(binaries["libfuzzer"]), "-merge=1",
               "-rss_limit_mb=%d" % fuzz["rss_limit_mb"],
               "-max_total_time=180", "-timeout=%d" % fuzz["timeout_sec"],
               str(minimized_dir), str(corpus_dir)]
        merge_env = dict(os.environ)
        senv = hc.sanitizer_env("address", fuzz)
        if senv:
            merge_env.update(senv)
        try:
            subprocess.run(cmd, capture_output=True, timeout=400, env=merge_env)
        except Exception as e:
            print("minimize error: %s" % e)
        if not _dir_files(minimized_dir):
            shutil.copytree(corpus_dir, minimized_dir, dirs_exist_ok=True)
    else:
        shutil.copytree(corpus_dir, minimized_dir)
    minimized_files = len(list(minimized_dir.iterdir()))

    latest = Path(workdir) / target_name / "latest_corpus"
    if latest.exists():
        shutil.rmtree(latest)
    shutil.copytree(minimized_dir, latest)

    sched_state = dict(adaptive["scheduler"])
    sched_state["slices"] = slices
    report = {
        "schema_version": 1,
        "campaign": {
            "target": target_name, "run_id": run_id,
            "duration_min": duration_min, "elapsed_sec": elapsed,
            "engines": engines, "crashy_target": crashy,
            "resumed": not fresh and initial_files > 0,
            "scheduler_mode": "adaptive",
            "slice_sec": slice_sec,
            "scheduler": sched_state,
        },
        "corpus": {
            "initial_files": initial_files, "final_files": final_files,
            "synced_from_other_engines": synced_total,
            "minimized_files": minimized_files,
        },
        "coverage_samples": samples,
        "final_coverage": final_cov,
        "engine_stats": engine_stats,
        "crashes": all_crashes,
        "unique_bugs": unique_bugs,
        "errors": adaptive_errors,
        "campaign_dir": str(camp_root),
    }
    out = Path(report_path) if report_path else Path(workdir) / target_name / "last_report.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    with open(out, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, default=str)

    print("\n==== CAMPAIGN %s (%s) [adaptive] ====" % (target_name, run_id))
    print("duration: %.1f min (%ss)" % (elapsed / 60, elapsed))
    print("corpus: %d -> %d files -> %d minimized"
          % (initial_files, final_files, minimized_files))
    for line in scheduler.summary().splitlines():
        print(line)
    for name in engines:
        print("  %-12s %s" % (name, engine_stats[name]))
    if unique_bugs:
        print("unique bugs: %d" % len(unique_bugs))
        for b in unique_bugs:
            print("  [%s] %s: %s" % (b.get("engine"), b.get("class"), b.get("artifact")))
    else:
        print("unique bugs: 0")
    if adaptive_errors:
        print("slice errors: %d" % len(adaptive_errors))
        for e in adaptive_errors[:5]:
            print("  slice %s [%s]: %s" % (e.get("slice"), e.get("engine"), e.get("error")))
    print("report: %s" % out)
    print("campaign dir: %s" % camp_root)
    if adaptive_errors and not successful_slices:
        print("campaign failed: all adaptive slices errored")
        return 1
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="aifuzz fuzz",
        description="AIFuzz campaign runner: multi-engine parallel/adaptive fuzzing with shared corpus, coverage sampling, crash aggregation and corpus minimization",
        epilog="campaigns stack: each run resumes workdir/<target>/latest_corpus from the previous campaign (use --fresh to start over)")
    ap.add_argument("--target", required=True)
    ap.add_argument("--duration", type=float, required=True, help="minutes")
    ap.add_argument("--engines", help="comma separated subset of manifest engines")
    ap.add_argument("--workdir", default=str(Path.home() / ".aifuzz" / "campaigns"))
    ap.add_argument("--cov-sample", type=float, default=5, help="minutes between coverage samples")
    ap.add_argument("--fresh", action="store_true", help="do not resume previous campaign corpus")
    ap.add_argument("--json", default=None)
    ap.add_argument("--scheduler", choices=["parallel", "adaptive"], default="parallel",
                    help="engine scheduling mode: parallel (default) or adaptive UCB1 time slices")
    ap.add_argument("--slice-sec", type=float, default=30.0,
                    help="bounded seconds per engine slice in adaptive mode (default 30)")
    opts = ap.parse_args(argv)
    engines_wanted = [e for e in (opts.engines or "").split(",") if e] or None
    return run_campaign(opts.target, opts.duration, engines_wanted, opts.workdir,
                        opts.cov_sample, opts.fresh, opts.json,
                        scheduler=opts.scheduler, slice_sec=opts.slice_sec)


if __name__ == "__main__":
    sys.exit(main())
