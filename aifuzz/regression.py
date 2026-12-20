"""Corpus regression gate: replay a corpus against the current build.

A fuzzer corpus is also a regression suite: every input that ever reached new
coverage should keep replaying cleanly. Exit 0 = clean, 1 = at least one input
crashes (regression), 2 = error. Crashes are classified, deduped by dedup_key
and reported with artifact hashes; resource classes (OOM/timeout/leak) are
counted separately from crashes.
"""
from __future__ import annotations

from pathlib import Path

from . import __version__
from . import dedup as dedup_mod
from . import triage as triage_mod
from . import validator as hc
from . import verify as verify_mod
from .common import dump_json, find_target_dir, now_iso, sha256_file

REGRESSION_SCHEMA = "aifuzz.regression.v1"


def regression_check(target_name, corpus_paths, workdir=None, timeout_sec=None,
                     sanitizer="auto", max_files=20000):
    target_dir = find_target_dir(target_name)
    if target_dir is None:
        raise ValueError("target not found: %s" % target_name)
    hc.load_env_file()
    manifest = hc.load_manifest(target_dir)
    if sanitizer in (None, "auto"):
        sanitizer = "python" if manifest.get("language") == "python" else "address"
    if sanitizer not in (manifest.get("sanitizers") or []):
        raise ValueError("manifest does not declare sanitizer %r" % sanitizer)
    fuzz = manifest["fuzz"]
    timeout_sec = timeout_sec or fuzz["timeout_sec"]
    engines = hc.detect_engines()
    if not engines.get("libfuzzer"):
        raise RuntimeError("libFuzzer/clang toolchain unavailable")
    work = Path(workdir) if workdir else (Path.home() / ".aifuzz" / "regression")
    work = work / ("%s-%s" % (manifest["name"], now_iso().replace(":", "").replace("-", "")[:15]))
    hc.fresh_dir(work)
    binary, err = hc.build_target(target_dir, manifest, "libfuzzer", sanitizer,
                                  work / "build-libfuzzer", engines)
    if binary is None:
        raise RuntimeError("regression build failed: %s" % (err or "")[-500:])
    env = hc.sanitizer_env(sanitizer, fuzz)
    files = triage_mod.collect_artifacts(corpus_paths, max_artifacts=max_files + 1)
    truncated = len(files) > max_files
    files = files[:max_files]
    report = {
        "schema": REGRESSION_SCHEMA, "aifuzz_version": __version__,
        "target": manifest["name"], "generated": now_iso(),
        "corpus_files": len(files), "truncated": truncated,
        "clean": 0, "crashes": [], "resource_or_inconclusive": [],
        "unique_crashes": 0, "ok": True,
        "provenance": {"sanitizer": sanitizer, "git": hc.git_info(),
                       "binary_sha256": sha256_file(binary),
                       "manifest_sha256": sha256_file(target_dir / "manifest.yaml"),
                       "workdir": str(work)},
    }
    crashed_entries = []
    for idx, f in enumerate(files):
        rr = verify_mod._replay(binary, f, timeout_sec, env, fuzz)
        if rr["crashed"]:
            entry = {"artifact": str(f), "sha256": sha256_file(f), "class": rr["class"],
                     "frames": rr["frames"], "stack_hash": rr["stack_hash"]}
            crashed_entries.append(entry)
        elif rr["rc"] == 0:
            report["clean"] += 1
        else:
            report["resource_or_inconclusive"].append({
                "artifact": str(f), "class": rr["class"], "rc": rr["rc"]})
    groups, collisions = dedup_mod.cluster(crashed_entries)
    for dk, items in groups.items():
        first = items[0]
        report["crashes"].append({
            "dedup_key": dk, "crash_state": first["crash_state"],
            "class": first["class"], "stack_hash": first["stack_hash"],
            "artifact": first["artifact"], "sha256": first["sha256"],
            "frames": first["frames"], "artifact_count": len(items),
            "artifacts": [it["artifact"] for it in items],
        })
    report["unique_crashes"] = len(report["crashes"])
    report["dedup"] = {"collision_candidates": collisions,
                       "dedup_key_groups": len(groups),
                       "stack_hash_groups": len({c["stack_hash"] for c in crashed_entries if c.get("stack_hash")})}
    report["ok"] = len(report["crashes"]) == 0 and len(report["resource_or_inconclusive"]) == 0
    return report


def render_regression_text(report):
    lines = ["=== REGRESSION: %s ===" % report.get("target")]
    lines.append("corpus files: %d | clean: %d | unique crashes: %d | resource/inconclusive: %d%s"
                 % (report.get("corpus_files", 0), report.get("clean", 0),
                    report.get("unique_crashes", 0),
                    len(report.get("resource_or_inconclusive", [])),
                    " | TRUNCATED" if report.get("truncated") else ""))
    lines.append("status: %s" % ("PASS (clean)" if report.get("ok") else "FAIL (regressions found)"))
    for i, c in enumerate(report.get("crashes", []), 1):
        lines.append("%d. [%s] %s stack=%s dedup=%s artifacts=%d  e.g. %s"
                     % (i, c["class"], c["class"], c["stack_hash"], c["dedup_key"],
                        c["artifact_count"], c["artifact"]))
    for r in report.get("resource_or_inconclusive", [])[:10]:
        lines.append("resource/inconclusive: %s class=%s rc=%s"
                     % (r["artifact"], r["class"], r["rc"]))
    return "\n".join(lines)


def render_regression_markdown(report):
    lines = ["# Corpus Regression Report - %s" % report.get("target"), ""]
    lines.append("- Corpus files: **%d** | clean: **%d** | unique crashes: **%d** | resource/inconclusive: %d"
                 % (report.get("corpus_files", 0), report.get("clean", 0),
                    report.get("unique_crashes", 0),
                    len(report.get("resource_or_inconclusive", []))))
    lines.append("- Status: **%s**" % ("PASS (clean)" if report.get("ok") else "FAIL (regressions found)"))
    lines.append("")
    for i, c in enumerate(report.get("crashes", []), 1):
        lines.append("## %d. `%s` - %s" % (i, c["class"], c["stack_hash"]))
        lines.append("")
        lines.append("- dedup key: `%s` | artifacts: %d" % (c["dedup_key"], c["artifact_count"]))
        lines.append("- artifact: `%s` (sha256 `%s`)" % (c["artifact"], c["sha256"][:16]))
        for f in c["frames"][:4]:
            lines.append("  - frame: `%s`" % f)
        lines.append("")
    if report.get("resource_or_inconclusive"):
        lines.append("## Resource / inconclusive artifacts")
        lines.append("")
        for r in report["resource_or_inconclusive"][:30]:
            lines.append("- `%s` - class=%s rc=%s" % (r["artifact"], r["class"], r["rc"]))
    return "\n".join(lines) + "\n"
