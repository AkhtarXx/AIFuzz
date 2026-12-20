"""Crash triage: replay, classify, minimize, scope-check, dedupe and report."""
from __future__ import annotations

import shutil
import time
from pathlib import Path

from . import __version__
from . import cluster as cluster_mod
from . import dedup as dedup_mod
from . import scope as scope_mod
from . import validator as hc
from . import verify as verify_mod
from .common import find_target_dir, now_iso, sha256_file

TRIAGE_SCHEMA = "aifuzz.triage.v1"
RESOURCE_CLASSES = {"oom", "timeout", "leak", "wall-timeout", "unknown"}


def collect_artifacts(paths, max_artifacts=100):
    out = []
    seen = set()
    for p in paths:
        p = Path(p)
        if p.is_dir():
            files = sorted(q for q in p.rglob("*") if q.is_file())
        elif p.is_file():
            files = [p]
        else:
            continue
        for f in files:
            if f.name.startswith(".") or f.name.upper().startswith("README"):
                continue
            if f.name in ("fuzzer_stats",) or f.suffix in (".log", ".json", ".yaml", ".yml"):
                continue
            key = str(f.resolve())
            if key in seen:
                continue
            seen.add(key)
            out.append(f)
            if len(out) >= max_artifacts:
                return out
    return out


def _retain(artifact, raw_dir, idx):
    raw_dir.mkdir(parents=True, exist_ok=True)
    sha = sha256_file(artifact)
    dest = raw_dir / ("%04d-%s.bin" % (idx, sha[:16]))
    try:
        shutil.copy2(artifact, dest)
        return {"path": str(artifact), "sha256": sha, "size": artifact.stat().st_size,
                "retained_path": str(dest)}
    except OSError:
        return {"path": str(artifact), "sha256": sha,
                "size": artifact.stat().st_size if artifact.is_file() else None,
                "retained_path": None}


def _minimize(binary, artifact, timeout_sec, fuzz, env, work, tag, budget,
              target_class, target_hash):
    if budget <= 2:
        return None, "budget exhausted before minimization"
    try:
        data = artifact.read_bytes()
    except OSError as e:
        return None, "cannot read artifact: %s" % e
    if len(data) > (1 << 20):
        return None, "artifact too large for bounded delta debugging"
    deadline = time.time() + max(2.0, min(budget, 60.0))
    cand_path = work / ("min-cand-%s" % tag)
    state = {"attempts": 0, "cut": False}

    def predicate(cand):
        if state["cut"] or time.time() > deadline:
            state["cut"] = True
            return False
        state["attempts"] += 1
        try:
            cand_path.write_bytes(cand)
        except OSError:
            return False
        rr = verify_mod._replay(binary, cand_path, timeout_sec, env, fuzz)
        return bool(rr["crashed"] and rr["class"] == target_class
                    and rr["stack_hash"] == target_hash)

    best, attempts, reduced = verify_mod.minimize_artifact_bytes(data, predicate, max_attempts=120)
    min_path = work / ("min-%s" % tag)
    min_path.write_bytes(best)
    return min_path, {"attempts": attempts, "reduced": reduced, "budget_cut": state["cut"]}


def triage_artifacts(target_name, artifact_paths, workdir=None, max_artifacts=50,
                     budget_sec=300, minimize=True, replay_count=3, timeout_sec=None,
                     registry=None, sanitizer="address"):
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
    replay_count = max(1, int(replay_count))
    engines = hc.detect_engines()
    if not engines.get("libfuzzer"):
        raise RuntimeError("libFuzzer/clang toolchain unavailable")
    work = Path(workdir) if workdir else (Path.home() / ".aifuzz" / "triage")
    work = work / ("%s-%s" % (manifest["name"], now_iso().replace(":", "").replace("-", "")[:15]))
    hc.fresh_dir(work)
    binary, err = hc.build_target(target_dir, manifest, "libfuzzer", sanitizer,
                                  work / "build-libfuzzer", engines)
    if binary is None:
        raise RuntimeError("triage build failed: %s" % (err or "")[-500:])
    env = hc.sanitizer_env(sanitizer, fuzz)
    artifacts = collect_artifacts(artifact_paths, max_artifacts=max_artifacts + 1)
    pre_truncated = len(artifacts) > max_artifacts
    artifacts = artifacts[:max_artifacts]
    report = {
        "schema": TRIAGE_SCHEMA, "aifuzz_version": __version__,
        "target": manifest["name"], "generated": now_iso(),
        "summary": {"artifacts_scanned": len(artifacts), "unique_bugs": 0,
                    "confirmed_crashes": 0, "non_crashes": 0, "in_scope_bugs": 0,
                    "out_of_scope_bugs": 0, "known_duplicates": 0, "regressions": 0,
                    "truncated": pre_truncated, "budget_exhausted": False},
        "bugs": [], "non_crashes": [],
        "artifacts": {"scanned": len(artifacts), "truncated_by_cap": pre_truncated,
                      "raw_dir": str(work / "raw")},
        "provenance": {"tools": {"clang": engines["libfuzzer"].get("detail")},
                       "git": hc.git_info(), "workdir": str(work),
                       "sanitizer": sanitizer, "binary_sha256": sha256_file(binary),
                       "manifest_sha256": sha256_file(target_dir / "manifest.yaml")},
    }
    if not artifacts:
        return report
    try:
        scope = scope_mod.load_scope(target_dir, manifest)
    except scope_mod.ScopeError as e:
        raise RuntimeError("scope error: %s" % e)
    start = time.time()
    confirmed = []
    raw_dir = work / "raw"
    for idx, art in enumerate(artifacts):
        if time.time() - start > budget_sec:
            report["summary"]["truncated"] = True
            report["summary"]["budget_exhausted"] = True
            break
        retained = _retain(art, raw_dir, idx)
        runs = [verify_mod._replay(binary, art, timeout_sec, env, fuzz)
                for _ in range(replay_count)]
        crashed = [r for r in runs if r["crashed"]]
        cls = runs[0]["class"]
        frames = runs[0]["frames"]
        det = (len(crashed) == replay_count
               and len({r["class"] for r in crashed}) == 1
               and len({r["stack_hash"] for r in crashed}) == 1)
        crash_like = cls.startswith(verify_mod.CRASH_LIKE_PREFIX) or cls in ("ubsan", "signal")
        if not det or cls in RESOURCE_CLASSES or not crash_like:
            report["non_crashes"].append({
                "artifact": str(art), "class": cls, "deterministic": det,
                "crashes": len(crashed), "retained_path": retained.get("retained_path"),
                "reason": "resource class" if cls in RESOURCE_CLASSES
                else "non-deterministic or not crash-like"})
            continue
        confirmed.append({
            "artifact": str(art), "sha256": retained["sha256"], "size": retained["size"],
            "retained_path": retained.get("retained_path"), "retained": retained,
            "class": cls, "frames": frames, "stack_hash": runs[0]["stack_hash"],
            "deterministic": True, "replays_tail": runs[0]["tail"],
        })
    groups, collisions = dedup_mod.cluster(confirmed)
    unique = {}
    for dk, items in groups.items():
        first = items[0]
        unique[dk] = {
            "dedup_key": dk, "crash_state": first["crash_state"],
            "artifact": first["artifact"], "sha256": first["sha256"], "size": first["size"],
            "retained_path": first["retained_path"], "class": first["class"],
            "frames": first["frames"], "stack_hash": first["stack_hash"],
            "deterministic": True, "artifact_count": len(items),
            "artifacts": [it["retained"] for it in items],
            "replays_tail": first.get("replays_tail", ""),
        }
    report["dedup"] = {
        "method": "class + normalized top-8 source frames + fault location",
        "dedup_key_groups": len(unique),
        "stack_hash_groups": len({c["stack_hash"] for c in confirmed if c.get("stack_hash")}),
        "collision_candidates": collisions,
    }
    report["summary"]["stack_hash_collisions"] = len(collisions)
    report["summary"]["confirmed_crashes"] = sum(b["artifact_count"] for b in unique.values())
    for i, (dk, entry) in enumerate(unique.items()):
        bug = dict(entry)
        bug["minimized"] = {"attempted": False, "ok": False}
        if minimize:
            remaining = budget_sec - (time.time() - start)
            min_path, min_info = _minimize(binary, Path(entry["artifact"]), timeout_sec,
                                           fuzz, env, work, str(i), remaining,
                                           entry["class"], entry["stack_hash"])
            bug["minimized"]["attempted"] = True
            if min_path is not None:
                mruns = [verify_mod._replay(binary, min_path, timeout_sec, env, fuzz)
                         for _ in range(3)]
                m_classes = {r["class"] for r in mruns}
                m_hashes = {r["stack_hash"] for r in mruns}
                if (all(r["crashed"] for r in mruns) and len(m_classes) == 1
                        and len(m_hashes) == 1 and mruns[0]["class"] == entry["class"]
                        and mruns[0]["stack_hash"] == entry["stack_hash"]):
                    bug["minimized"].update({
                        "ok": True, "path": str(min_path), "sha256": sha256_file(min_path),
                        "size": min_path.stat().st_size, "original_size": entry["size"],
                        "attempts": min_info.get("attempts"),
                        "reduced": min_info.get("reduced"),
                    })
                    if min_info.get("reduced"):
                        bug["repro_artifact"] = str(min_path)
                    if min_info.get("budget_cut"):
                        report["summary"]["budget_exhausted"] = True
                else:
                    bug["minimized"]["detail"] = "minimized artifact did not deterministically reproduce same class/hash"
            else:
                bug["minimized"]["detail"] = min_info if isinstance(min_info, str) else "minimizer produced no artifact"
                if isinstance(min_info, str) and "budget" in min_info:
                    report["summary"]["budget_exhausted"] = True
        bug.setdefault("repro_artifact", entry["artifact"])
        bug["repro_cmd"] = "%s %s" % (binary, bug["repro_artifact"])
        sres = scope_mod.check_frames_scope(entry["frames"], scope, manifest)
        bug["scope"] = {"ok": sres["ok"], "verdict": sres["verdict"], "reason": sres["reason"],
                        "top_frame": sres.get("top_frame")}
        top = sres.get("top_frame") or {}
        bug["root_cause"] = {"function": top.get("function"), "file": top.get("file"),
                             "line": top.get("line"),
                             "source_line": verify_mod._read_source_line(
                                 target_dir, entry["frames"][0]) if entry["frames"] else None}
        bug["severity_guess"] = verify_mod._severity(
            {"class": entry["class"], "replays_tail": entry.get("replays_tail", "")})
        try:
            match = verify_mod._find_known_bug({}, entry["stack_hash"], scope, registry,
                                               dedup_key=dk)
        except verify_mod.RegistryError as e:
            raise RuntimeError(str(e))
        if match is not None and str(match.get("status") or "").lower() in verify_mod.FIXED_STATUSES:
            bug["duplicate_of"] = None
            bug["regression_of"] = match
        else:
            bug["duplicate_of"] = match
            bug["regression_of"] = None
        report["bugs"].append(bug)
    apply_clustering(report)
    report["summary"]["unique_bugs"] = len(report["bugs"])
    report["summary"]["non_crashes"] = len(report["non_crashes"])
    report["summary"]["in_scope_bugs"] = len([b for b in report["bugs"] if b["scope"]["ok"]])
    report["summary"]["out_of_scope_bugs"] = len([b for b in report["bugs"] if not b["scope"]["ok"]])
    report["summary"]["known_duplicates"] = len([b for b in report["bugs"] if b.get("duplicate_of")])
    report["summary"]["regressions"] = len([b for b in report["bugs"] if b.get("regression_of")])
    report["artifacts"]["triage_dir"] = str(work)
    return report


def apply_clustering(report):
    """Attach CASR-style stack-similarity clusters to triage bugs (in place)."""
    bugs = report.get("bugs") or []
    if not bugs:
        report["clustering"] = {"method": "casr-style-stack-similarity",
                                "threshold": cluster_mod.DEFAULT_THRESHOLD, "clusters": []}
        report.setdefault("summary", {})["clusters"] = 0
        return report
    entries = [{"class": b.get("class"), "frames": b.get("frames") or b.get("top_frames") or [],
                "stack_hash": b.get("stack_hash"), "dedup_key": b.get("dedup_key"),
                "artifact": b.get("artifact")} for b in bugs]
    cl = cluster_mod.cluster_crashes(entries)
    for i, b in enumerate(bugs):
        b["cluster_id"] = cl["assignments"].get(i)
    report["clustering"] = {
        "method": cl["method"], "threshold": cl["threshold"],
        "clusters": [{
            "cluster_id": c["cluster_id"], "size": c["size"], "classes": c["classes"],
            "dedup_keys": c["dedup_keys"], "artifacts": c["artifacts"],
            "top_frames": c["top_frames"], "similarity_min": c["similarity_min"],
        } for c in cl["clusters"]],
    }
    report.setdefault("summary", {})["clusters"] = len(cl["clusters"])
    return report


def render_triage_text(report):
    s = report.get("summary", {})
    lines = ["=== TRIAGE: %s ===" % report.get("target")]
    lines.append("artifacts scanned: %d | unique bugs: %d | confirmed crashes: %d | non-crashes: %d"
                 % (s.get("artifacts_scanned", 0), s.get("unique_bugs", 0),
                    s.get("confirmed_crashes", 0), s.get("non_crashes", 0)))
    lines.append("in-scope: %d | out-of-scope: %d | known duplicates: %d | regressions: %d%s"
                 % (s.get("in_scope_bugs", 0), s.get("out_of_scope_bugs", 0),
                    s.get("known_duplicates", 0), s.get("regressions", 0),
                    " | TRUNCATED" if s.get("truncated") else ""))
    ded = report.get("dedup") or {}
    if ded:
        lines.append("dedup: %d dedup-key groups vs %d stack-hash groups | collision candidates: %d"
                     % (ded.get("dedup_key_groups", 0), ded.get("stack_hash_groups", 0),
                        len(ded.get("collision_candidates", []))))
    for col in (ded.get("collision_candidates") or []):
        lines.append("  collision candidate: stack %s -> dedup keys %s"
                     % (col.get("stack_hash"), ", ".join(col.get("dedup_keys", []))))
    clu = report.get("clustering") or {}
    if clu:
        lines.append("clustering: %d stack-similarity cluster(s) (threshold %s)"
                     % (len(clu.get("clusters", [])), clu.get("threshold")))
    for i, b in enumerate(report.get("bugs", []), 1):
        lines.append("")
        lines.append("%d. [%s] %s  stack=%s dedup=%s cluster=%s artifacts=%d"
                     % (i, b["severity_guess"]["severity"], b["class"], b["stack_hash"],
                        b.get("dedup_key", "?"), b.get("cluster_id", "?"), b["artifact_count"]))
        lines.append("   scope: %s - %s" % ("IN" if b["scope"]["ok"] else "OUT", b["scope"]["reason"]))
        for f in b["frames"][:4]:
            lines.append("   frame: %s" % f)
        if b.get("root_cause", {}).get("source_line"):
            lines.append("   source: %s" % b["root_cause"]["source_line"].get("text"))
        if b["minimized"].get("ok"):
            lines.append("   minimized: %d -> %d bytes (%s)"
                         % (b["minimized"]["original_size"], b["minimized"]["size"],
                            b["minimized"]["sha256"][:16]))
        if b.get("duplicate_of"):
            lines.append("   duplicate of: %s" % b["duplicate_of"])
        if b.get("regression_of"):
            lines.append("   regression of fixed bug: %s" % b["regression_of"])
        lines.append("   artifacts retained: %d (%s)" % (
            len(b.get("artifacts", [])), b.get("retained_path")))
        lines.append("   repro: %s" % b["repro_cmd"])
    return "\n".join(lines)


def render_triage_markdown(report):
    s = report.get("summary", {})
    lines = ["# Crash Triage Report - %s" % report.get("target"), ""]
    lines.append("- Generated: %s" % report.get("generated"))
    lines.append("- Artifacts scanned: **%d** | unique bugs: **%d** | confirmed crashes: **%d** | non-crashes: %d"
                 % (s.get("artifacts_scanned", 0), s.get("unique_bugs", 0),
                    s.get("confirmed_crashes", 0), s.get("non_crashes", 0)))
    lines.append("- In-scope bugs: **%d** | out-of-scope: %d | known duplicates: %d | regressions: %d"
                 % (s.get("in_scope_bugs", 0), s.get("out_of_scope_bugs", 0),
                    s.get("known_duplicates", 0), s.get("regressions", 0)))
    if s.get("truncated"):
        lines.append("- **WARNING:** triage was truncated (artifact cap or time budget exhausted).")
    ded = report.get("dedup") or {}
    if ded:
        lines.append("- Dedup: %d dedup-key groups vs %d stack-hash groups; collision candidates: %d"
                     % (ded.get("dedup_key_groups", 0), ded.get("stack_hash_groups", 0),
                        len(ded.get("collision_candidates", []))))
        for col in (ded.get("collision_candidates") or []):
            lines.append("  - collision candidate: stack `%s` maps to dedup keys `%s`"
                         % (col.get("stack_hash"), "`, `".join(col.get("dedup_keys", []))))
    clu = report.get("clustering") or {}
    if clu:
        lines.append("- Stack-similarity clustering (CASR-style): **%d** cluster(s), threshold %s"
                     % (len(clu.get("clusters", [])), clu.get("threshold")))
    lines.append("")
    for i, b in enumerate(report.get("bugs", []), 1):
        lines.append("## %d. `%s` - %s" % (i, b["class"], b["stack_hash"]))
        lines.append("")
        lines.append("- **Dedup key (class + top-8 source frames + fault location):** `%s`"
                     % b.get("dedup_key", "?"))
        lines.append("- **Stack-similarity cluster:** `%s`" % b.get("cluster_id", "?"))
        lines.append("- **Severity guess:** %s - %s" % (
            b["severity_guess"]["severity"], b["severity_guess"]["rationale"]))
        lines.append("- **Scope:** %s - %s" % (
            "IN SCOPE" if b["scope"]["ok"] else "OUT OF SCOPE", b["scope"]["reason"]))
        lines.append("- **Artifacts collapsed:** %d | deterministic replay: %s"
                     % (b["artifact_count"], b["deterministic"]))
        if b.get("duplicate_of"):
            lines.append("- **Duplicate of:** `%s` (%s)" % (
                b["duplicate_of"].get("id"), b["duplicate_of"].get("source")))
        if b.get("regression_of"):
            lines.append("- **Regression of fixed bug:** `%s`" % b["regression_of"].get("id"))
        lines.append("- **Top frames:**")
        for f in b["frames"][:5]:
            lines.append("  - `%s`" % f)
        if b.get("root_cause", {}).get("source_line"):
            rc = b["root_cause"]["source_line"]
            lines.append("- **Source:** `%s:%s` - `%s`" % (rc["file"], rc["line"], rc["text"]))
        if b["minimized"].get("ok"):
            lines.append("- **Minimized:** %d -> %d bytes (`%s`)"
                         % (b["minimized"]["original_size"], b["minimized"]["size"],
                            b["minimized"]["sha256"][:16]))
        lines.append("- **Repro:** `%s`" % b["repro_cmd"])
        lines.append("- **Raw artifacts retained:**")
        for a in b.get("artifacts", [])[:20]:
            lines.append("  - `%s` (sha256 `%s`)%s" % (
                a["path"], a["sha256"][:16],
                " -> `%s`" % a["retained_path"] if a.get("retained_path") else ""))
        if len(b.get("artifacts", [])) > 20:
            lines.append("  - ... and %d more" % (len(b["artifacts"]) - 20))
        lines.append("")
    if report.get("non_crashes"):
        lines.append("## Rejected / non-crash artifacts")
        lines.append("")
        for n in report["non_crashes"][:30]:
            lines.append("- `%s` - class=%s deterministic=%s (%s)"
                         % (Path(n["artifact"]).name, n["class"], n["deterministic"], n["reason"]))
    return "\n".join(lines) + "\n"
