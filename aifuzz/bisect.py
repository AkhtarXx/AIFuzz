"""Regression bisection: find the first commit where a crash artifact reproduces.

Uses a temporary git worktree and `git bisect run` with a helper that builds the
target from each checked-out commit and replays the artifact 3x with strict
crash evidence. Build failures or non-deterministic results are `git bisect
skip` (exit 125) instead of being misattributed. The artifact must be clean on
``--good`` (rc=0) and reproduce deterministically on ``--bad`` before bisecting.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

from . import __version__
from . import validator as hc
from . import verify as verify_mod
from .common import ROOT, find_target_dir, now_iso

BISECT_SCHEMA = "aifuzz.bisect.v1"

HELPER_SOURCE = r'''
import os
import sys
from pathlib import Path

from aifuzz import validator as hc
from aifuzz import verify as vf

wt = Path(sys.argv[1])
rel = sys.argv[2]
artifact = Path(os.environ["AIFUZZ_BISECT_ARTIFACT"])
try:
    hc.load_env_file()
    target_dir = wt / rel
    manifest = hc.load_manifest(target_dir)
    if manifest is None:
        sys.exit(125)
    engines = hc.detect_engines()
    if not engines.get("libfuzzer"):
        sys.exit(125)
    fuzz = manifest["fuzz"]
    sani = manifest.get("sanitizers") or ["address"]
    san = "address" if "address" in sani else sani[0]
    work = wt / ".aifuzz-bisect-build"
    hc.fresh_dir(work)
    binary, err = hc.build_target(target_dir, manifest, "libfuzzer", san, work, engines)
    if binary is None:
        sys.exit(125)
    env = hc.sanitizer_env(san, fuzz)
    runs = [vf._replay(binary, artifact, fuzz["timeout_sec"], env, fuzz) for _ in range(3)]
    # git bisect run convention: exit 0 = good (clean), 1-127 = bad (crash),
    # 125 = skip (inconclusive / build failure).
    if all((not r["crashed"]) and r["rc"] == 0 for r in runs):
        sys.exit(0)   # good: clean
    if (all(r["crashed"] for r in runs) and len({r["class"] for r in runs}) == 1
            and len({r["stack_hash"] for r in runs}) == 1):
        sys.exit(1)   # bad: crash reproduces deterministically
    sys.exit(125)     # inconclusive -> git bisect skip
except SystemExit:
    raise
except Exception as e:  # noqa: BLE001
    print("bisect helper error: %s" % e, file=sys.stderr)
    sys.exit(125)
'''


def _run(cmd, cwd=None, timeout=300, env=None):
    full_env = dict(os.environ)
    if env:
        full_env.update(env)
    return subprocess.run(cmd, cwd=str(cwd) if cwd else None, env=full_env,
                          capture_output=True, text=True, timeout=timeout)


def bisect_target(target, artifact, good, bad, repo=None, workdir=None):
    """Bisect a target's git history. Returns a report dict (never raises for inconclusive runs)."""
    hc.load_env_file()
    repo = Path(repo or ROOT).resolve()
    target_dir = find_target_dir(target)
    if target_dir is None:
        raise ValueError("target not found: %s" % target)
    artifact = Path(artifact).resolve()
    if not artifact.is_file():
        raise ValueError("artifact not found: %s" % artifact)
    try:
        rel = target_dir.resolve().relative_to(repo)
    except ValueError:
        raise ValueError("target dir %s is not inside repo %s (pass --repo)" % (target_dir, repo))
    if not (repo / ".git").exists():
        raise ValueError("not a git repository: %s" % repo)
    engines = hc.detect_engines()
    if not engines.get("libfuzzer"):
        raise RuntimeError("libFuzzer/clang toolchain unavailable")
    work = Path(workdir) if workdir else (Path.home() / ".aifuzz" / "bisect")
    work.mkdir(parents=True, exist_ok=True)
    wd = work / ("%s-%s" % (target, now_iso().replace(":", "").replace("-", "")[:15]))
    hc.fresh_dir(wd)
    helper = wd / "bisect_helper.py"
    helper.write_text(HELPER_SOURCE, encoding="utf-8")
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT) + os.pathsep + env.get("PYTHONPATH", "")
    env["AIFUZZ_BISECT_ARTIFACT"] = str(artifact)
    report = {
        "schema": BISECT_SCHEMA, "aifuzz_version": __version__,
        "target": target, "repo": str(repo), "artifact": str(artifact),
        "good": good, "bad": bad, "generated": now_iso(),
        "ok": False, "first_bad": None, "first_bad_info": None,
        "good_check": None, "bad_check": None, "log": "", "error": None,
    }

    def check_rev(rev):
        wt = wd / ("check-" + re.sub(r"[^A-Za-z0-9_.-]", "_", rev)[:40])
        if wt.exists():
            shutil.rmtree(wt)
        r = _run(["git", "-C", str(repo), "worktree", "add", "--detach", str(wt), rev],
                 cwd=repo, timeout=120)
        if r.returncode != 0:
            raise RuntimeError("git worktree add failed: %s" % (r.stderr or r.stdout)[-300:])
        try:
            rr = subprocess.run([sys.executable, str(helper), str(wt), str(rel).replace("\\", "/")],
                                cwd=str(wt), env=env, capture_output=True, text=True, timeout=600)
            return rr.returncode, (rr.stdout + rr.stderr)[-600:]
        finally:
            _run(["git", "-C", str(repo), "worktree", "remove", "--force", str(wt)], cwd=repo, timeout=60)

    try:
        good_rc, good_out = check_rev(good)
        bad_rc, bad_out = check_rev(bad)
        report["good_check"] = {"rev": good, "rc": good_rc, "clean": good_rc == 0, "detail": good_out}
        report["bad_check"] = {"rev": bad, "rc": bad_rc, "reproduces": bad_rc == 1, "detail": bad_out}
        if good_rc != 0 or bad_rc != 1:
            report["error"] = ("endpoint check failed: good must be clean (helper rc=0) and bad "
                               "must reproduce deterministically (helper rc=1)")
            return report
        wt = wd / "bisect-wt"
        r = _run(["git", "-C", str(repo), "worktree", "add", "--detach", str(wt), bad],
                 cwd=repo, timeout=120)
        if r.returncode != 0:
            raise RuntimeError("git worktree add failed: %s" % (r.stderr or r.stdout)[-300:])
        try:
            _run(["git", "-C", str(wt), "bisect", "start", bad, good], cwd=wt, timeout=60)
            r = _run(["git", "-C", str(wt), "bisect", "run",
                      sys.executable, str(helper), str(wt), str(rel).replace("\\", "/")],
                     cwd=wt, timeout=1800, env=env)
            log = (r.stdout or "") + (r.stderr or "")
            report["log"] = log[-5000:]
            m = re.search(r"([0-9a-f]{40}) is the first bad commit", log)
            first = m.group(1) if m else None
            if not first and r.returncode == 0:
                rr = _run(["git", "-C", str(wt), "rev-parse", "HEAD"], cwd=wt, timeout=30)
                if rr.returncode == 0:
                    first = rr.stdout.strip()
            report["first_bad"] = first
            report["ok"] = bool(first)
            if first:
                info = _run(["git", "-C", str(repo), "show", "-s", "--format=%H%n%an%n%aI%n%s", first],
                            cwd=repo, timeout=30)
                report["first_bad_info"] = info.stdout.strip()
        finally:
            _run(["git", "-C", str(wt), "bisect", "reset"], cwd=wt, timeout=60)
            _run(["git", "-C", str(repo), "worktree", "remove", "--force", str(wt)], cwd=repo, timeout=60)
    except Exception as e:  # noqa: BLE001
        report["error"] = "bisect failed: %s" % e
    return report


def render_bisect_text(report):
    lines = ["=== BISECT: %s ===" % report.get("target")]
    lines.append("good=%s bad=%s artifact=%s" % (report.get("good"), report.get("bad"),
                                                 report.get("artifact")))
    gc = report.get("good_check") or {}
    bc = report.get("bad_check") or {}
    lines.append("endpoint checks: good clean=%s (rc=%s), bad reproduces=%s (rc=%s)"
                 % (gc.get("clean"), gc.get("rc"), bc.get("reproduces"), bc.get("rc")))
    if report.get("error"):
        lines.append("error: %s" % report["error"])
    if report.get("first_bad"):
        lines.append("FIRST BAD COMMIT: %s" % report["first_bad"])
        if report.get("first_bad_info"):
            lines.append(report["first_bad_info"])
    else:
        lines.append("result: inconclusive (no first bad commit found)")
    if report.get("log"):
        lines.append("--- git bisect log (tail) ---")
        lines.append("\n".join(report["log"].splitlines()[-12:]))
    return "\n".join(lines)
