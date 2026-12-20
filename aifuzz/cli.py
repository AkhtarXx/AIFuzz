"""AIFuzz unified CLI: one repo for manual, automated and AI-driven fuzzing."""
from __future__ import annotations

import argparse
import json
import os
import platform
import shutil
import sys
from pathlib import Path

from . import __version__
from . import agent as agent_mod
from . import bisect as bisect_mod
from . import campaign as campaign_mod
from . import mcp_server as mcp_mod
from . import orchestrator as orch_mod
from . import regression as regression_mod
from . import sandbox as sandbox_mod
from . import sarif as sarif_mod
from . import scope as scope_mod
from . import triage as triage_mod
from . import validator as hc
from . import verify as verify_mod
from .common import ROOT, dump_json, find_target_dir, list_target_dirs, now_iso, sha256_file


def _load_target_summary(d):
    try:
        m = hc.load_manifest(d)
    except Exception as e:  # noqa: BLE001
        return {"name": d.name, "path": str(d), "error": str(e)}
    fuzz = m.get("fuzz", {})
    return {"name": m["name"], "path": str(d), "description": m.get("description", ""),
            "engines": m.get("engines", []), "sanitizers": m.get("sanitizers", []),
            "expected_crash": bool(fuzz.get("expected_crash", False)),
            "custom_mutator": bool(fuzz.get("custom_mutator", False)),
            "tags": m.get("tags", []),
            "has_scope": (d / scope_mod.SCOPE_FILE).is_file()}


def cmd_doctor(args):
    hc.load_env_file()
    engines = hc.detect_engines()
    targets = [_load_target_summary(d) for d in list_target_dirs()]
    info = {
        "aifuzz_version": __version__,
        "python": platform.python_version(),
        "python_ok": sys.version_info >= (3, 10),
        "platform": platform.platform(),
        "git": hc.git_info(),
        "engines": {k: ({"available": True, "detail": v.get("detail") or v.get("cc")}
                        if v else {"available": False})
                    for k, v in engines.items()},
        "llvm_tools": {t: bool(shutil.which(t)) for t in ("llvm-cov", "llvm-profdata")},
        "targets": len(targets),
        "target_names": [t["name"] for t in targets],
        "env_file": str(Path.home() / ".aifuzz" / "env.sh"),
        "env_file_present": (Path.home() / ".aifuzz" / "env.sh").is_file(),
    }
    sb_detect = sandbox_mod.detect()
    sb_probe = sandbox_mod.probe() if sb_detect.get("available") else {
        "ok": False, "detail": sb_detect.get("detail", "unavailable")}
    sandbox_required = os.environ.get("AIFUZZ_SANDBOX", "").strip().lower() == "require"
    info["sandbox"] = {"detect": sb_detect, "probe": sb_probe,
                       "required": sandbox_required,
                       "ok": bool(sb_probe.get("ok"))}
    core_ok = bool(info["python_ok"] and engines.get("libfuzzer") and targets)
    info["ok"] = core_ok and (not sandbox_required or bool(sb_probe.get("ok")))
    if args.json:
        print(json.dumps(info, indent=2, default=str))
    else:
        print("AIFuzz %s doctor" % __version__)
        print("  python: %s (%s)" % (platform.python_version(), "ok" if info["python_ok"] else "too old"))
        for k, v in info["engines"].items():
            print("  engine %-12s %s" % (k, ("AVAILABLE " + str(v.get("detail", ""))) if v["available"] else "missing"))
        print("  llvm tools: %s" % ", ".join("%s=%s" % (k, "ok" if v else "MISSING")
                                            for k, v in info["llvm_tools"].items()))
        print("  targets: %d (%s)" % (info["targets"], ", ".join(info["target_names"]) or "none"))
        print("  env.sh: %s" % ("present" if info["env_file_present"] else "absent"))
        print("  sandbox: %s%s" % ("%s (probe %s)" % (sb_detect.get("backend"), "ok" if sb_probe.get("ok") else "failed: " + str(sb_probe.get("detail", ""))[:60])
                                   if sb_detect.get("available") else sb_detect.get("detail"),
                                   " [REQUIRED]" if sandbox_required else " [optional]"))
        status_line = "READY" if info["ok"] else (
            "NOT READY (AIFUZZ_SANDBOX=require but sandbox unusable)" if core_ok
            else "NOT READY (need python>=3.10, clang/libFuzzer, targets)")
        print("  status: %s" % status_line)
        if not core_ok:
            print("  next: install the toolchain with `bash scripts/setup_wsl.sh` inside WSL/Linux,")
            print("        then run `aifuzz doctor` again (see README Quickstart).")
            print("  note: `aifuzz list` and `aifuzz scope-check` work without a toolchain;")
            print("        `scope`, `check`, `fuzz`, `triage` and `verify` need clang/llvm-cov.")
    return 0 if info["ok"] else 1


def cmd_list(args):
    targets = [_load_target_summary(d) for d in list_target_dirs()]
    if args.json:
        print(json.dumps({"targets": targets}, indent=2, default=str))
        return 0
    print("%-18s %-8s %-6s %-6s %s" % ("TARGET", "CRASH?", "SCOPE?", "ENGINES", "DESCRIPTION"))
    for t in targets:
        if t.get("error"):
            print("%-18s ERROR %s" % (t["name"], t["error"]))
            continue
        desc = t["description"] or ""
        if len(desc) > 90:
            desc = desc[:87] + "..."
        print("%-18s %-8s %-6s %-6s %s" % (
            t["name"], "yes" if t["expected_crash"] else "no",
            "yes" if t["has_scope"] else "default", len(t["engines"]), desc))
    return 0


def cmd_scope(args):
    try:
        smap, _ = scope_mod.generate_scope_map(
            args.target, workdir=args.workdir, refresh=args.refresh,
            limit=args.limit, corpus_dir=args.corpus)
    except (scope_mod.ScopeError, hc.ManifestError) as e:
        print("scope error: %s" % e, file=sys.stderr)
        return 2
    if args.json:
        dump_json(smap, args.json)
    fmt = args.format
    if fmt == "json":
        print(json.dumps(smap, indent=2, default=str))
    elif fmt == "prompt":
        print(scope_mod.render_scope_prompt(smap))
    else:
        print(scope_mod.render_scope_text(smap))
        if args.json:
            print("json: %s" % args.json)
    return 0


def cmd_scope_check(args):
    frames = list(args.frame or [])
    if args.frames_json:
        frames += json.loads(Path(args.frames_json).read_text(encoding="utf-8"))
    try:
        res = scope_mod.scope_check_target(args.target, frames)
    except (scope_mod.ScopeError, hc.ManifestError) as e:
        print("scope error: %s" % e, file=sys.stderr)
        return 2
    if args.json:
        dump_json(res, args.json)
    print(json.dumps(res, indent=2, default=str))
    return 0 if res["ok"] else 1


def _write_sarif(report, path):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(sarif_mod.render_sarif(report), encoding="utf-8")


def cmd_verify(args):
    opts = verify_mod.VerifyOptions(
        workdir=args.workdir, replays=args.replays, timeout_sec=args.timeout,
        registry=args.registry)
    verdict = verify_mod.verify_claim_file(args.claim, opts)
    try:
        if args.json:
            dump_json(verdict, args.json)
        if args.md:
            Path(args.md).parent.mkdir(parents=True, exist_ok=True)
            Path(args.md).write_text(verify_mod.render_verdict_markdown(verdict), encoding="utf-8")
        if getattr(args, "sarif", None):
            _write_sarif(verdict, args.sarif)
    except OSError as e:
        print("verdict write failed: %s" % e, file=sys.stderr)
        return 2
    if not args.quiet:
        print(verify_mod.render_verdict_text(verdict))
    code = {"verified": 0, "rejected": 1, "out_of_scope": 1, "duplicate": 1,
            "error": 2}.get(verdict.get("status"), 2)
    return code


def cmd_triage(args):
    paths = list(args.artifacts or [])
    missing = [p for p in paths if not Path(p).exists()]
    if missing:
        print("artifact path not found: %s" % ", ".join(missing), file=sys.stderr)
        return 2
    if args.report:
        try:
            rep_in = json.loads(Path(args.report).read_text(encoding="utf-8-sig"))
        except (OSError, ValueError) as e:
            print("cannot read report JSON: %s" % e, file=sys.stderr)
            return 2
        if not isinstance(rep_in, dict):
            print("report JSON must be an object", file=sys.stderr)
            return 2
        for t in rep_in.get("targets", []) or []:
            if t.get("name") != args.target:
                continue
            for r in t.get("results", []) or []:
                hunt = (r.get("gates") or {}).get("crash_hunt") or {}
                for c in hunt.get("crashes", []) or []:
                    if c.get("artifact"):
                        paths.append(c["artifact"])
        if not paths:
            for key in ("unique_bugs", "crashes"):
                for c in rep_in.get(key, []) or []:
                    if isinstance(c, dict) and c.get("artifact"):
                        paths.append(c["artifact"])
    if not paths:
        print("no artifacts supplied (use --artifacts DIR/FILE or --report JSON)", file=sys.stderr)
        return 2
    missing = [p for p in paths if not Path(p).exists()]
    if missing:
        print("artifact path not found: %s" % ", ".join(missing), file=sys.stderr)
        return 2
    try:
        rep = triage_mod.triage_artifacts(
            args.target, paths, workdir=args.workdir, max_artifacts=max(1, args.max_artifacts),
            budget_sec=max(1, args.budget), minimize=not args.no_minimize,
            replay_count=max(1, args.replays), timeout_sec=args.timeout,
            registry=args.registry, sanitizer=args.sanitizer)
    except (ValueError, RuntimeError, hc.ManifestError, scope_mod.ScopeError) as e:
        print("triage error: %s" % e, file=sys.stderr)
        return 2
    try:
        if args.json:
            dump_json(rep, args.json)
        if args.md:
            Path(args.md).parent.mkdir(parents=True, exist_ok=True)
            Path(args.md).write_text(triage_mod.render_triage_markdown(rep), encoding="utf-8")
        if getattr(args, "sarif", None):
            _write_sarif(rep, args.sarif)
    except OSError as e:
        print("triage report write failed: %s" % e, file=sys.stderr)
        return 2
    if not args.quiet:
        print(triage_mod.render_triage_text(rep))
        if args.json:
            print("json: %s" % args.json)
    return 0


def cmd_bisect(args):
    try:
        rep = bisect_mod.bisect_target(
            args.target, args.artifact, args.good, args.bad,
            repo=args.repo, workdir=args.workdir)
    except (ValueError, RuntimeError, hc.ManifestError, OSError) as e:
        print("bisect error: %s" % e, file=sys.stderr)
        return 2
    try:
        if args.json:
            dump_json(rep, args.json)
        if getattr(args, "sarif", None):
            _write_sarif(rep, args.sarif)
    except OSError as e:
        print("bisect report write failed: %s" % e, file=sys.stderr)
        return 2
    print(bisect_mod.render_bisect_text(rep))
    if rep.get("ok"):
        return 0
    return 1 if not rep.get("error") else 2


def cmd_regression(args):
    try:
        rep = regression_mod.regression_check(
            args.target, args.corpus, workdir=args.workdir,
            timeout_sec=args.timeout, sanitizer=args.sanitizer)
    except (ValueError, RuntimeError, hc.ManifestError, OSError) as e:
        print("regression error: %s" % e, file=sys.stderr)
        return 2
    try:
        if args.json:
            dump_json(rep, args.json)
        if args.md:
            Path(args.md).parent.mkdir(parents=True, exist_ok=True)
            Path(args.md).write_text(regression_mod.render_regression_markdown(rep), encoding="utf-8")
        if getattr(args, "sarif", None):
            _write_sarif(rep, args.sarif)
    except OSError as e:
        print("regression report write failed: %s" % e, file=sys.stderr)
        return 2
    if not args.quiet:
        print(regression_mod.render_regression_text(rep))
    return 0 if rep.get("ok") else 1


def cmd_corpus(args):
    hc.load_env_file()
    target_dir = find_target_dir(args.target)
    if target_dir is None:
        print("target not found: %s" % args.target, file=sys.stderr)
        return 2
    manifest = hc.load_manifest(target_dir)
    engines = hc.detect_engines()
    if not engines.get("libfuzzer"):
        print("libFuzzer toolchain unavailable", file=sys.stderr)
        return 2
    fuzz = manifest["fuzz"]
    work = Path(args.workdir) if args.workdir else (Path.home() / ".aifuzz" / "corpus")
    work = work / manifest["name"]
    hc.fresh_dir(work)
    binary, err = hc.build_target(target_dir, manifest, "libfuzzer", "address",
                                  work / "build", engines)
    if binary is None:
        print("build failed: %s" % (err or "")[-500:], file=sys.stderr)
        return 2
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    corpora = [str(Path(c)) for c in args.corpus]
    before = sum(len([p for p in Path(c).iterdir() if p.is_file()]) for c in corpora if Path(c).is_dir())
    cmd = [str(binary), "-merge=1", "-rss_limit_mb=%d" % fuzz["rss_limit_mb"],
           "-timeout=%d" % fuzz["timeout_sec"], str(out)] + corpora
    r = hc.run_gate(cmd, env=hc.sanitizer_env("address", fuzz), timeout=args.timeout)
    after = len([p for p in out.iterdir() if p.is_file()])
    result = {"target": manifest["name"], "input_files": before, "output_files": after,
              "output_dir": str(out), "merge_rc": r.returncode,
              "seconds": None, "ok": r.returncode == 0}
    if args.json:
        dump_json(result, args.json)
    print(json.dumps(result, indent=2, default=str))
    return 0 if r.returncode == 0 else 1


def _render_validator_md(rep):
    lines = ["# AIFuzz Validator Report", ""]
    lines.append("- run_id: `%s`" % rep.get("run_id"))
    lines.append("- generated: %s" % rep.get("generated"))
    lines.append("- aifuzz_version: %s | schema: %s" % (rep.get("aifuzz_version"), rep.get("schema_version")))
    git = rep.get("git") or {}
    lines.append("- git: `%s` (dirty=%s)" % (str(git.get("sha"))[:12], git.get("dirty")))
    s = rep.get("summary", {})
    lines.append("- summary: PASS %s / FAIL %s / SKIP %s / exit %s"
                 % (s.get("pass"), s.get("fail"), s.get("skip"), s.get("exit_code")))
    lines.append("")
    lines.append("| Target | Engine | Sanitizer | Status | Coverage | Reason |")
    lines.append("|---|---|---|---|---|---|")
    for t in rep.get("targets", []):
        cov = t.get("coverage") or {}
        af = cov.get("all_functions") or {}
        cov_s = ("%s%% (%s/%s)" % (af.get("pct"), af.get("reached"), af.get("total"))
                 if af else str(cov.get("skipped", "-")))
        if not t.get("results"):
            lines.append("| %s | - | - | %s | - | %s |" % (
                t.get("name"), str(t.get("status", "")).upper(),
                str(t.get("reason", "")).replace("|", "\\|")[:160]))
        for r in t.get("results", []):
            lines.append("| %s | %s | %s | %s | %s | %s |" % (
                t.get("name"), r.get("engine"), r.get("sanitizer"),
                str(r.get("status", "")).upper(), cov_s,
                str(r.get("reason", "")).replace("|", "\\|")[:160]))
    return "\n".join(lines) + "\n"


def _render_campaign_md(rep):
    c = rep.get("campaign", {})
    lines = ["# AIFuzz Campaign Report - %s" % c.get("target"), ""]
    lines.append("- run_id: `%s` | duration: %s min | elapsed: %ss" % (
        c.get("run_id"), c.get("duration_min"), c.get("elapsed_sec")))
    lines.append("- engines: %s | resumed: %s" % (", ".join(c.get("engines", [])), c.get("resumed")))
    corp = rep.get("corpus", {})
    lines.append("- corpus: %s -> %s files (%s synced) -> %s minimized" % (
        corp.get("initial_files"), corp.get("final_files"),
        corp.get("synced_from_other_engines"), corp.get("minimized_files")))
    af = (rep.get("final_coverage") or {}).get("all_functions") or {}
    if af:
        lines.append("- final coverage: %s%% (%s/%s functions)" % (
            af.get("pct"), af.get("reached"), af.get("total")))
    lines.append("")
    lines.append("## Engines")
    lines.append("")
    lines.append("| Engine | Stats |")
    lines.append("|---|---|")
    for name, st in (rep.get("engine_stats") or {}).items():
        lines.append("| %s | `%s` |" % (name, json.dumps(st, default=str)[:300]))
    bugs = rep.get("unique_bugs") or []
    lines.append("")
    lines.append("## Unique bugs: %d" % len(bugs))
    for b in bugs:
        lines.append("")
        lines.append("- **%s** (`%s`, stack `%s`, engine `%s`)" % (
            b.get("class"), Path(b.get("artifact", "?")).name, b.get("stack_hash"), b.get("engine")))
        lines.append("  - repro: `%s %s`" % ("<binary>", b.get("artifact")))
        for f in (b.get("top_frames") or [])[:3]:
            lines.append("  - frame: `%s`" % f)
    return "\n".join(lines) + "\n"


def cmd_report(args):
    try:
        rep = json.loads(Path(args.input).read_text(encoding="utf-8-sig"))
    except (OSError, ValueError) as e:
        print("cannot read report JSON: %s" % e, file=sys.stderr)
        return 2
    if not isinstance(rep, dict) or not rep:
        print("unsupported report: expected a non-empty JSON object", file=sys.stderr)
        return 2
    if rep.get("schema") == triage_mod.TRIAGE_SCHEMA:
        md = triage_mod.render_triage_markdown(rep)
    elif rep.get("schema") == verify_mod.VERDICT_SCHEMA:
        md = verify_mod.render_verdict_markdown(rep)
    elif rep.get("schema") == regression_mod.REGRESSION_SCHEMA:
        md = regression_mod.render_regression_markdown(rep)
    elif rep.get("schema") == bisect_mod.BISECT_SCHEMA:
        md = "# Bisect Report\n\n```\n%s\n```\n" % bisect_mod.render_bisect_text(rep)
    elif "campaign" in rep and isinstance(rep.get("campaign"), dict):
        md = _render_campaign_md(rep)
    elif "targets" in rep and isinstance(rep.get("targets"), list):
        md = _render_validator_md(rep)
    elif rep.get("schema") == verify_mod.CLAIM_SCHEMA:
        print("input is an aifuzz claim, not a report; run `aifuzz verify` on it first",
              file=sys.stderr)
        return 2
    else:
        print("unsupported report schema (expected validator/campaign/triage/verification report)",
              file=sys.stderr)
        return 2
    try:
        if getattr(args, "sarif", None):
            _write_sarif(rep, args.sarif)
            print("wrote %s" % args.sarif)
        if args.md:
            Path(args.md).parent.mkdir(parents=True, exist_ok=True)
            Path(args.md).write_text(md, encoding="utf-8")
            print("wrote %s" % args.md)
        elif not getattr(args, "sarif", None):
            print(md)
    except (OSError, ValueError) as e:
        print("report write failed: %s" % e, file=sys.stderr)
        return 2
    return 0


def cmd_sandbox(args):
    info = {"detect": sandbox_mod.detect()}
    if args.probe:
        if info["detect"].get("available"):
            info["probe"] = sandbox_mod.probe()
        else:
            info["probe"] = {
                "ok": False,
                "backend": info["detect"].get("backend"),
                "detail": info["detect"].get("detail", "sandbox unavailable"),
            }
    print(json.dumps(info, indent=2, default=str))
    if args.probe and not info["probe"].get("ok"):
        return 1
    return 0


def build_parser():
    ap = argparse.ArgumentParser(
        prog="aifuzz",
        description="AIFuzz: verification-first, AI-led fuzzing harness (scope -> validate -> fuzz -> triage -> verify).",
        epilog="Subcommands `check`, `fuzz`, `orchestrate`, `agent` pass all following options to their module "
               "(run `aifuzz check --help` etc.).")
    ap.add_argument("--version", action="version", version="aifuzz %s" % __version__)
    sub = ap.add_subparsers(dest="command", required=True)

    p = sub.add_parser("version", help="print version")
    p.set_defaults(func=lambda a: (print(__version__), 0)[1])

    p = sub.add_parser("doctor", help="check toolchain, engines, LLVM tools and targets")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_doctor)

    p = sub.add_parser("list", help="list fuzz targets")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_list)

    p = sub.add_parser("scope", help="build/show the scope map: where to look and where not to look")
    p.add_argument("--target", required=True)
    p.add_argument("--refresh", action="store_true", help="ignore cache and recompute coverage-backed map")
    p.add_argument("--limit", type=int, default=None)
    p.add_argument("--corpus", default=None, help="measure coverage on this corpus dir instead of seeds")
    p.add_argument("--workdir", default=None)
    p.add_argument("--json", default=None, help="write scope map JSON to this path")
    p.add_argument("--format", choices=["text", "json", "prompt"], default="text")
    p.set_defaults(func=cmd_scope)

    p = sub.add_parser("scope-check", help="check whether crash frames are in scope for a target")
    p.add_argument("--target", required=True)
    p.add_argument("--frame", action="append", default=[])
    p.add_argument("--frames-json", default=None)
    p.add_argument("--json", default=None)
    p.set_defaults(func=cmd_scope_check)

    p = sub.add_parser("verify", help="independently verify a claim JSON (crash or coverage)")
    p.add_argument("claim")
    p.add_argument("--workdir", default=None)
    p.add_argument("--replays", type=int, default=5,
                   help="replay count; values below the policy minimum (3) are clamped up")
    p.add_argument("--timeout", type=int, default=None)
    p.add_argument("--registry", default=None, help="JSON file with known stack hashes")
    p.add_argument("--json", default=None)
    p.add_argument("--md", default=None)
    p.add_argument("--sarif", default=None)
    p.add_argument("--quiet", action="store_true")
    p.set_defaults(func=cmd_verify)

    p = sub.add_parser("triage", help="triage crash artifacts: replay, minimize, dedupe, scope-check, report")
    p.add_argument("--target", required=True)
    p.add_argument("--artifacts", action="append", default=[])
    p.add_argument("--report", default=None, help="validator or campaign report JSON to harvest artifacts from")
    p.add_argument("--workdir", default=None)
    p.add_argument("--max-artifacts", type=int, default=50)
    p.add_argument("--budget", type=int, default=300)
    p.add_argument("--replays", type=int, default=3)
    p.add_argument("--timeout", type=int, default=None)
    p.add_argument("--registry", default=None)
    p.add_argument("--sanitizer", choices=["auto", "address", "undefined", "python"], default="auto")
    p.add_argument("--no-minimize", action="store_true")
    p.add_argument("--json", default=None)
    p.add_argument("--md", default=None)
    p.add_argument("--sarif", default=None)
    p.add_argument("--quiet", action="store_true")
    p.set_defaults(func=cmd_triage)

    p = sub.add_parser("bisect", help="bisect git history to the first commit where an artifact crashes")
    p.add_argument("--target", required=True)
    p.add_argument("--artifact", required=True)
    p.add_argument("--good", required=True, help="known-clean git revision")
    p.add_argument("--bad", required=True, help="known-crashing git revision")
    p.add_argument("--repo", default=None, help="git repository root (default: AIFuzz repo)")
    p.add_argument("--workdir", default=None)
    p.add_argument("--json", default=None)
    p.add_argument("--sarif", default=None)
    p.set_defaults(func=cmd_bisect)

    p = sub.add_parser("regression", help="corpus regression gate: replay a corpus, fail on crashes")
    p.add_argument("--target", required=True)
    p.add_argument("--corpus", action="append", required=True, help="corpus dir/file (repeatable)")
    p.add_argument("--workdir", default=None)
    p.add_argument("--timeout", type=int, default=None)
    p.add_argument("--sanitizer", choices=["auto", "address", "undefined", "python"], default="auto")
    p.add_argument("--json", default=None)
    p.add_argument("--md", default=None)
    p.add_argument("--sarif", default=None)
    p.add_argument("--quiet", action="store_true")
    p.set_defaults(func=cmd_regression)

    p = sub.add_parser("corpus", help="minimize/merge corpora with libFuzzer -merge=1")
    p.add_argument("--target", required=True)
    p.add_argument("--corpus", action="append", required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--workdir", default=None)
    p.add_argument("--timeout", type=int, default=300)
    p.add_argument("--json", default=None)
    p.set_defaults(func=cmd_corpus)

    p = sub.add_parser("report", help="render a validator/campaign/triage/verification JSON report as Markdown/SARIF")
    p.add_argument("--input", required=True)
    p.add_argument("--md", default=None)
    p.add_argument("--sarif", default=None, help="also export triage/regression/verdict/bisect reports as SARIF 2.1.0")
    p.set_defaults(func=cmd_report)

    p = sub.add_parser("sandbox", help="report optional process-sandbox availability (bwrap/unshare) and probe it")
    p.add_argument("--probe", action="store_true")
    p.set_defaults(func=cmd_sandbox)

    p = sub.add_parser("mcp", help="run the AIFuzz MCP server on stdio")
    p.set_defaults(func=lambda a: mcp_mod.main())

    for name, _mod, help_text in (
            ("check", hc, "validate harnesses (gates: build/smoke/speed/stability/crash-hunt/lint/coverage)"),
            ("fuzz", campaign_mod, "run a multi-engine ensemble campaign on a target"),
            ("orchestrate", orch_mod, "run a campaign plan across targets with a worker pool"),
            ("agent", agent_mod, "run the LLM harness-generation loop (propose -> validate -> repair)")):
        # These commands pass every following option to their module; main()
        # intercepts them before argparse so module-specific flags pass through.
        sub.add_parser(name, help=help_text)
    return ap


PASSTHROUGH = {"check": hc, "fuzz": campaign_mod, "orchestrate": orch_mod, "agent": agent_mod}


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] in PASSTHROUGH:
        try:
            hc.load_env_file()
        except Exception:
            pass
        try:
            return int(PASSTHROUGH[argv[0]].main(argv[1:]) or 0)
        except KeyboardInterrupt:
            return 130
    ap = build_parser()
    args = ap.parse_args(argv)
    try:
        hc.load_env_file()
    except Exception:
        pass
    try:
        rc = args.func(args)
    except KeyboardInterrupt:
        return 130
    return int(rc or 0)


if __name__ == "__main__":
    sys.exit(main())
