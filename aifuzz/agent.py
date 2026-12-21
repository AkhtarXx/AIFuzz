#!/usr/bin/env python3
"""AIFuzz Harness Agent: LLM proposes a harness, the validator gates it, the
verifier checks any claimed crash. Scope guidance tells the model where to look
and where not to look. Every iteration is recorded in an auditable transcript.
"""
import argparse
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

from . import __version__
from . import scope as scope_mod
from . import validator as hc
from . import verify as verify_mod
from .common import ROOT, dump_json, now_iso, sha256_file, sha256_text

RULES = """You are writing a fuzz harness that must pass the AIFuzz harness standard
(docs/HARNESS_STANDARD.md) and be accepted by an automated validator + verifier.

Hard rules:
- Export exactly: int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);
- Tolerate ANY input (empty, huge, malformed). Never exit(), abort(), system(), longjmp.
- Deterministic: no time(), rand(), srand(), rand_r(), clock_gettime(), getenv().
- Fast: aim for thousands of executions per second; no file or network I/O; no logging.
- Derive every branch from the input bytes; keep global state out of iterations.
- C only, ONE complete file. Allowed includes: stdint.h, stddef.h, string.h, stdlib.h
  and "aifuzz/fzdata.h".
- fzdata.h API (all getters return 0 when exhausted; never read data[i] past size):
    FzData d = fz_init(data, size);
    bool fz_empty(const FzData *d);  size_t fz_remaining(const FzData *d);
    uint8_t fz_u8(FzData *d);  uint16_t fz_u16le(FzData *d);
    uint32_t fz_u32le(FzData *d);  uint64_t fz_u64le(FzData *d);
    int64_t fz_i64(FzData *d);  double fz_f64(FzData *d);  bool fz_bool(FzData *d);
    const uint8_t *fz_bytes(FzData *d, size_t max_len, size_t *out_len);
    const uint8_t *fz_rest(FzData *d, size_t *out_len);
    size_t fz_range(FzData *d, size_t hi);  // value in [0, hi]
- Gates that will judge you: build (clang -O1, ASan), smoke (no crash on any input),
  speed (>= 50 exec/s measured from empty corpus), stability (identical coverage across
  identical-seed runs), lint (the rules above), coverage measurement, and target
  fidelity: the harness must actually call the real target API/functions on parsed
  input (never define target symbols locally, never be a vacuous return-0 stub).
- If a planted memory bug is expected: keep it simple, ASan-detectable, reachable from
  crafted input; note that at -O1 LLVM eliminates malloc+dead-stores+free chains and
  folds `if (p)` under ASan - use memcpy or volatile-pointer patterns to keep bugs alive.
- Verification contract: the validator's report is the only evidence of success. Do not
  claim coverage or crashes yourself; the verifier rebuilds and replays artifacts and
  rejects any claim it cannot reproduce. Only in-scope functions count as findings.
"""


def load_spec(path):
    import yaml
    with open(path, "r", encoding="utf-8") as f:
        return yaml.safe_load(f)


def build_prompt(spec, failures, scope_guidance=None):
    fuzz = spec.get("fuzz", {})
    parts = [RULES, "", "TARGET SPEC:", "name: %s" % spec.get("name"),
             "description: %s" % spec.get("description", ""),
             "language: %s" % spec.get("language", "c")]
    if spec.get("harness_hint"):
        parts.append("harness requirements:\n%s" % spec["harness_hint"])
    if scope_guidance:
        parts.append("")
        parts.append(scope_guidance)
    if spec.get("scope"):
        sc = spec["scope"]
        parts.append("")
        parts.append("SCOPE RULES (from spec):\n%s" % json.dumps(sc, indent=2, default=str))
    if fuzz.get("target_functions"):
        parts.append("REQUIRED TARGET FUNCTIONS (the validator checks via coverage that "
                     "each is actually called on input; a vacuous harness fails): %s"
                     % ", ".join(fuzz["target_functions"]))
    if fuzz.get("expected_crash"):
        parts.append("A planted, ASan-detectable memory bug IS expected in this target.")
    if failures:
        parts.append("")
        parts.append("PREVIOUS ATTEMPT FAILED. Validator report summary:")
        parts.append(failures)
        parts.append("Fix every issue and output the corrected, complete C source.")
    else:
        parts.append("")
        parts.append("Output the complete C source file now. Output ONLY code - "
                     "no markdown fences, no commentary.")
    return "\n".join(parts)


def strip_code_fences(text):
    """Extract C source from an LLM response that may include markdown fences."""
    if not text:
        return ""
    m = re.search(r"```(?:c|h|cpp|C)?\s*\n(.*?)```", text, re.S)
    if m:
        return m.group(1).strip() + "\n"
    s = text.strip()
    if s.startswith("```"):
        s = re.sub(r"^```[^\n]*\n", "", s)
        s = re.sub(r"\n```\s*$", "", s)
    return s.strip() + "\n"


def run_llm(command, prompt, timeout=600):
    r = subprocess.run(command, shell=True, input=prompt, capture_output=True,
                       text=True, timeout=timeout)
    if r.returncode != 0:
        return None, "llm-command failed (rc=%d): %s" % (r.returncode, r.stderr[-500:])
    return strip_code_fences(r.stdout), None


def write_manifest(spec, target_dir):
    fuzz = spec.get("fuzz", {})
    lines = [
        "name: %s" % spec["name"],
        "description: %s" % (spec.get("description", "LLM-generated harness") or "").replace("\n", " "),
        "language: %s" % spec.get("language", "c"),
        "sources: [fuzz_target.c]",
        "build:",
    ]
    build = spec.get("build", {}) or {}
    cflags = build.get("cflags", [])
    ldflags = build.get("ldflags", [])
    lines.append("  cflags: [%s]" % ", ".join(cflags))
    lines.append("  ldflags: [%s]" % ", ".join(ldflags))
    lines.append("fuzz:")
    defaults = {"max_len": 4096, "timeout_sec": 10, "expected_crash": False,
                "custom_mutator": False, "rss_limit_mb": 2560, "malloc_limit_mb": 2560,
                "allocator_may_return_null": False}
    for key, default in defaults.items():
        if key in fuzz or key in ("max_len", "expected_crash"):
            lines.append("  %s: %s" % (key, fuzz.get(key, default)))
    if fuzz.get("target_functions"):
        lines.append("  target_functions: [%s]" % ", ".join(fuzz["target_functions"]))
    if (target_dir / "seeds").is_dir():
        lines.append("  seeds: seeds")
    if (target_dir / "make_seeds.py").is_file():
        lines.append("  seed_gen: make_seeds.py")
    engines = spec.get("engines", ["libfuzzer"])
    sanitizers = spec.get("sanitizers", ["address"])
    lines.append("engines: [%s]" % ", ".join(engines))
    lines.append("sanitizers: [%s]" % ", ".join(sanitizers))
    lines.append("tags: [llm-generated]")
    (target_dir / "manifest.yaml").write_text("\n".join(lines) + "\n", encoding="utf-8")
    # Write an explicit scope.yaml so the generated target is never left in the
    # fail-closed default scope (no in-scope functions). In spec mode the
    # generated harness IS the target logic, so fuzz_target.c is in scope unless
    # the spec overrides the scope.
    import yaml
    scope_yaml = spec.get("scope") or {
        "in_scope": [{"pattern": "fuzz_target.c", "priority": "high",
                      "reason": "LLM-generated harness is the target logic (spec mode)"}],
        "out_of_scope": [],
    }
    (target_dir / "scope.yaml").write_text(
        yaml.safe_dump({"schema": scope_mod.SCOPE_SCHEMA, "target": spec["name"],
                        **scope_yaml}, sort_keys=False), encoding="utf-8")


def run_validator(workdir, targets_root, name, timeout, smoke_box=20):
    report_path = Path(workdir) / "hcheck-report.json"
    cmd = [sys.executable, "-m", "aifuzz.validator", "--targets", str(targets_root),
           "--target", name, "--workdir", str(Path(workdir) / "hcheck"),
           "--json", str(report_path), "--crash-timeout", str(timeout),
           "--smoke-box", str(smoke_box)]
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT) + os.pathsep + env.get("PYTHONPATH", "")
    r = subprocess.run(cmd, cwd=str(ROOT), env=env, capture_output=True, text=True,
                       timeout=1800)
    if not report_path.is_file():
        return None, r.stdout[-2000:] + r.stderr[-2000:]
    with open(report_path, "r", encoding="utf-8") as f:
        return json.load(f), None


def summarize_failures(report):
    out = []
    for target in report.get("targets", []):
        if target.get("status") == "fail" and not target.get("results"):
            out.append("manifest error: %s" % target.get("reason"))
        for entry in target.get("results", []):
            if entry.get("status") != "fail":
                continue
            out.append("[%s/%s] failed: %s" % (entry.get("engine"),
                                               entry.get("sanitizer"),
                                               entry.get("reason", "?")))
            log = entry.get("log")
            if log:
                out.append("diagnostics:\n%s" % log[-1500:])
    if not out:
        out.append("validator internal failure - see report")
    return "\n".join(out)


def _find_crash_artifact(target_report):
    for r in target_report.get("results", []):
        hunt = (r.get("gates") or {}).get("crash_hunt") or {}
        for c in hunt.get("crashes", []) or []:
            if c.get("artifact"):
                return c
    return None


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="aifuzz agent",
        description="AIFuzz Harness Agent: LLM proposes a harness, the validator judges it, failures are fed back for repair",
        epilog="llm-command contract: reads the prompt on stdin, writes the complete C source on stdout. "
               "Examples: 'ollama run qwen2.5-coder', 'python3 my_api_script.py', 'cat fixtures/good_harness.c'")
    ap.add_argument("--spec", required=True, help="YAML target spec")
    ap.add_argument("--llm-command", required=True)
    ap.add_argument("--max-iterations", type=int, default=3)
    ap.add_argument("--crash-timeout", type=int, default=30)
    ap.add_argument("--workdir", default=str(Path.home() / ".aifuzz" / "agent"))
    ap.add_argument("--scope-target", default=None,
                    help="inject the scope map of this repo target into the prompt (where to look / not look)")
    ap.add_argument("--no-verify", action="store_true",
                    help="skip independent verification of expected-crash artifacts")
    ap.add_argument("--quiet", action="store_true")
    opts = ap.parse_args(argv)

    hc.load_env_file()
    spec = load_spec(opts.spec)
    name = spec["name"]
    work = Path(opts.workdir)
    targets_root = work / "agent-targets"
    target_dir = targets_root / name
    target_dir.mkdir(parents=True, exist_ok=True)
    # Optional seed material carried from the spec directory into the generated
    # target (so coverage-backed gates have inputs to replay).
    import shutil
    spec_dir = Path(opts.spec).resolve().parent
    fz = spec.get("fuzz", {}) or {}
    if fz.get("seeds_from"):
        src = (spec_dir / fz["seeds_from"]).resolve()
        if src.is_dir():
            dst = target_dir / "seeds"
            if dst.exists():
                shutil.rmtree(dst)
            shutil.copytree(src, dst)
    if fz.get("seed_gen_from"):
        src = (spec_dir / fz["seed_gen_from"]).resolve()
        if src.is_file():
            shutil.copy2(src, target_dir / "make_seeds.py")
    write_manifest(spec, target_dir)
    transcript_path = work / "transcript.jsonl"
    work.mkdir(parents=True, exist_ok=True)

    scope_guidance = None
    if opts.scope_target:
        try:
            smap, _ = scope_mod.generate_scope_map(opts.scope_target)
            scope_guidance = scope_mod.render_scope_prompt(smap)
        except Exception as e:  # noqa: BLE001
            print("warning: scope guidance unavailable for %s: %s" % (opts.scope_target, e))

    def log(msg):
        if not opts.quiet:
            print(msg)
        with open(transcript_path, "a", encoding="utf-8") as tf:
            tf.write(json.dumps({"ts": now_iso(), "event": msg[:2000]}) + "\n")

    print("=== AIFuzz Harness Agent: %s (aifuzz %s) ===" % (name, __version__))
    failures = None
    started = time.time()
    for iteration in range(1, opts.max_iterations + 1):
        prompt = build_prompt(spec, failures, scope_guidance)
        t0 = time.time()
        source, err = run_llm(opts.llm_command, prompt)
        if source is None:
            log("iteration %d: %s" % (iteration, err))
            return 2
        (target_dir / "fuzz_target.c").write_text(source, encoding="utf-8")
        (work / ("iter-%d.c" % iteration)).write_text(source, encoding="utf-8")
        entry = {"ts": now_iso(), "iteration": iteration,
                 "prompt_sha256": sha256_text(prompt), "candidate_sha256": sha256_text(source),
                 "candidate_bytes": len(source.encode("utf-8")),
                 "llm_seconds": round(time.time() - t0, 2)}
        log("iteration %d: candidate written (%d bytes), validating..." % (
            iteration, len(source)))
        report, err = run_validator(work, targets_root, name, opts.crash_timeout)
        if report is None:
            entry["validator_error"] = err
            with open(transcript_path, "a", encoding="utf-8") as tf:
                tf.write(json.dumps(entry) + "\n")
            log("iteration %d: validator crashed:\n%s" % (iteration, err))
            return 2
        target_report = next((t for t in report.get("targets", [])
                              if t.get("name") == name), {})
        status = target_report.get("status")
        cov = target_report.get("coverage") or {}
        entry["target_status"] = status
        entry["coverage"] = cov
        entry["validator_report_sha256"] = sha256_file(work / "hcheck-report.json")
        print("iteration %d: target status=%s coverage=%s" % (iteration, status, cov))
        if status == "pass":
            verification = None
            crash = _find_crash_artifact(target_report)
            if crash and not opts.no_verify:
                claim = {
                    "schema": verify_mod.CLAIM_SCHEMA, "type": "crash", "target": name,
                    "claimed_by": "aifuzz.agent",
                    "artifact": crash["artifact"],
                    "artifact_sha256": sha256_file(crash["artifact"]),
                    "claimed_class": crash.get("class"),
                    "claimed_stack_hash": crash.get("stack_hash"),
                    "claimed_frames": crash.get("top_frames") or [],
                    "notes": "auto-submitted by harness agent after validator crash-hunt",
                }
                dump_json(claim, work / "agent-claim.json")
                verdict = verify_mod.verify_claim_data(
                    claim, base_dir=str(work),
                    opts=verify_mod.VerifyOptions(workdir=str(work / "verify")))
                dump_json(verdict, work / "agent-verification.json")
                verification = {"status": verdict.get("status"),
                                "verified": verdict.get("verified"),
                                "verification_level": verdict.get("verification_level"),
                                "summary": verdict.get("summary"),
                                "verdict_path": str(work / "agent-verification.json")}
                print("verification: %s" % verdict.get("summary"))
                if verdict.get("status") != "verified":
                    entry["verification"] = verification
                    entry["result"] = "verification_failed"
                    with open(transcript_path, "a", encoding="utf-8") as tf:
                        tf.write(json.dumps(entry) + "\n")
                    log("FAILED: validator accepted but independent verification rejected the crash claim")
                    return 1
            result = {
                "schema": "aifuzz.agent_result.v1", "aifuzz_version": __version__,
                "target": name, "accepted": True, "iterations": iteration,
                "elapsed_seconds": round(time.time() - started, 2),
                "target_dir": str(target_dir),
                "candidate_sha256": entry["candidate_sha256"],
                "validator_report": str(work / "hcheck-report.json"),
                "validator_report_sha256": entry["validator_report_sha256"],
                "coverage": cov, "verification": verification,
                "transcript": str(transcript_path),
                "llm_command": opts.llm_command,
                "scope_target": opts.scope_target,
                "git": hc.git_info(), "generated": now_iso(),
            }
            dump_json(result, work / "agent-result.json")
            entry["verification"] = verification
            entry["result"] = "accepted"
            with open(transcript_path, "a", encoding="utf-8") as tf:
                tf.write(json.dumps(entry) + "\n")
            print("SUCCESS after %d iteration(s)" % iteration)
            print("target dir: %s" % target_dir)
            print("report: %s" % (work / "hcheck-report.json"))
            print("agent result: %s" % (work / "agent-result.json"))
            return 0
        failures = summarize_failures(report)
        entry["failures"] = failures[:4000]
        with open(transcript_path, "a", encoding="utf-8") as tf:
            tf.write(json.dumps(entry) + "\n")
        print("iteration %d: failures:\n%s" % (iteration, failures[:800]))
    print("FAILED: harness not accepted within %d iterations" % opts.max_iterations)
    return 1


if __name__ == "__main__":
    sys.exit(main())
