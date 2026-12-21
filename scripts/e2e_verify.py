#!/usr/bin/env python3
"""End-to-end verification-harness self-test.

Positive path: real planted-bug crash (kv_config) -> claim -> independent verifier -> verified.
Negative paths (must all be rejected / classified):
  * wrong crash class
  * wrong stack hash
  * wrong artifact sha256
  * non-crashing / swapped artifact
  * duplicate of known bug (registry)
  * out-of-scope crash (temp target with scope.yaml excluding the crash site)
  * non-deterministic crash (temp target, getpid/clock-dependent)
  * resource-exhaustion artifact claimed as a crash (OOM)
  * fabricated coverage claim (delta mismatch) + valid coverage claim (verified)
  * hallucinated missing artifact

Run: python3 scripts/e2e_verify.py [--workdir DIR] [--json OUT]
Exit code 0 only if every expectation matches.
"""
import argparse
import json
import os
import shutil
import sys
import tempfile
import textwrap
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from aifuzz import validator as hc  # noqa: E402
from aifuzz import verify as vf  # noqa: E402
from aifuzz.common import dump_json, now_iso, sha256_file  # noqa: E402


def _write_target(root, name, source, manifest_extra="", scope_yaml=None):
    td = Path(root) / name
    td.mkdir(parents=True, exist_ok=True)
    (td / "fuzz_target.c").write_text(textwrap.dedent(source), encoding="utf-8")
    manifest = (
        "name: %s\n"
        "description: e2e verification fixture\n"
        "language: c\n"
        "sources: [fuzz_target.c]\n"
        "fuzz:\n"
        "  max_len: 64\n"
        "  timeout_sec: 3\n"
        "%s"
        "engines: [libfuzzer]\n"
        "sanitizers: [address]\n"
    ) % (name, manifest_extra)
    (td / "manifest.yaml").write_text(manifest, encoding="utf-8")
    if scope_yaml:
        (td / "scope.yaml").write_text(textwrap.dedent(scope_yaml), encoding="utf-8")
    return td


def _build_artifact(td, data):
    manifest = hc.load_manifest(td)
    engines = hc.detect_engines()
    work = td / "_build"
    hc.fresh_dir(work)
    binary, err = hc.build_target(td, manifest, "libfuzzer", "address", work, engines)
    if binary is None:
        raise RuntimeError("build failed for %s: %s" % (td.name, (err or "")[-500:]))
    art = work / "artifact.bin"
    art.write_bytes(data)
    return manifest, binary, art


def _claim(target, artifact, **extra):
    c = {"schema": vf.CLAIM_SCHEMA, "type": "crash", "target": target,
         "claimed_by": "e2e_verify", "artifact": str(artifact),
         "artifact_sha256": sha256_file(artifact)}
    c.update(extra)
    return c


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--workdir", default=None)
    ap.add_argument("--json", default=None)
    ap.add_argument("--hunt-seconds", type=int, default=10)
    opts = ap.parse_args()
    hc.load_env_file()
    engines = hc.detect_engines()
    if not engines.get("libfuzzer"):
        print("libFuzzer/clang toolchain unavailable; cannot run e2e verification")
        return 2
    work = Path(opts.workdir) if opts.workdir else (Path.home() / ".aifuzz" / "e2e")
    hc.fresh_dir(work)
    tmp_targets = work / "targets"
    tmp_targets.mkdir()
    os.environ["AIFUZZ_TARGETS_DIRS"] = str(tmp_targets) + os.pathsep + os.environ.get("AIFUZZ_TARGETS_DIRS", "")
    results = []

    def record(name, ok, detail, verdict=None):
        results.append({"check": name, "ok": bool(ok), "detail": detail,
                        **({"verdict_status": verdict.get("status"),
                            "verdict_level": verdict.get("verification_level")} if verdict else {})})
        print("[%s] %-34s %s" % ("PASS" if ok else "FAIL", name, detail))

    # ---- 1) positive: real planted bug from kv_config ----------------------
    kv_dir = ROOT / "harness" / "examples" / "kv_config"
    kv_manifest = hc.load_manifest(kv_dir)
    kv_work = work / "kv"
    kv_work.mkdir()
    kv_bin, err = hc.build_target(kv_dir, kv_manifest, "libfuzzer", "address",
                                  kv_work / "build", engines)
    assert kv_bin is not None, err
    corpus, notes, seed_err = hc.ensure_seeds(kv_dir, kv_manifest, kv_work)
    assert seed_err is None
    artifacts, elapsed, _ = hc.libfuzzer_hunt(
        kv_bin, corpus, kv_dir / kv_manifest["fuzz"]["dict"], kv_manifest["fuzz"],
        opts.hunt_seconds, kv_work / "artifacts", kv_work / "hunt", "address")
    unique, crashes, non_crashes, truncated = hc.crash_lifecycle(
        kv_bin, artifacts, kv_manifest["fuzz"]["timeout_sec"],
        env=hc.sanitizer_env("address", kv_manifest["fuzz"]))
    if not unique:
        print("FAIL: no kv_config crash found in %ss" % opts.hunt_seconds)
        return 1
    crash = unique[0]
    vopts = vf.VerifyOptions(workdir=str(work / "verify"), replays=3, minimize=True, cross_check=True)
    good = vf.verify_claim_data(_claim("kv_config", crash["artifact"], claimed_class=crash["class"],
                                       claimed_stack_hash=crash["stack_hash"],
                                       claimed_frames=crash["top_frames"]), opts=vopts)
    record("positive_planted_crash", good["status"] == "verified" and good["verified"],
           "status=%s level=%s class=%s" % (good["status"], good["verification_level"], good["observed"].get("class")),
           good)
    if good["status"] == "verified":
        record("positive_has_provenance", bool(good["provenance"].get("binary_sha256")) and bool(good["artifacts"]["verified"]["sha256"]),
               "binary+artifact sha256 present")
        record("positive_minimized", good["observed"].get("minimized", {}).get("ok") is True,
               "minimized %s -> %s bytes" % (good["observed"]["minimized"].get("original_size"),
                                             good["observed"]["minimized"].get("size")))
        record("positive_cross_engine", good["observed"].get("cross_check", {}).get("ok") is True,
               str(good["observed"].get("cross_check", {}).get("detail")))

    # ---- 2) tampered claims ------------------------------------------------
    neg = lambda **over: vf.verify_claim_data(  # noqa: E731
        _claim("kv_config", crash["artifact"], **{**{
            "claimed_class": crash["class"], "claimed_stack_hash": crash["stack_hash"],
            "claimed_frames": crash["top_frames"]}, **over}),
        opts=vf.VerifyOptions(workdir=str(work / "verify-neg"), replays=3, minimize=False, cross_check=False))
    v = neg(claimed_class="asan-stack-buffer-overflow")
    record("reject_wrong_class", v["status"] == "rejected", "; ".join(v["reasons"])[:120], v)
    v = neg(claimed_stack_hash="0000000000000000")
    record("reject_wrong_stack_hash", v["status"] == "rejected", "; ".join(v["reasons"])[:120], v)
    v = neg(artifact_sha256="0" * 64)
    record("reject_wrong_sha256", v["status"] == "rejected", "; ".join(v["reasons"])[:120], v)
    bogus = work / "bogus.bin"
    bogus.write_bytes(b"this is not a crash")
    v = vf.verify_claim_data(_claim("kv_config", bogus), opts=vf.VerifyOptions(
        workdir=str(work / "verify-neg"), replays=2))
    record("reject_non_crashing_artifact", v["status"] == "rejected", "; ".join(v["reasons"])[:120], v)
    reg = work / "registry.json"
    reg.write_text(json.dumps([{"stack_hash": crash["stack_hash"], "id": "KNOWN-E2E"}]), encoding="utf-8")
    v = vf.verify_claim_data(_claim("kv_config", crash["artifact"], claimed_class=crash["class"],
                                    claimed_stack_hash=crash["stack_hash"], claimed_frames=crash["top_frames"]),
                             opts=vf.VerifyOptions(workdir=str(work / "verify-neg"), replays=3,
                                                   registry=str(reg)))
    record("detect_duplicate_known_bug", v["status"] == "duplicate", "; ".join(v["reasons"])[:120], v)
    v = vf.verify_claim_data({"schema": vf.CLAIM_SCHEMA, "target": "kv_config",
                              "artifact": str(work / "nope.bin")})
    record("reject_missing_artifact", v["status"] == "rejected", "; ".join(v["reasons"])[:120], v)

    # ---- 3) out-of-scope crash --------------------------------------------
    oos_src = """
    #include <stdint.h>
    #include <stddef.h>
    #include <stdlib.h>
    int LLVMFuzzerTestOneInput(const uint8_t *d, size_t s) {
      if (s >= 1 && d[0] == 'X') {
        char *p = (char *)malloc(8);
        if (!p) return 0;
        *(volatile char *)(p + 24) = 1;
        free(p);
      }
      return 0;
    }
    """
    oos_td = _write_target(tmp_targets, "e2e_oos", oos_src,
                           scope_yaml="""
                           schema: aifuzz.scope.v1
                           target: e2e_oos
                           in_scope:
                             - pattern: lib.c
                               reason: library code (fixture has none)
                           out_of_scope:
                             - pattern: fuzz_target.c
                               reason: harness-only code excluded by fixture scope
                           """)
    _, _, oos_art = _build_artifact(oos_td, b"X")
    v = vf.verify_claim_data(_claim("e2e_oos", oos_art), opts=vf.VerifyOptions(
        workdir=str(work / "verify-oos"), replays=3))
    record("reject_out_of_scope_crash", v["status"] == "out_of_scope", "; ".join(v["reasons"])[:120], v)

    # ---- 4) non-deterministic crash ---------------------------------------
    nondet_src = """
    #include <stdint.h>
    #include <stddef.h>
    #include <stdlib.h>
    #include <time.h>
    int LLVMFuzzerTestOneInput(const uint8_t *d, size_t s) {
      struct timespec ts;
      clock_gettime(CLOCK_MONOTONIC, &ts);
      if ((ts.tv_nsec & 1) == 0) {
        char *p = (char *)malloc(8);
        if (!p) return 0;
        *(volatile char *)(p + 24) = 1;
        free(p);
      }
      return 0;
    }
    """
    nd_td = _write_target(tmp_targets, "e2e_nondet", nondet_src)
    _, _, nd_art = _build_artifact(nd_td, b"N")
    v = vf.verify_claim_data(_claim("e2e_nondet", nd_art), opts=vf.VerifyOptions(
        workdir=str(work / "verify-nondet"), replays=10))
    record("reject_non_deterministic", v["status"] == "rejected" and any("non-deterministic" in r for r in v["reasons"]),
           "; ".join(v["reasons"])[:120], v)

    # ---- 5) OOM artifact claimed as crash ---------------------------------
    oom_src = """
    #include <stdint.h>
    #include <stddef.h>
    #include <stdlib.h>
    int LLVMFuzzerTestOneInput(const uint8_t *d, size_t s) {
      if (s >= 1 && d[0] == 'O') {
        volatile char *p = (volatile char *)malloc(1ULL << 40);
        if (p) p[0] = 1;
      }
      return 0;
    }
    """
    oom_td = _write_target(tmp_targets, "e2e_oom", oom_src)
    _, _, oom_art = _build_artifact(oom_td, b"O")
    v = vf.verify_claim_data(_claim("e2e_oom", oom_art), opts=vf.VerifyOptions(
        workdir=str(work / "verify-oom"), replays=2))
    record("reject_oom_as_crash", v["status"] == "rejected" and v["observed"].get("class") in ("oom", "asan-unknown", "unknown", None),
           "observed class=%s; %s" % (v["observed"].get("class"), "; ".join(v["reasons"])[:100]), v)

    # ---- 5b) fix-differential claims (L5) ---------------------------------
    good_patch = work / "fix_good.patch"
    good_patch.write_text(
        "--- a/fuzz_target.c\n"
        "+++ b/fuzz_target.c\n"
        "@@ -39,6 +39,6 @@\n"
        " __attribute__((noinline)) static void fill_buffer(char *buf, long count) {\n"
        "   long i;\n"
        "-  for (i = 0; i < count; i++) {\n"
        "+  for (i = 0; i < count && i < 32; i++) {\n"
        "     buf[i] = (char)(i & 0xff);\n"
        "   }\n"
        " }\n", encoding="utf-8")
    v = vf.verify_claim_data(
        _claim("kv_config", crash["artifact"], type="fix", fix_patch=str(good_patch),
               claimed_class=crash["class"], claimed_stack_hash=crash["stack_hash"],
               claimed_frames=crash["top_frames"]),
        opts=vf.VerifyOptions(workdir=str(work / "verify-fix"), replays=3))
    record("positive_fix_differential", v["status"] == "verified" and v["verification_level"] == "L5",
           "status=%s level=%s (%s)" % (v["status"], v["verification_level"], v["summary"][-70:]), v)
    bad_patch = work / "fix_bad.patch"
    bad_patch.write_text(
        "--- a/fuzz_target.c\n"
        "+++ b/fuzz_target.c\n"
        "@@ -1,3 +1,4 @@\n"
        "+/* no-op comment: does not fix the overflow */\n"
        " #include <stdint.h>\n"
        " #include <stddef.h>\n"
        " #include <stdlib.h>\n", encoding="utf-8")
    v = vf.verify_claim_data(
        _claim("kv_config", crash["artifact"], type="fix", fix_patch=str(bad_patch),
               claimed_class=crash["class"], claimed_stack_hash=crash["stack_hash"],
               claimed_frames=crash["top_frames"]),
        opts=vf.VerifyOptions(workdir=str(work / "verify-fix"), replays=3))
    record("reject_bad_fix_patch", v["status"] == "rejected" and any("still crashes" in r for r in v["reasons"]),
           "; ".join(v["reasons"])[:120], v)
    oos_patch = work / "fix_oos.patch"
    oos_patch.write_text(
        "--- a/README.md\n+++ b/README.md\n@@ -1 +1 @@\n-old\n+new\n", encoding="utf-8")
    v = vf.verify_claim_data(
        _claim("kv_config", crash["artifact"], type="fix", fix_patch=str(oos_patch),
               claimed_class=crash["class"], claimed_stack_hash=crash["stack_hash"],
               claimed_frames=crash["top_frames"]),
        opts=vf.VerifyOptions(workdir=str(work / "verify-fix"), replays=3))
    record("reject_out_of_scope_fix_patch",
           v["status"] == "rejected" and any("out-of-scope" in r or "forbidden" in r for r in v["reasons"]),
           "; ".join(v["reasons"])[:120], v)

    # ---- 5c) L6 fix_remediated: functional tests + variant PoCs -----------
    l6_td = ROOT / "harness" / "examples" / "l6_demo"
    l6_manifest = hc.load_manifest(l6_td)
    l6_bin, l6_err = hc.build_target(l6_td, l6_manifest, "libfuzzer", "address",
                                     work / "l6-build", engines)
    assert l6_bin is not None, l6_err
    l6_art = work / "l6_boom.bin"
    l6_art.write_bytes(b"BOOM")
    l6_patch = work / "fix_l6.patch"
    l6_patch.write_text(
        "--- a/parser.c\n"
        "+++ b/parser.c\n"
        "@@ -8,5 +8,5 @@\n"
        "     if (!p) return 0;\n"
        "     /* Planted heap-buffer-overflow: 16 bytes past an 8-byte allocation. */\n"
        "-    *(volatile char *)(p + 16) = 1;\n"
        "+    *(volatile char *)(p + 4) = 1;\n"
        "     free(p);\n"
        "     return 1;\n", encoding="utf-8")
    v = vf.verify_claim_data(
        _claim("l6_demo", l6_art, type="fix", fix_patch=str(l6_patch)),
        opts=vf.VerifyOptions(workdir=str(work / "verify-fix-l6"), replays=3))
    rem = (v.get("observed") or {}).get("remediation") or {}
    var_info = rem.get("variant_pocs") or {}
    variants_ok = (var_info.get("ok") is True
                   and int(var_info.get("valid_variants") or 0) >= 1)
    ft_ok = (rem.get("functional_tests") or {}).get("ok") is True
    record("positive_fix_remediated_l6",
           v["status"] == "verified" and v["verification_level"] == "L6"
           and variants_ok and ft_ok,
           "status=%s level=%s functional=%s variants=%s valid=%s"
           % (v["status"], v["verification_level"], ft_ok, variants_ok,
              var_info.get("valid_variants")), v)

    # ---- 6) coverage claim: valid + fabricated ----------------------------
    cov_src = """
    #include <stdint.h>
    #include <stddef.h>
    static void branch_c(void) { volatile int x = 1; (void)x; }
    int LLVMFuzzerTestOneInput(const uint8_t *d, size_t s) {
      if (s >= 1 && d[0] == 'C') branch_c();
      return 0;
    }
    """
    cov_td = _write_target(tmp_targets, "e2e_cov", cov_src, scope_yaml="""
                           schema: aifuzz.scope.v1
                           target: e2e_cov
                           in_scope:
                             - pattern: fuzz_target.c
                               reason: fixture target logic lives in the harness source
                               priority: high
                           out_of_scope: []
                           """)
    base = work / "cov_base"
    cand = work / "cov_cand"
    base.mkdir(); cand.mkdir()
    (base / "a").write_bytes(b"A")
    (cand / "a").write_bytes(b"A")
    (cand / "c").write_bytes(b"C")
    cov_claim = {"schema": vf.CLAIM_SCHEMA, "type": "coverage", "target": "e2e_cov",
                 "baseline_corpus": str(base), "candidate_corpus": str(cand),
                 "claimed_reached": 2, "claimed_pct": 100.0, "claimed_delta": 1,
                 "claimed_functions": ["branch_c"]}
    v = vf.verify_claim_data(cov_claim, opts=vf.VerifyOptions(workdir=str(work / "verify-cov")))
    record("positive_coverage_claim", v["status"] == "verified", v.get("summary", "")[:120], v)
    bad_cov = dict(cov_claim)
    bad_cov["claimed_delta"] = 5
    v = vf.verify_claim_data(bad_cov, opts=vf.VerifyOptions(workdir=str(work / "verify-cov")))
    record("reject_fabricated_coverage", v["status"] == "rejected", "; ".join(v["reasons"])[:120], v)
    nogain = dict(cov_claim)
    nogain["candidate_corpus"] = str(base)
    nogain.pop("claimed_functions", None)
    nogain["claimed_reached"] = 1
    nogain["claimed_pct"] = 50.0
    nogain["claimed_delta"] = 0
    v = vf.verify_claim_data(nogain, opts=vf.VerifyOptions(workdir=str(work / "verify-cov")))
    record("reject_no_coverage_gain", v["status"] == "rejected", "; ".join(v["reasons"])[:120], v)

    # ---- summary -----------------------------------------------------------
    passed = sum(1 for r in results if r["ok"])
    failed = len(results) - passed
    report = {"schema": "aifuzz.e2e.v1", "generated": now_iso(), "elapsed_sec": None,
              "passed": passed, "failed": failed, "results": results,
              "workdir": str(work), "engines": {k: bool(v) for k, v in engines.items()}}
    if opts.json:
        dump_json(report, opts.json)
    print("\n==== E2E VERIFICATION: %d passed, %d failed ====" % (passed, failed))
    print("workdir: %s" % work)
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
