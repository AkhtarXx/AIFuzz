"""Integration tests for claim verification (need clang/libFuzzer; run in WSL/CI/Colab)."""
import json
import shutil
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from aifuzz import validator as hc  # noqa: E402
from aifuzz import verify as vf  # noqa: E402

ENGINES = hc.detect_engines()
pytestmark = pytest.mark.skipif(not ENGINES.get("libfuzzer"),
                                reason="clang/libFuzzer toolchain unavailable")


@pytest.fixture(scope="module")
def kv_crash(tmp_path_factory):
    target_dir = ROOT / "harness" / "examples" / "kv_config"
    manifest = hc.load_manifest(target_dir)
    work = tmp_path_factory.mktemp("kv-hunt")
    engines = hc.detect_engines()
    binary, err = hc.build_target(target_dir, manifest, "libfuzzer", "address",
                                  work / "build", engines)
    assert binary is not None, err
    corpus, notes, seed_err = hc.ensure_seeds(target_dir, manifest, work)
    assert seed_err is None
    dict_path = target_dir / manifest["fuzz"]["dict"]
    artifacts, elapsed, _ = hc.libfuzzer_hunt(
        binary, corpus, dict_path, manifest["fuzz"], 15, work / "artifacts",
        work / "campaign", "address")
    unique, crashes, non_crashes, truncated = hc.crash_lifecycle(
        binary, artifacts, manifest["fuzz"]["timeout_sec"],
        env=hc.sanitizer_env("address", manifest["fuzz"]))
    assert unique, "expected the planted kv_config crash within 15s"
    return {"target": "kv_config", "crash": unique[0], "manifest": manifest}


def _claim(kv_crash, **over):
    c = kv_crash["crash"]
    claim = {
        "schema": vf.CLAIM_SCHEMA, "type": "crash", "target": "kv_config",
        "claimed_by": "pytest", "artifact": c["artifact"],
        "claimed_class": c["class"], "claimed_stack_hash": c["stack_hash"],
        "claimed_frames": c["top_frames"],
    }
    claim.update(over)
    return claim


def test_verify_positive_planted_bug(kv_crash, tmp_path):
    verdict = vf.verify_claim_data(_claim(kv_crash), opts=vf.VerifyOptions(
        workdir=str(tmp_path), replays=3, minimize=True, cross_check=True))
    assert verdict["status"] == "verified", verdict.get("reasons")
    assert verdict["verified"] is True
    assert verdict["verification_level"] in ("L2", "L3", "L4")
    assert verdict["observed"]["deterministic"] is True
    assert verdict["observed"]["scope"]["ok"] is True
    assert verdict["observed"]["severity_guess"]["severity"] == "high"
    assert Path(verdict["artifacts"]["verified"]["path"]).is_file()
    # minimized artifact must not be larger than original
    assert verdict["artifacts"]["verified"]["size"] <= verdict["artifacts"]["original"]["size"]
    md = vf.render_verdict_markdown(verdict)
    assert "# Verification Verdict" in md and "verified" in md


def test_verify_rejects_wrong_class(kv_crash, tmp_path):
    verdict = vf.verify_claim_data(_claim(kv_crash, claimed_class="asan-stack-buffer-overflow"),
                                   opts=vf.VerifyOptions(workdir=str(tmp_path), replays=3,
                                                         minimize=False, cross_check=False))
    assert verdict["status"] == "rejected"
    assert any("class" in r for r in verdict["reasons"])


def test_verify_rejects_wrong_stack_hash(kv_crash, tmp_path):
    verdict = vf.verify_claim_data(_claim(kv_crash, claimed_stack_hash="deadbeefdeadbeef"),
                                   opts=vf.VerifyOptions(workdir=str(tmp_path), replays=3,
                                                         minimize=False, cross_check=False))
    assert verdict["status"] == "rejected"
    assert any("stack hash" in r for r in verdict["reasons"])


def test_verify_rejects_wrong_sha256(kv_crash, tmp_path):
    verdict = vf.verify_claim_data(_claim(kv_crash, artifact_sha256="0" * 64),
                                   opts=vf.VerifyOptions(workdir=str(tmp_path), replays=1,
                                                         minimize=False, cross_check=False))
    assert verdict["status"] == "rejected"
    assert any("sha256" in r for r in verdict["reasons"])


def test_verify_rejects_non_crashing_artifact(kv_crash, tmp_path):
    bogus = tmp_path / "bogus.bin"
    bogus.write_bytes(b"hello world")
    verdict = vf.verify_claim_data(_claim(kv_crash, artifact=str(bogus)),
                                   opts=vf.VerifyOptions(workdir=str(tmp_path), replays=2,
                                                         minimize=False, cross_check=False))
    assert verdict["status"] == "rejected"
    assert verdict["verified"] is False


def test_verify_detects_duplicate(kv_crash, tmp_path):
    reg = tmp_path / "registry.json"
    reg.write_text(json.dumps([{"stack_hash": kv_crash["crash"]["stack_hash"],
                                "id": "KNOWN-1"}]), encoding="utf-8")
    verdict = vf.verify_claim_data(_claim(kv_crash), opts=vf.VerifyOptions(
        workdir=str(tmp_path), replays=3, minimize=False, cross_check=False,
        registry=str(reg)))
    assert verdict["status"] == "duplicate"
    assert verdict["observed"]["duplicate_of"]["id"] == "KNOWN-1"


def test_verify_fix_differential_l5(kv_crash, tmp_path):
    patch = tmp_path / "fix.patch"
    patch.write_text(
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
    # Relative fix_patch path resolved against base_dir (not the patched cwd).
    claim = _claim(kv_crash, type="fix", fix_patch="fix.patch")
    verdict = vf.verify_claim_data(claim, base_dir=str(tmp_path),
                                   opts=vf.VerifyOptions(workdir=str(tmp_path), replays=3))
    assert verdict["status"] == "verified", verdict.get("reasons")
    assert verdict["verification_level"] == "L5"
    assert verdict["observed"]["fix_differential"]["ok"] is True
    bad = tmp_path / "bad.patch"
    bad.write_text(
        "--- a/fuzz_target.c\n"
        "+++ b/fuzz_target.c\n"
        "@@ -1,3 +1,4 @@\n"
        "+/* does not fix anything */\n"
        " #include <stdint.h>\n"
        " #include <stddef.h>\n"
        " #include <stdlib.h>\n", encoding="utf-8")
    claim2 = _claim(kv_crash, type="fix", fix_patch="bad.patch")
    verdict2 = vf.verify_claim_data(claim2, base_dir=str(tmp_path),
                                    opts=vf.VerifyOptions(workdir=str(tmp_path), replays=3))
    assert verdict2["status"] == "rejected"
    assert any("still crashes" in r for r in verdict2["reasons"])
    # C1 regression: old/new mismatch cannot smuggle out-of-scope manifest edits
    # or deletions into L5.
    evil = tmp_path / "evil.patch"
    evil.write_text(
        "--- a/manifest.yaml\n"
        "+++ b/fuzz_target.c\n"
        "@@ -1,2 +1,2 @@\n"
        "-name: kv_config\n"
        "+name: kv_config\n", encoding="utf-8")
    claim3 = _claim(kv_crash, type="fix", fix_patch="evil.patch")
    verdict3 = vf.verify_claim_data(claim3, base_dir=str(tmp_path),
                                    opts=vf.VerifyOptions(workdir=str(tmp_path), replays=3))
    assert verdict3["status"] == "rejected"
    assert any("fix_patch scope check failed" in r for r in verdict3["reasons"])
    deletion = tmp_path / "delete.patch"
    deletion.write_text(
        "--- a/manifest.yaml\n"
        "+++ /dev/null\n"
        "@@ -1,2 +0,0 @@\n"
        "-name: kv_config\n", encoding="utf-8")
    claim4 = _claim(kv_crash, type="fix", fix_patch="delete.patch")
    verdict4 = vf.verify_claim_data(claim4, base_dir=str(tmp_path),
                                    opts=vf.VerifyOptions(workdir=str(tmp_path), replays=3))
    assert verdict4["status"] == "rejected"
    assert any("fix_patch scope check failed" in r for r in verdict4["reasons"])


def test_verify_rejects_out_of_scope_crash(kv_crash, tmp_path):
    # Build a copy of the target whose scope marks fuzz_target.c out of scope.
    # verify resolves targets from repo roots, so instead exercise the scope
    # verdict path directly through check_frames_scope with the real manifest.
    from aifuzz import scope as sc
    manifest = kv_crash["manifest"]
    scope = {"schema": sc.SCOPE_SCHEMA, "target": "kv_config",
             "in_scope": [], "out_of_scope": [{"pattern": "fuzz_target.c", "reason": "test excluded"}],
             "entry_points": [], "oracles": [], "known_bugs": [], "focus": {}, "limits": {}}
    res = sc.check_frames_scope(kv_crash["crash"]["top_frames"], scope, manifest)
    assert res["ok"] is False and res["verdict"] == "out_of_scope"
