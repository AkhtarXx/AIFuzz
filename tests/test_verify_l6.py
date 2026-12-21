"""Local unit tests for L6 fix_remediated verification (no clang required)."""
import json
import os
import shutil
import subprocess
import sys
import uuid
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from aifuzz import validator as hc  # noqa: E402
from aifuzz import verify as vf  # noqa: E402


MINIMAL = {
    "name": "t",
    "description": "d",
    "language": "c",
    "sources": ["fuzz_target.c"],
    "engines": ["libfuzzer"],
    "sanitizers": ["address"],
}


def _write_target(tmp_path, manifest, extra_files=None):
    td = tmp_path / manifest["name"]
    td.mkdir(parents=True, exist_ok=True)
    (td / "fuzz_target.c").write_text("int LLVMFuzzerTestOneInput(const unsigned char *d, unsigned long s) { return 0; }\n",
                                      encoding="utf-8")
    for name, content in (extra_files or {}).items():
        p = td / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    (td / "manifest.yaml").write_text(yaml.safe_dump(manifest, sort_keys=False), encoding="utf-8")
    return td


# ---------------------------------------------------------------------------
# Manifest `verify:` section validation / defaults
# ---------------------------------------------------------------------------

def test_manifest_without_verify_still_valid_and_defaults(tmp_path):
    assert hc.validate_manifest(dict(MINIMAL)) == []
    td = _write_target(tmp_path, dict(MINIMAL))
    m = hc.load_manifest(td)
    assert m["verify"] == {
        "functional_tests": None,
        "variant_pocs": False,
        "variant_count": 8,
        "variant_min": 1,
        "timeout_sec": 120,
    }


def test_manifest_verify_empty_mapping_valid_defaults(tmp_path):
    m0 = dict(MINIMAL, verify={})
    assert hc.validate_manifest(m0) == []
    td = _write_target(tmp_path, m0)
    m = hc.load_manifest(td)
    assert m["verify"]["functional_tests"] is None
    assert m["verify"]["variant_pocs"] is False
    assert m["verify"]["variant_count"] == 8
    assert m["verify"]["variant_min"] == 1
    assert m["verify"]["timeout_sec"] == 120


def test_manifest_verify_unknown_key_and_non_mapping_rejected():
    errs = hc.validate_manifest(dict(MINIMAL, verify={"bogus": True}))
    assert any("unknown verify key" in e for e in errs)
    errs = hc.validate_manifest(dict(MINIMAL, verify=["not", "a", "mapping"]))
    assert any("verify must be a mapping" in e for e in errs)
    errs = hc.validate_manifest(dict(MINIMAL, verify="nope"))
    assert any("verify must be a mapping" in e for e in errs)


def test_manifest_verify_functional_tests_path_and_existence(tmp_path):
    for bad in ("/abs/check.py", "../check.py", "sub/../../check.py",
                "C:\\abs\\check.py", "", "   ", 12):
        errs = hc.validate_manifest(dict(MINIMAL, verify={"functional_tests": bad}))
        assert any("functional_tests" in e for e in errs), (bad, errs)
    # shape valid but missing on disk -> load_manifest rejects
    m = dict(MINIMAL, verify={"functional_tests": "tests/check.py"})
    assert hc.validate_manifest(m) == []
    td = _write_target(tmp_path, m)
    with pytest.raises(hc.ManifestError, match="functional test script missing"):
        hc.load_manifest(td)
    # existing script inside target dir -> valid
    (td / "tests").mkdir()
    (td / "tests" / "check.py").write_text("raise SystemExit(0)\n", encoding="utf-8")
    loaded = hc.load_manifest(td)
    assert loaded["verify"]["functional_tests"] == "tests/check.py"


def test_manifest_verify_numeric_and_bool_bounds():
    cases = [
        ({"variant_pocs": "yes"}, "variant_pocs"),
        ({"variant_pocs": 1}, "variant_pocs"),
        ({"variant_count": 0}, "variant_count"),
        ({"variant_count": 33}, "variant_count"),
        ({"variant_count": True}, "variant_count"),
        ({"variant_count": "8"}, "variant_count"),
        ({"variant_min": -1}, "variant_min"),
        ({"variant_count": 4, "variant_min": 5}, "variant_min"),
        ({"variant_min": True}, "variant_min"),
        ({"timeout_sec": 0}, "timeout_sec"),
        ({"timeout_sec": 601}, "timeout_sec"),
        ({"timeout_sec": True}, "timeout_sec"),
    ]
    for cfg, field in cases:
        errs = hc.validate_manifest(dict(MINIMAL, verify=cfg))
        assert any(field in e for e in errs), (cfg, errs)
    ok = dict(MINIMAL, verify={
        "functional_tests": "check.py", "variant_pocs": True,
        "variant_count": 32, "variant_min": 32, "timeout_sec": 600,
    })
    assert hc.validate_manifest(ok) == []
    ok2 = dict(MINIMAL, verify={"variant_count": 1, "variant_min": 0, "timeout_sec": 1})
    assert hc.validate_manifest(ok2) == []


# ---------------------------------------------------------------------------
# Variant mutation generator and selection predicate
# ---------------------------------------------------------------------------

def test_generate_variant_candidates_deterministic_and_bounded():
    data = b"repeat=32\nkey=value\n" * 3
    a = vf.generate_variant_candidates(data, max_candidates=32)
    b = vf.generate_variant_candidates(data, max_candidates=32)
    assert a == b
    assert 0 < len(a) <= 32
    assert len(set(a)) == len(a)
    assert all(isinstance(x, bytes) and x and x != data for x in a)
    max_size = len(data) + max(64, min(len(data) * 3, 4096))
    assert all(len(x) <= max_size for x in a)
    capped = vf.generate_variant_candidates(data, max_candidates=5)
    assert len(capped) <= 5
    assert vf.generate_variant_candidates(data, max_candidates=0) == []
    assert vf.generate_variant_candidates(data, max_candidates=64) == \
        vf.generate_variant_candidates(data, max_candidates=64)
    # Different bytes seed a different deterministic stream.
    other = vf.generate_variant_candidates(data + b"X", max_candidates=32)
    assert other != a
    # Tiny/empty inputs are handled without exceptions or empty candidates.
    for tiny in (b"", b"A", b"\x00\xff"):
        out = vf.generate_variant_candidates(tiny, max_candidates=16)
        assert isinstance(out, list)
        assert all(x and x != tiny for x in out)


def test_variant_crash_match_predicate():
    good = {"crashed": True, "class": "asan-heap-buffer-overflow", "stack_hash": "abc123"}
    assert vf._variant_crash_match(good, "asan-heap-buffer-overflow", "abc123") is True
    assert vf._variant_crash_match(good, "heap-buffer-overflow", "abc123") is True
    assert vf._variant_crash_match(good, "asan-heap-buffer-overflow", "abc123",
                                   require_stack_hash=True) is True
    assert vf._variant_crash_match(good, "asan-heap-buffer-overflow", "different",
                                   require_stack_hash=True) is False
    # Same class is the minimum requirement; stack hash is a preference only.
    assert vf._variant_crash_match(good, "asan-heap-buffer-overflow", "different") is True
    assert vf._variant_crash_match(dict(good, crashed=False),
                                   "asan-heap-buffer-overflow", "abc123") is False
    assert vf._variant_crash_match(dict(good, class_="x"), "asan-heap-buffer-overflow") is True
    assert vf._variant_crash_match(dict(good, **{"class": "asan-stack-buffer-overflow"}),
                                   "asan-heap-buffer-overflow", "abc123") is False
    assert vf._variant_crash_match(None, "asan-heap-buffer-overflow") is False


def test_run_variant_pocs_prefers_same_hash_and_replays_fixed(tmp_path):
    artifact = b"repeat=64\nkey=value\n"
    calls = {"orig": 0, "fixed": 0}

    def fake_replay(binary, artifact_path, timeout_sec, env, fuzz=None):
        p = Path(artifact_path)
        if str(binary) == "orig":
            calls["orig"] += 1
            if p.name == "cand-000":
                return {"rc": 1, "class": "asan-heap-buffer-overflow",
                        "stack_hash": "different", "crashed": True}
            return {"rc": 1, "class": "asan-heap-buffer-overflow",
                    "stack_hash": "abc123", "crashed": True}
        calls["fixed"] += 1
        return {"rc": 0, "class": "unknown", "stack_hash": None, "crashed": False}

    res = vf._run_variant_pocs(
        artifact, "orig", "fixed", "asan-heap-buffer-overflow", "abc123",
        timeout_sec=5, env={}, fuzz={}, work=tmp_path, variant_count=3,
        variant_min=2, budget_sec=30, replay_fn=fake_replay, max_candidates=16)
    assert res["ok"] is True
    assert res["valid_variants"] == 3
    assert res["selected"][0]["stack_hash_match"] is True
    assert all(x["fixed_clean"] for x in res["selected"])
    assert all(len(x["fixed_runs"]) == 3 for x in res["selected"])
    assert all(len(x["sha256"]) == 64 for x in res["selected"])
    assert calls["fixed"] == 3 * 3

    def crashing_fixed(binary, artifact_path, timeout_sec, env, fuzz=None):
        if str(binary) == "orig":
            return {"rc": 1, "class": "asan-heap-buffer-overflow",
                    "stack_hash": "abc123", "crashed": True}
        return {"rc": 1, "class": "asan-heap-buffer-overflow",
                "stack_hash": "abc123", "crashed": True}

    bad = vf._run_variant_pocs(
        artifact, "orig", "fixed", "asan-heap-buffer-overflow", "abc123",
        timeout_sec=5, env={}, fuzz={}, work=tmp_path, variant_count=2,
        variant_min=1, budget_sec=30, replay_fn=crashing_fixed, max_candidates=8)
    assert bad["ok"] is False
    assert any("patched build did not stay clean" in r for r in bad["reasons"])

    def non_crashing_original(binary, artifact_path, timeout_sec, env, fuzz=None):
        return {"rc": 0, "class": "unknown", "stack_hash": None, "crashed": False}

    none = vf._run_variant_pocs(
        artifact, "orig", "fixed", "asan-heap-buffer-overflow", "abc123",
        timeout_sec=5, env={}, fuzz={}, work=tmp_path, variant_count=2,
        variant_min=1, budget_sec=30, replay_fn=non_crashing_original,
        max_candidates=8)
    assert none["ok"] is False
    assert any("only 0/1 required variant" in r for r in none["reasons"])


# ---------------------------------------------------------------------------
# Functional-test runner
# ---------------------------------------------------------------------------

def test_run_functional_tests_env_cwd_and_rc(tmp_path):
    target_dir = tmp_path / "target"
    fixed_root = tmp_path / "fixed"
    work = tmp_path / "work"
    for d in (target_dir, fixed_root, work):
        d.mkdir()
    fixed_bin = tmp_path / "fixed-bin"
    fixed_bin.write_bytes(b"bin")
    artifact = tmp_path / "artifact.bin"
    artifact.write_bytes(b"data")
    script = target_dir / "check_fix.py"
    script.write_text(
        "import json, os\n"
        "from pathlib import Path\n"
        "out = Path(os.environ['AIFUZZ_WORKDIR']) / 'env.json'\n"
        "out.write_text(json.dumps({\n"
        "  'binary': os.environ['AIFUZZ_BINARY'],\n"
        "  'target': os.environ['AIFUZZ_TARGET_DIR'],\n"
        "  'fixed': os.environ['AIFUZZ_FIXED_TARGET_DIR'],\n"
        "  'artifact': os.environ['AIFUZZ_ARTIFACT'],\n"
        "  'workdir': os.environ['AIFUZZ_WORKDIR'],\n"
        "  'pythonpath': os.environ['PYTHONPATH'],\n"
        "  'cwd': os.getcwd(),\n"
        "}), encoding='utf-8')\n", encoding="utf-8")
    res = vf._run_functional_tests(target_dir, fixed_root, fixed_bin, artifact,
                                   work, "check_fix.py", 20)
    assert res["ok"] is True and res["rc"] == 0
    env = json.loads((work / "env.json").read_text(encoding="utf-8"))
    assert env["binary"] == str(fixed_bin)
    assert env["target"] == str(target_dir)
    assert env["fixed"] == str(fixed_root)
    assert env["artifact"] == str(artifact)
    assert env["workdir"] == str(work)
    assert str(vf.ROOT) in env["pythonpath"].split(os.pathsep)
    assert Path(env["cwd"]).resolve() == fixed_root.resolve()

    bad_script = target_dir / "fail.py"
    bad_script.write_text("import sys\nprint('FUNCTIONAL-BOOM', file=sys.stderr)\nsys.exit(7)\n",
                          encoding="utf-8")
    bad = vf._run_functional_tests(target_dir, fixed_root, fixed_bin, artifact,
                                   work, "fail.py", 20)
    assert bad["ok"] is False and bad["rc"] == 7
    assert "FUNCTIONAL-BOOM" in bad["tail"]
    assert "failed" in bad["detail"]


def test_run_functional_tests_command_selection(monkeypatch, tmp_path):
    target_dir = tmp_path / "target"
    fixed_root = tmp_path / "fixed"
    for d in (target_dir, fixed_root):
        d.mkdir()
    for name in ("a.py", "b.sh", "c_tool"):
        (target_dir / name).write_text("x", encoding="utf-8")
    captured = []

    def fake_run_gate(cmd, env=None, timeout=600, cwd=None):
        captured.append({"cmd": cmd, "env": env, "timeout": timeout, "cwd": cwd})
        return subprocess.CompletedProcess(cmd, 0, "ok", "")

    monkeypatch.setattr(vf.hc, "run_gate", fake_run_gate)
    for name in ("a.py", "b.sh", "c_tool"):
        res = vf._run_functional_tests(target_dir, fixed_root, "bin", "art",
                                       tmp_path, name, 15)
        assert res["ok"] is True
    assert captured[0]["cmd"] == [sys.executable, str(target_dir / "a.py")]
    assert captured[1]["cmd"] == ["bash", str(target_dir / "b.sh")]
    assert captured[2]["cmd"] == [str(target_dir / "c_tool")]
    for c in captured:
        assert c["cwd"] == str(fixed_root)
        assert c["timeout"] == 15
        for key in ("AIFUZZ_BINARY", "AIFUZZ_TARGET_DIR", "AIFUZZ_FIXED_TARGET_DIR",
                    "AIFUZZ_ARTIFACT", "AIFUZZ_WORKDIR", "PYTHONPATH"):
            assert key in c["env"]


# ---------------------------------------------------------------------------
# Full _verify_fix flow with monkeypatched build/replay/patch
# ---------------------------------------------------------------------------

def _run_fix_flow(tmp_path, monkeypatch, verify_cfg, *, functional_script=None,
                  original_crashes=True, fixed_crashes_variants=False,
                  patch_content=None):
    target_dir = tmp_path / "target-t"
    target_dir.mkdir(parents=True, exist_ok=True)
    (target_dir / "fuzz_target.c").write_text(
        "int x;\n"
        "int LLVMFuzzerTestOneInput(const unsigned char *d, unsigned long s) { return 0; }\n",
        encoding="utf-8")
    (target_dir / "scope.yaml").write_text(
        "schema: aifuzz.scope.v1\n"
        "target: t\n"
        "in_scope:\n"
        "  - pattern: fuzz_target.c\n"
        "    reason: test target source\n",
        encoding="utf-8")
    if functional_script is not None:
        (target_dir / "check_fix.py").write_text(functional_script, encoding="utf-8")

    manifest = {
        "name": "t",
        "description": "d",
        "language": "c",
        "sources": ["fuzz_target.c"],
        "engines": ["libfuzzer"],
        "sanitizers": ["address"],
        "fuzz": {
            "max_len": 256, "timeout_sec": 10, "dict": None, "seeds": None,
            "seed_gen": None, "expected_crash": False, "rss_limit_mb": 2560,
            "malloc_limit_mb": 2560, "custom_mutator": False,
            "allocator_may_return_null": False, "target_functions": [],
            "require_checked_returns": [], "require_input_derived": False,
        },
        "build": {"cflags": [], "ldflags": []},
        "tags": [],
        "verify": verify_cfg,
    }
    patch_path = tmp_path / "fix.patch"
    patch_path.write_text(
        patch_content or
        "--- a/fuzz_target.c\n"
        "+++ b/fuzz_target.c\n"
        "@@ -1 +1 @@\n"
        "-int x;\n"
        "+int y;\n", encoding="utf-8")

    artifact = tmp_path / "artifact.bin"
    artifact.write_bytes(b"repeat=64\nkey=value\n")
    work = tmp_path / ("verify-work-" + uuid.uuid4().hex[:8])
    work.mkdir()
    orig_bin = work / "build-libfuzzer" / "fuzz_target"
    orig_bin.parent.mkdir(parents=True)
    orig_bin.write_bytes(b"original-binary")

    def fake_verify_crash(claim, base_dir, opts, verdict, claim_path, claim_sha):
        verdict["artifacts"] = {
            "original": {"path": str(artifact), "sha256": "a" * 64,
                         "size": artifact.stat().st_size},
            "verified": {"path": str(artifact),
                         "sha256": vf.sha256_file(artifact),
                         "size": artifact.stat().st_size},
            "repro_cmd": "%s %s" % (orig_bin, artifact),
            "build_dir": str(orig_bin.parent),
            "original_binary": str(orig_bin),
        }
        verdict["provenance"] = {"workdir": str(work)}
        verdict["observed"] = {
            "class": "asan-heap-buffer-overflow",
            "stack_hash": "abc123",
            "frames": ["fill_buffer fuzz_target.c:42"],
        }
        return vf._finish(verdict, "verified", "L4",
                          "verified asan-heap-buffer-overflow crash (level L4)")

    def fake_build_target(td, mf, engine, san, build_dir, engines):
        bd = Path(build_dir)
        bd.mkdir(parents=True, exist_ok=True)
        b = bd / "fuzz_target"
        b.write_bytes(b"built-binary")
        return b, None

    def fake_ensure_seeds(td, mf, seed_work):
        corpus = Path(seed_work) / "corpus"
        corpus.mkdir(parents=True, exist_ok=True)
        (corpus / "seed1").write_bytes(b"seed")
        return corpus, [], None

    real_which = shutil.which
    monkeypatch.setattr(shutil, "which",
                        lambda name, *a, **k: "/usr/bin/patch" if name == "patch"
                        else real_which(name, *a, **k))
    real_run_gate = vf.hc.run_gate

    def fake_run_gate(cmd, env=None, timeout=600, cwd=None):
        if cmd and cmd[0] == "patch":
            p = Path(cwd) / "fuzz_target.c"
            if p.is_file():
                p.write_text(p.read_text(encoding="utf-8") + "\n/* patched */\n",
                             encoding="utf-8")
            return subprocess.CompletedProcess(cmd, 0, "patching file fuzz_target.c\n", "")
        return real_run_gate(cmd, env=env, timeout=timeout, cwd=cwd)

    def fake_replay(binary, art, timeout_sec, env, fuzz=None):
        p = Path(art)
        is_candidate = p.name.startswith("cand-")
        if str(binary) == str(orig_bin) and is_candidate:
            if original_crashes:
                return {"rc": 1, "class": "asan-heap-buffer-overflow",
                        "frames": ["fill_buffer fuzz_target.c:42"],
                        "stack_hash": "abc123", "crashed": True,
                        "crash_like": True, "tail": "ASAN"}
            return {"rc": 0, "class": "unknown", "frames": [],
                    "stack_hash": None, "crashed": False,
                    "crash_like": False, "tail": ""}
        if fixed_crashes_variants and is_candidate:
            return {"rc": 1, "class": "asan-heap-buffer-overflow",
                    "frames": ["fill_buffer fuzz_target.c:42"],
                    "stack_hash": "abc123", "crashed": True,
                    "crash_like": True, "tail": "ASAN"}
        return {"rc": 0, "class": "unknown", "frames": [],
                "stack_hash": None, "crashed": False,
                "crash_like": False, "tail": ""}

    monkeypatch.setattr(vf, "find_target_dir", lambda name: target_dir)
    monkeypatch.setattr(vf.hc, "load_manifest", lambda td: manifest)
    monkeypatch.setattr(vf.hc, "detect_engines", lambda: {
        "libfuzzer": {"cc": "clang"}, "aflplusplus": None, "honggfuzz": None})
    monkeypatch.setattr(vf.hc, "build_target", fake_build_target)
    monkeypatch.setattr(vf.hc, "ensure_seeds", fake_ensure_seeds)
    monkeypatch.setattr(vf.hc, "run_gate", fake_run_gate)
    monkeypatch.setattr(vf, "_replay", fake_replay)
    monkeypatch.setattr(vf, "_verify_crash", fake_verify_crash)

    claim = {
        "schema": vf.CLAIM_SCHEMA, "type": "fix", "target": "t",
        "artifact": str(artifact), "fix_patch": "fix.patch",
    }
    verdict = vf.verify_claim_data(
        claim, base_dir=str(tmp_path),
        opts=vf.VerifyOptions(workdir=str(tmp_path / "opts-work"), replays=3))
    return verdict, work


def test_l6_promotes_with_functional_tests_and_variant_pocs(tmp_path, monkeypatch):
    script = (
        "import os, sys\n"
        "from pathlib import Path\n"
        "assert Path(os.environ['AIFUZZ_BINARY']).is_file()\n"
        "assert Path(os.environ['AIFUZZ_ARTIFACT']).is_file()\n"
        "Path(os.environ['AIFUZZ_WORKDIR'], 'functional-ran.txt').write_text('ok')\n"
        "sys.exit(0)\n")
    verdict, work = _run_fix_flow(
        tmp_path, monkeypatch,
        {"functional_tests": "check_fix.py", "variant_pocs": True,
         "variant_count": 4, "variant_min": 2, "timeout_sec": 30},
        functional_script=script)
    assert verdict["status"] == "verified", verdict.get("reasons")
    assert verdict["verified"] is True
    assert verdict["verification_level"] == "L6"
    assert verdict["level_name"] == "fix_remediated"
    assert "L6" in verdict["summary"]
    checks = {c["id"]: c for c in verdict["checks"]}
    assert checks["functional_tests"]["ok"] is True
    assert checks["variant_pocs"]["ok"] is True
    rem = verdict["observed"]["remediation"]
    assert rem["functional_tests"]["configured"] is True
    assert rem["functional_tests"]["ok"] is True
    assert rem["functional_tests"]["rc"] == 0
    vp = rem["variant_pocs"]
    assert vp["configured"] is True and vp["ok"] is True
    assert vp["candidate_cap"] == vf.VARIANT_CANDIDATE_CAP
    assert 1 <= vp["candidates_tried"] <= vp["candidates_generated"] <= vf.VARIANT_CANDIDATE_CAP
    assert vp["valid_variants"] >= 2
    assert vp["valid_variants"] <= 4
    assert len(vp["selected"]) == vp["valid_variants"]
    for sel in vp["selected"]:
        assert len(sel["sha256"]) == 64
        assert sel["original_replay"]["crashed"] is True
        assert len(sel["fixed_runs"]) == 3
        assert all(r["rc"] == 0 and not r["crashed"] for r in sel["fixed_runs"])
        assert sel["fixed_clean"] is True
    assert (work / "functional-ran.txt").is_file()


def test_l6_rejects_functional_test_failure(tmp_path, monkeypatch):
    script = "import sys\nprint('FUNCTIONAL-FAIL', file=sys.stderr)\nsys.exit(5)\n"
    verdict, _work = _run_fix_flow(
        tmp_path, monkeypatch,
        {"functional_tests": "check_fix.py", "variant_pocs": True,
         "variant_count": 4, "variant_min": 1, "timeout_sec": 30},
        functional_script=script)
    assert verdict["status"] == "rejected"
    assert verdict["verified"] is False
    assert verdict["verification_level"] == "L5"
    assert any("FUNCTIONAL-FAIL" in r or "functional test" in r for r in verdict["reasons"])
    checks = {c["id"]: c for c in verdict["checks"]}
    assert checks["functional_tests"]["ok"] is False
    assert "variant_pocs" not in checks
    rem = verdict["observed"]["remediation"]
    assert rem["functional_tests"]["ok"] is False
    assert rem["variant_pocs"]["configured"] is True
    assert rem["variant_pocs"]["ok"] is None


def test_l6_rejects_no_variant_pocs(tmp_path, monkeypatch):
    verdict, _work = _run_fix_flow(
        tmp_path, monkeypatch,
        {"variant_pocs": True, "variant_count": 4, "variant_min": 1,
         "timeout_sec": 30},
        original_crashes=False)
    assert verdict["status"] == "rejected"
    assert verdict["verification_level"] == "L5"
    checks = {c["id"]: c for c in verdict["checks"]}
    assert checks["variant_pocs"]["ok"] is False
    assert any("variant" in r for r in verdict["reasons"])
    vp = verdict["observed"]["remediation"]["variant_pocs"]
    assert vp["ok"] is False
    assert vp["valid_variants"] == 0
    assert vp["candidates_tried"] > 0


def test_l6_rejects_variant_crashing_patched_build(tmp_path, monkeypatch):
    verdict, _work = _run_fix_flow(
        tmp_path, monkeypatch,
        {"variant_pocs": True, "variant_count": 2, "variant_min": 1,
         "timeout_sec": 30},
        original_crashes=True, fixed_crashes_variants=True)
    assert verdict["status"] == "rejected"
    assert verdict["verification_level"] == "L5"
    checks = {c["id"]: c for c in verdict["checks"]}
    assert checks["variant_pocs"]["ok"] is False
    assert any("patched build" in r for r in verdict["reasons"])
    assert verdict["observed"]["remediation"]["variant_pocs"]["fixed_clean"] is False


def test_l5_path_unchanged_without_l6_config(tmp_path, monkeypatch):
    for cfg in ({}, {"variant_pocs": False, "variant_count": 4, "timeout_sec": 30}):
        verdict, _work = _run_fix_flow(tmp_path, monkeypatch, cfg)
        assert verdict["status"] == "verified", verdict.get("reasons")
        assert verdict["verification_level"] == "L5"
        assert verdict["level_name"] == "fix_verified"
        assert "L6" not in verdict["summary"]
        checks = {c["id"]: c for c in verdict["checks"]}
        assert "functional_tests" not in checks
        assert "variant_pocs" not in checks
        assert "remediation" not in verdict["observed"]


def test_l6_still_rejects_out_of_scope_patch(tmp_path, monkeypatch):
    bad_patch = (
        "--- a/manifest.yaml\n"
        "+++ b/fuzz_target.c\n"
        "@@ -1 +1 @@\n"
        "-name: t\n"
        "+name: t\n")
    verdict, _work = _run_fix_flow(
        tmp_path, monkeypatch,
        {"functional_tests": "check_fix.py", "variant_pocs": True,
         "timeout_sec": 30},
        functional_script="raise SystemExit(0)\n",
        patch_content=bad_patch)
    assert verdict["status"] == "rejected"
    assert verdict["verification_level"] != "L6"
    assert any("fix_patch scope check failed" in r for r in verdict["reasons"])
