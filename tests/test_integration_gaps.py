"""Integration tests for gap fixes: target-fidelity gate, regression gate, bisection.

Skipped when clang/libFuzzer is unavailable (run in WSL / CI / Colab).
"""
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from aifuzz import bisect as bisect_mod  # noqa: E402
from aifuzz import regression as regression_mod  # noqa: E402
from aifuzz import validator as hc  # noqa: E402

ENGINES = hc.detect_engines()
pytestmark = pytest.mark.skipif(not ENGINES.get("libfuzzer"),
                                reason="clang/libFuzzer toolchain unavailable")


def _write_target(root, name, source, manifest_fuzz="  target_functions: [target_fn]\n"):
    td = Path(root) / name
    td.mkdir(parents=True, exist_ok=True)
    (td / "fuzz_target.c").write_text(source, encoding="utf-8")
    (td / "manifest.yaml").write_text(
        "name: %s\n"
        "description: integration fixture\n"
        "language: c\n"
        "sources: [fuzz_target.c]\n"
        "fuzz:\n"
        "  max_len: 64\n"
        "  timeout_sec: 3\n"
        "%s"
        "engines: [libfuzzer]\n"
        "sanitizers: [address]\n" % (name, manifest_fuzz), encoding="utf-8")
    return td


def _run_check(targets_root, name, workdir):
    report = Path(workdir) / "report.json"
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT) + os.pathsep + env.get("PYTHONPATH", "")
    r = subprocess.run(
        [sys.executable, "-m", "aifuzz", "check", "--targets", str(targets_root),
         "--target", name, "--workdir", str(workdir), "--json", str(report),
         "--smoke-box", "10", "--crash-timeout", "5"],
        cwd=str(ROOT), env=env, capture_output=True, text=True, timeout=300)
    data = None
    if report.is_file():
        import json
        data = json.loads(report.read_text(encoding="utf-8"))
    return r, data


def test_target_function_gate_rejects_vacuous_harness(tmp_path):
    root = tmp_path / "targets"
    _write_target(root, "vacuous", """
    #include <stdint.h>
    #include <stddef.h>
    int LLVMFuzzerTestOneInput(const uint8_t *d, size_t s) { return 0; }
    """)
    _write_target(root, "good", """
    #include <stdint.h>
    #include <stddef.h>
    static int target_fn(void) { return 1; }
    int LLVMFuzzerTestOneInput(const uint8_t *d, size_t s) {
      return target_fn() == 1 ? 0 : 0;
    }
    """)
    r_bad, rep_bad = _run_check(root, "vacuous", tmp_path / "w-bad")
    assert r_bad.returncode == 1, r_bad.stdout[-1000:]
    t_bad = rep_bad["targets"][0]
    assert t_bad["status"] == "fail"
    assert "target_fidelity" in (t_bad.get("reason") or "") or "target_functions" in (t_bad.get("reason") or "")
    assert t_bad["coverage"]["target_functions"]["ok"] is False
    assert "target_fn" in t_bad["coverage"]["target_functions"]["missing"]
    r_good, rep_good = _run_check(root, "good", tmp_path / "w-good")
    assert r_good.returncode == 0, r_good.stdout[-1500:]
    t_good = rep_good["targets"][0]
    assert t_good["status"] == "pass"
    assert t_good["coverage"]["target_functions"]["ok"] is True
    assert t_good["coverage"]["gate"]["ok"] is True


def test_regression_gate_clean_and_crashing(tmp_path):
    clean = regression_mod.regression_check(
        "kv_config", [ROOT / "harness" / "examples" / "kv_config" / "seeds"],
        workdir=str(tmp_path / "reg-clean"))
    assert clean["ok"] is True and clean["unique_crashes"] == 0
    assert clean["clean"] >= 2
    crash = tmp_path / "crash_input"
    crash.write_text("repeat=1000\n", encoding="utf-8")
    bad = regression_mod.regression_check("kv_config", [crash], workdir=str(tmp_path / "reg-bad"))
    assert bad["ok"] is False and bad["unique_crashes"] == 1
    assert bad["crashes"][0]["class"] == "asan-heap-buffer-overflow"
    assert bad["crashes"][0]["dedup_key"]
    text = regression_mod.render_regression_text(bad)
    assert "FAIL (regressions found)" in text


def _git(repo, *args):
    return subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True,
                          check=True, timeout=60)


def test_bisect_finds_first_bad_commit(tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q")
    _git(repo, "config", "user.name", "Test")
    _git(repo, "config", "user.email", "test@example.com")
    tdir = repo / "targets" / "regress"
    tdir.mkdir(parents=True)
    (tdir / "manifest.yaml").write_text(
        "name: regress\ndescription: bisect fixture\nlanguage: c\nsources: [fuzz_target.c]\n"
        "fuzz:\n  max_len: 64\n  timeout_sec: 3\nengines: [libfuzzer]\nsanitizers: [address]\n",
        encoding="utf-8")
    clean = ("#include <stdint.h>\n#include <stddef.h>\n"
             "int LLVMFuzzerTestOneInput(const uint8_t *d, size_t s) { return 0; }\n")
    buggy = ("#include <stdint.h>\n#include <stddef.h>\n#include <stdlib.h>\n"
             "int LLVMFuzzerTestOneInput(const uint8_t *d, size_t s) {\n"
             "  if (s >= 1 && d[0] == 'B') {\n"
             "    char *p = (char *)malloc(8);\n"
             "    if (!p) return 0;\n"
             "    *(volatile char *)(p + 24) = 1;\n"
             "    free(p);\n"
             "  }\n"
             "  return 0;\n"
             "}\n")
    (tdir / "fuzz_target.c").write_text(clean, encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "clean harness")
    c1 = _git(repo, "rev-parse", "HEAD").stdout.strip()
    (tdir / "fuzz_target.c").write_text(buggy, encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "introduce planted overflow")
    c2 = _git(repo, "rev-parse", "HEAD").stdout.strip()
    (repo / "README.md").write_text("docs\n", encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "docs")
    c3 = _git(repo, "rev-parse", "HEAD").stdout.strip()
    artifact = tmp_path / "artifact"
    artifact.write_bytes(b"B")
    monkeypatch.setenv("AIFUZZ_TARGETS_DIRS", str(repo / "targets"))
    rep = bisect_mod.bisect_target("regress", artifact, good=c1, bad=c3,
                                   repo=repo, workdir=tmp_path / "bisect")
    assert rep["ok"] is True, rep.get("error") or rep.get("log")
    assert rep["first_bad"] == c2
    assert rep["good_check"]["clean"] is True and rep["bad_check"]["reproduces"] is True
    text = bisect_mod.render_bisect_text(rep)
    assert "FIRST BAD COMMIT" in text and c2 in text
