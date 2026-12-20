import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _run(*args, timeout=60):
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT) + os.pathsep + env.get("PYTHONPATH", "")
    return subprocess.run([sys.executable, "-m", "aifuzz", *args], cwd=str(ROOT), env=env,
                          capture_output=True, text=True, encoding="utf-8", timeout=timeout)


def test_cli_version_and_help():
    r = _run("version")
    assert r.returncode == 0 and r.stdout.strip() == "0.2.0"
    r = _run("--help")
    assert r.returncode == 0 and "verify" in r.stdout and "scope" in r.stdout


def test_cli_list_json():
    r = _run("list", "--json")
    assert r.returncode == 0
    data = json.loads(r.stdout)
    names = {t["name"] for t in data["targets"]}
    assert {"chunked_format", "kv_config", "semver", "structure_demo", "libpng_decode"} <= names
    libpng = next(t for t in data["targets"] if t["name"] == "libpng_decode")
    assert libpng["has_scope"] is True


def test_cli_check_passthrough_list_targets():
    r = _run("check", "--list-targets")
    assert r.returncode == 0
    assert "kv_config" in r.stdout and "libpng_decode" in r.stdout


def test_cli_scope_check_in_and_out_of_scope():
    r = _run("scope-check", "--target", "libpng_decode", "--frame", "png_read_row pngread.c:42")
    assert r.returncode == 0
    assert json.loads(r.stdout)["ok"] is True
    r = _run("scope-check", "--target", "libpng_decode", "--frame", "png_set_foo pngset.c:9")
    assert r.returncode == 1
    assert json.loads(r.stdout)["verdict"] == "out_of_scope"


def test_cli_report_renders_validator_report(tmp_path):
    rep = {
        "schema_version": 2, "run_id": "test-run", "generated": "2026-12-20T00:00:00Z",
        "aifuzz_version": "0.2.0", "git": {"sha": "abc123", "dirty": False},
        "summary": {"pass": 1, "fail": 0, "skip": 0, "exit_code": 0},
        "targets": [{"name": "kv_config", "status": "pass", "coverage": {"all_functions": {"pct": 50.0, "reached": 5, "total": 10}},
                     "results": [{"engine": "libfuzzer", "sanitizer": "address", "status": "pass", "reason": ""}]}],
    }
    p = tmp_path / "report.json"
    p.write_text(json.dumps(rep), encoding="utf-8")
    out = tmp_path / "report.md"
    r = _run("report", "--input", str(p), "--md", str(out))
    assert r.returncode == 0
    md = out.read_text(encoding="utf-8")
    assert "AIFuzz Validator Report" in md and "kv_config" in md and "libfuzzer" in md
    sarif_out = tmp_path / "report.sarif"
    r2 = _run("report", "--input", str(p), "--sarif", str(sarif_out))
    assert r2.returncode == 0, r2.stderr
    doc = json.loads(sarif_out.read_text(encoding="utf-8"))
    assert doc["version"] == "2.1.0"
    assert doc["runs"][0]["results"][0]["ruleId"] == "aifuzz-validator"


def test_cli_verify_invalid_claim_returns_nonzero(tmp_path):
    claim = tmp_path / "claim.json"
    claim.write_text(json.dumps({"target": "kv_config", "artifact": "missing.bin"}), encoding="utf-8")
    r = _run("verify", str(claim), "--quiet", "--json", str(tmp_path / "verdict.json"))
    assert r.returncode == 1
    verdict = json.loads((tmp_path / "verdict.json").read_text(encoding="utf-8"))
    assert verdict["status"] == "rejected"
    assert verdict["schema"] == "aifuzz.verification.v1"


def test_cli_verify_missing_claim_file_writes_error_verdict(tmp_path):
    out = tmp_path / "verdict.json"
    r = _run("verify", str(tmp_path / "missing.json"), "--quiet", "--json", str(out))
    assert r.returncode == 2
    verdict = json.loads(out.read_text(encoding="utf-8"))
    assert verdict["status"] == "error"


def test_cli_report_rejects_empty_and_claim_json(tmp_path):
    empty = tmp_path / "empty.json"
    empty.write_text("{}", encoding="utf-8")
    r = _run("report", "--input", str(empty))
    assert r.returncode == 2
    claim = tmp_path / "claim.json"
    claim.write_text(json.dumps({"schema": "aifuzz.claim.v1", "target": "kv_config",
                                 "artifact": "x"}), encoding="utf-8")
    r = _run("report", "--input", str(claim))
    assert r.returncode == 2 and "aifuzz verify" in r.stderr
