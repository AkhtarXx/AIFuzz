"""Pass 4 integration smoke tests across the new AIFuzz modules."""
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from aifuzz import rust_adapter as ra  # noqa: E402
from aifuzz import scope as sc  # noqa: E402
from aifuzz import validator as hc  # noqa: E402


def test_rust_manifest_validation_through_validator():
    td = ROOT / "examples" / "rust" / "rust_demo"
    m = hc.load_manifest(td)
    assert hc.validate_manifest(dict(m)) == []
    assert m["build"]["cargo_deps"] == []
    bad = dict(m)
    bad["sanitizers"] = ["python"]
    errs = hc.validate_manifest(bad)
    assert any("rust" in e.lower() or "sanitizer" in e.lower() for e in errs)
    bad2 = dict(m)
    bad2["build"] = {"cflags": [], "ldflags": [], "cargo_deps": ["bad\ndep"]}
    assert any("cargo_deps" in e for e in hc.validate_manifest(bad2))
    assert ra.validate_rust_manifest(m) == []


def test_rust_lint_dispatch_through_validator():
    td = ROOT / "examples" / "rust" / "rust_demo"
    m = hc.load_manifest(td)
    assert hc.lint_target(td, m) == []


def test_l6_demo_target_manifest_scope_and_verify_config():
    td = ROOT / "harness" / "examples" / "l6_demo"
    m = hc.load_manifest(td)
    assert hc.validate_manifest(dict(m)) == []
    assert m["verify"]["variant_pocs"] is True
    assert m["verify"]["variant_count"] == 4
    assert m["verify"]["functional_tests"] == "functional_test.py"
    import yaml
    scope = yaml.safe_load((td / sc.SCOPE_FILE).read_text(encoding="utf-8"))
    assert sc.validate_scope(scope, m) == []
    assert (td / m["verify"]["functional_tests"]).is_file()


def test_cli_help_lists_pass4_commands():
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT) + os.pathsep + env.get("PYTHONPATH", "")
    r = subprocess.run([sys.executable, "-m", "aifuzz", "--help"],
                       cwd=str(ROOT), env=env, capture_output=True, text=True,
                       timeout=60)
    assert r.returncode == 0
    for cmd in ("coordinator", "worker", "enqueue", "jobs", "benchmark", "fix-agent"):
        assert cmd in r.stdout, (cmd, r.stdout)


def test_adaptive_campaign_parser_exposes_scheduler_flags():
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT) + os.pathsep + env.get("PYTHONPATH", "")
    r = subprocess.run([sys.executable, "-m", "aifuzz.campaign", "--help"],
                       cwd=str(ROOT), env=env, capture_output=True, text=True,
                       timeout=60)
    assert r.returncode == 0
    assert "--scheduler" in r.stdout and "--slice-sec" in r.stdout
