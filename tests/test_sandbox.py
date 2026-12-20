import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from aifuzz import sandbox as sb  # noqa: E402


def test_build_wrapped_command_bwrap_exact_and_no_mutation():
    cmd = ["echo", "hello"]
    original = list(cmd)
    got = sb.build_wrapped_command(cmd, workdir="/work", network=False, backend="bwrap")
    assert got == [
        "bwrap",
        "--ro-bind", "/", "/",
        "--dev", "/dev",
        "--proc", "/proc",
        "--tmpfs", "/tmp",
        "--unshare-pid",
        "--die-with-parent",
        "--new-session",
        "--unshare-net",
        "--bind", "/work", "/work",
        "--chdir", "/work",
        "--",
        "echo", "hello",
    ]
    assert cmd == original
    got.append("mutated")
    assert cmd == original


def test_build_wrapped_command_bwrap_network_and_no_workdir():
    got = sb.build_wrapped_command(["true"], network=True, backend="bwrap")
    assert got[0] == "bwrap"
    assert "--unshare-net" not in got
    assert "--bind" not in got and "--chdir" not in got
    assert got[-2:] == ["--", "true"]


def test_build_wrapped_command_unshare_exact():
    cmd = ["python", "-c", "print(1)"]
    original = list(cmd)
    got = sb.build_wrapped_command(cmd, workdir="/work", network=False, backend="unshare")
    assert got == [
        "unshare", "--net", "--fork", "--pid", "--mount-proc", "--",
        "python", "-c", "print(1)",
    ]
    # unshare fallback intentionally ignores workdir (weaker filesystem isolation)
    assert "--bind" not in got and "--chdir" not in got
    assert cmd == original

    got_net = sb.build_wrapped_command(cmd, network=True, backend="unshare")
    assert got_net == [
        "unshare", "--fork", "--pid", "--mount-proc", "--",
        "python", "-c", "print(1)",
    ]


def test_build_wrapped_command_unknown_backend_raises():
    with pytest.raises(ValueError):
        sb.build_wrapped_command(["true"], backend="firejail")


def test_detect_non_linux_unavailable_without_which(monkeypatch):
    monkeypatch.setattr(sb.sys, "platform", "win32")
    called = []

    def fake_which(name):
        called.append(name)
        return "/usr/bin/" + name

    monkeypatch.setattr(sb.shutil, "which", fake_which)
    info = sb.detect()
    assert info["available"] is False
    assert info["backend"] is None
    assert isinstance(info["detail"], str) and info["detail"]
    assert called == []


def test_detect_linux_prefers_bwrap_then_unshare(monkeypatch):
    monkeypatch.setattr(sb.sys, "platform", "linux")
    paths = {"bwrap": "/usr/bin/bwrap", "unshare": "/usr/bin/unshare"}
    seen = []

    def fake_which(name):
        seen.append(name)
        return paths.get(name)

    monkeypatch.setattr(sb.shutil, "which", fake_which)
    info = sb.detect()
    assert info == {"available": True, "backend": "bwrap", "detail": "/usr/bin/bwrap"}
    assert seen == ["bwrap"]

    seen.clear()
    paths.pop("bwrap")
    info = sb.detect()
    assert info["available"] is True
    assert info["backend"] == "unshare"
    assert "/usr/bin/unshare" in info["detail"]
    assert seen == ["bwrap", "unshare"]

    paths.clear()
    info = sb.detect()
    assert info["available"] is False
    assert info["backend"] is None


def test_probe_success_caches_result(monkeypatch):
    monkeypatch.setattr(sb, "_PROBE_CACHE", {})
    calls = []

    def fake_run(cmd, **kwargs):
        calls.append((cmd, kwargs))
        return SimpleNamespace(returncode=0, stdout="1\n", stderr="")

    monkeypatch.setattr(sb.subprocess, "run", fake_run)
    info = sb.probe(backend="bwrap", timeout=5)
    assert info["ok"] is True
    assert info["backend"] == "bwrap"
    assert isinstance(info["detail"], str)
    assert len(calls) == 1
    cmd, kwargs = calls[0]
    assert cmd[0] == "bwrap"
    assert cmd[-3:] == [sys.executable, "-c", "print(1)"]
    assert kwargs["timeout"] == 5
    assert kwargs["capture_output"] is True

    again = sb.probe(backend="bwrap")
    assert again == info
    assert len(calls) == 1  # cached: subprocess.run not called again


def test_probe_failure_returns_stderr_tail(monkeypatch):
    monkeypatch.setattr(sb, "_PROBE_CACHE", {})
    calls = []

    def fake_run(cmd, **kwargs):
        calls.append(cmd)
        return SimpleNamespace(returncode=1, stdout="",
                               stderr="bwrap: setting up uid map: Permission denied\n")

    monkeypatch.setattr(sb.subprocess, "run", fake_run)
    info = sb.probe(backend="bwrap")
    assert info["ok"] is False
    assert info["backend"] == "bwrap"
    assert "Permission denied" in info["detail"]

    sb.probe(backend="bwrap")
    assert len(calls) == 1


def test_probe_handles_missing_wrapper_and_timeout(monkeypatch):
    monkeypatch.setattr(sb, "_PROBE_CACHE", {})

    def missing_run(cmd, **kwargs):
        raise FileNotFoundError("bwrap")

    monkeypatch.setattr(sb.subprocess, "run", missing_run)
    info = sb.probe(backend="bwrap")
    assert info["ok"] is False
    assert info["backend"] == "bwrap"
    assert info["detail"]

    monkeypatch.setattr(sb, "_PROBE_CACHE", {})

    def timeout_run(cmd, **kwargs):
        raise sb.subprocess.TimeoutExpired(cmd, kwargs.get("timeout", 10))

    monkeypatch.setattr(sb.subprocess, "run", timeout_run)
    info = sb.probe(backend="unshare", timeout=2)
    assert info["ok"] is False
    assert info["backend"] == "unshare"
    assert "timed out" in info["detail"]


def test_probe_cache_key_includes_workdir(monkeypatch, tmp_path):
    monkeypatch.setattr(sb, "_PROBE_CACHE", {})
    calls = []

    def fake_run(cmd, **kwargs):
        calls.append(cmd)
        return SimpleNamespace(returncode=0, stdout="1\n", stderr="")

    monkeypatch.setattr(sb.subprocess, "run", fake_run)
    w1 = tmp_path / "w1"
    w2 = tmp_path / "w2"
    w1.mkdir(); w2.mkdir()
    assert sb.probe(backend="bwrap", workdir=str(w1))["ok"] is True
    assert len(calls) == 1
    assert "--bind" in calls[0] and str(w1.resolve()) in calls[0]
    assert sb.probe(backend="bwrap", workdir=str(w2))["ok"] is True
    assert len(calls) == 2
    assert str(w2.resolve()) in calls[1]
    assert sb.probe(backend="bwrap", workdir=str(w1))["ok"] is True
    assert len(calls) == 2  # cached per workdir


def test_probe_default_backend_uses_detect(monkeypatch):
    monkeypatch.setattr(sb, "_PROBE_CACHE", {})
    monkeypatch.setattr(sb, "detect", lambda: {
        "available": True, "backend": "unshare", "detail": "/usr/bin/unshare"})
    seen = []

    def fake_run(cmd, **kwargs):
        seen.append(cmd)
        return SimpleNamespace(returncode=0, stdout="1\n", stderr="")

    monkeypatch.setattr(sb.subprocess, "run", fake_run)
    info = sb.probe()
    assert info["ok"] is True
    assert info["backend"] == "unshare"
    assert seen[0][0] == "unshare"


def test_cmd_sandbox_probe_exit_code(monkeypatch):
    from aifuzz import cli
    monkeypatch.setattr(cli.sandbox_mod, "detect", lambda: {
        "available": False, "backend": None, "detail": "not linux"})
    assert cli.cmd_sandbox(SimpleNamespace(probe=True)) == 1
    assert cli.cmd_sandbox(SimpleNamespace(probe=False)) == 0
    monkeypatch.setattr(cli.sandbox_mod, "detect", lambda: {
        "available": True, "backend": "bwrap", "detail": "/usr/bin/bwrap"})
    monkeypatch.setattr(cli.sandbox_mod, "probe", lambda: {
        "ok": True, "backend": "bwrap", "detail": "ok"})
    assert cli.cmd_sandbox(SimpleNamespace(probe=True)) == 0
    monkeypatch.setattr(cli.sandbox_mod, "probe", lambda: {
        "ok": False, "backend": "bwrap", "detail": "denied"})
    assert cli.cmd_sandbox(SimpleNamespace(probe=True)) == 1


def test_wrap_command_fallback_and_require(monkeypatch):
    monkeypatch.setattr(sb, "probe", lambda *a, **k: {
        "ok": False, "backend": None, "detail": "no sandbox backend"})
    cmd = ["echo", "hi"]
    wrapped, info = sb.wrap_command(cmd, workdir="/w", network=True, require=False)
    assert wrapped == cmd
    assert wrapped is not cmd
    assert info["ok"] is False
    with pytest.raises(RuntimeError, match="no sandbox backend"):
        sb.wrap_command(cmd, require=True)


def test_wrap_command_wraps_when_probe_ok(monkeypatch):
    monkeypatch.setattr(sb, "probe", lambda *a, **k: {
        "ok": True, "backend": "bwrap", "detail": "ok"})
    cmd = ["echo", "hi"]
    wrapped, info = sb.wrap_command(cmd, workdir="/w", network=False, require=True)
    assert info["ok"] is True
    assert wrapped[0] == "bwrap"
    assert "--unshare-net" in wrapped
    assert "--bind" in wrapped and "/w" in wrapped
    assert wrapped[-3:] == ["--", "echo", "hi"]

    monkeypatch.setattr(sb, "probe", lambda *a, **k: {
        "ok": True, "backend": "unshare", "detail": "ok"})
    wrapped, info = sb.wrap_command(cmd, network=True)
    assert info["backend"] == "unshare"
    assert wrapped[:6] == ["unshare", "--fork", "--pid", "--mount-proc", "--", "echo"]
