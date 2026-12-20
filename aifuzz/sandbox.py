"""Optional process sandbox wrapper for untrusted fuzzing/replay commands.

Prefers bubblewrap (``bwrap``) on Linux for a read-only root filesystem, private
``/tmp`` and PID namespace. Falls back to ``unshare`` when bwrap is missing;
the unshare fallback is WEAKER on filesystem isolation (it does not remount the
root read-only or bind-mount a workdir), so callers that need strong filesystem
isolation should require the bwrap backend.

On non-Linux platforms (including win32) the sandbox is reported unavailable
and ``wrap_command`` returns the original command unless ``require=True``.

Limitations: bwrap's ``--ro-bind / /`` still exposes the host filesystem
read-only, including ``$HOME`` and environment variables; it is not a secret
isolation boundary. Use a hardened container/VM for untrusted code or secrets.
"""
from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

_PROBE_CACHE: dict = {}


def detect():
    """Detect a usable Linux sandbox backend without executing anything."""
    if not sys.platform.startswith("linux"):
        return {
            "available": False,
            "backend": None,
            "detail": "process sandboxing requires Linux (platform=%s)" % sys.platform,
        }
    bwrap = shutil.which("bwrap")
    if bwrap:
        return {"available": True, "backend": "bwrap", "detail": bwrap}
    unshare = shutil.which("unshare")
    if unshare:
        return {
            "available": True,
            "backend": "unshare",
            "detail": "%s (weaker filesystem isolation than bwrap)" % unshare,
        }
    return {
        "available": False,
        "backend": None,
        "detail": "neither bwrap nor unshare found in PATH",
    }


def build_wrapped_command(cmd, workdir=None, network=False, backend=None):
    """Build the sandbox wrapper argv for ``cmd`` without mutating ``cmd``.

    Pure command construction (no subprocess execution). ``backend=None`` picks
    the detected backend, defaulting to ``bwrap`` when detection finds none so
    the command can still be probed. For the unshare fallback ``workdir`` is
    not applied because unshare provides no filesystem bind/chdir isolation.
    """
    argv = list(cmd)
    if backend is None:
        backend = detect().get("backend") or "bwrap"
    if backend == "bwrap":
        wrapped = [
            "bwrap",
            "--ro-bind", "/", "/",
            "--dev", "/dev",
            "--proc", "/proc",
            "--tmpfs", "/tmp",
            "--unshare-pid",
            "--die-with-parent",
            "--new-session",
        ]
        if not network:
            wrapped.append("--unshare-net")
        if workdir:
            wd = str(workdir)
            wrapped.extend(["--bind", wd, wd, "--chdir", wd])
        wrapped.append("--")
        wrapped.extend(argv)
        return wrapped
    if backend == "unshare":
        wrapped = ["unshare"]
        if not network:
            wrapped.append("--net")
        wrapped.extend(["--fork", "--pid", "--mount-proc", "--"])
        wrapped.extend(argv)
        return wrapped
    raise ValueError("unknown sandbox backend: %r" % (backend,))


def probe(backend=None, timeout=10, workdir=None):
    """Run a trivial command under the sandbox wrapper and cache the result.

    The cache key includes both backend and resolved workdir, because bwrap
    bind-mounts/chdirs into the workdir and a probe without it can succeed while
    a probe with an unusable workdir fails. Returns
    ``{"ok": bool, "backend": str|None, "detail": str}``.
    """
    resolved = backend or detect().get("backend") or "bwrap"
    wd = None
    if workdir:
        try:
            wd = str(Path(workdir).resolve())
        except (OSError, ValueError):
            wd = str(workdir)
    cache_key = (resolved, wd)
    cached = _PROBE_CACHE.get(cache_key)
    if cached is not None:
        return dict(cached)
    cmd = build_wrapped_command([sys.executable, "-c", "print(1)"],
                                workdir=wd, backend=resolved)
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except FileNotFoundError as e:
        result = {"ok": False, "backend": resolved,
                  "detail": "wrapper not found: %s" % e}
    except subprocess.TimeoutExpired:
        result = {"ok": False, "backend": resolved,
                  "detail": "wrapper timed out after %ss" % timeout}
    except OSError as e:
        result = {"ok": False, "backend": resolved,
                  "detail": "wrapper failed to start: %s" % e}
    else:
        if r.returncode == 0:
            result = {"ok": True, "backend": resolved, "detail": "ok"}
        else:
            tail = ((r.stderr or "") or (r.stdout or "")).strip()[-500:]
            result = {"ok": False, "backend": resolved,
                      "detail": tail or ("wrapper exited with code %s" % r.returncode)}
    _PROBE_CACHE[cache_key] = result
    return dict(result)


def wrap_command(cmd, workdir=None, network=False, require=False):
    """Wrap ``cmd`` with the probed sandbox backend.

    Returns ``(wrapped_cmd, info)``. If the sandbox is unavailable and
    ``require`` is True, raises RuntimeError; otherwise returns the original
    command with the probe ``info`` dict.
    """
    info = probe(workdir=workdir)
    if not info.get("ok"):
        if require:
            raise RuntimeError("process sandbox unavailable: %s"
                               % info.get("detail", "unknown error"))
        return list(cmd), info
    backend = info.get("backend")
    wrapped = build_wrapped_command(cmd, workdir=workdir, network=network,
                                    backend=backend)
    return wrapped, info
