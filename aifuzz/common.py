"""Shared helpers for the AIFuzz package."""
from __future__ import annotations

import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def target_roots():
    """Target roots: repo examples + real targets + optional AIFUZZ_TARGETS_DIRS.

    AIFUZZ_TARGETS_DIRS is an os.pathsep-separated list of directories, each
    containing target subdirectories with a manifest.yaml. This lets teams keep
    their own targets in another repository while reusing the AIFuzz harness.
    """
    roots = [ROOT / "harness" / "examples", ROOT / "targets"]
    extra = os.environ.get("AIFUZZ_TARGETS_DIRS", "")
    for p in extra.split(os.pathsep):
        p = p.strip()
        if p:
            roots.append(Path(p))
    return roots


def find_target_dir(name):
    """Resolve a target name safely: plain name only, never a path traversal."""
    if (not isinstance(name, str) or not name.strip() or "/" in name or "\\" in name
            or ".." in name or Path(name).is_absolute() or name in (".", "..")):
        return None
    for root in target_roots():
        d = Path(root) / name
        try:
            if (d / "manifest.yaml").is_file():
                return d
        except OSError:
            continue
    return None


def list_target_dirs():
    out = []
    for root in target_roots():
        if not root.is_dir():
            continue
        for mp in sorted(root.glob("*/manifest.yaml")):
            out.append(mp.parent)
    return out


def now_iso():
    return datetime.now(timezone.utc).isoformat()


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def sha256_file(path, limit=None):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(1 << 20)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def sha256_text(text):
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()


def dump_json(obj, path):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(obj, f, indent=2, default=str)
    os.replace(tmp, path)
    return path


def load_yaml_file(path):
    import yaml
    with open(path, "r", encoding="utf-8") as f:
        return yaml.safe_load(f)
