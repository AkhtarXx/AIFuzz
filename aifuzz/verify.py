"""Independent verification of agent/human bug and coverage claims.

A claim is data (JSON). The verifier never trusts the claimant's commands,
binary, summary, or requested verification policy: it rebuilds the target from
source, replays the artifact in a fresh process N times, classifies every run,
checks claim descriptors against observed evidence, minimizes the reproducer,
cross-checks on an independent engine build, scope-checks the fault site, and
dedupes against known bugs.

Verdict statuses: verified | rejected | out_of_scope | duplicate | error
Verification levels (ladder):
  L1 reproduced      deterministic replay + artifact integrity + descriptor match
  L2 minimized       L1 + minimized artifact reproduces the same class/stack hash
  L3 cross_verified  L2 + independent AFL++ build reproduces the SAME class
  L4 triaged         L3 + in-scope + duplicate check + severity/root-cause hint
  L5 fix_verified    fix claim: patch applies/builds, artifact + seeds clean on patched build
  L6 fix_remediated  L5 + manifest `verify` section: functional tests and/or variant PoC
                     differential proof (variant inputs crash original, clean on patched)
Policy: callers may request MORE replays but never weaken the gate. `verified`
requires at least L2 (minimized) + in-scope + not a duplicate; L3/L4 require a
same-class cross-engine reproduction.
"""
from __future__ import annotations

import hashlib
import json
import math
import os
import platform
import re
import shutil
import sys
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path

from . import __version__
from . import dedup as dedup_mod
from . import scope as scope_mod
from . import validator as hc
from .common import ROOT, dump_json, find_target_dir, now_iso, sha256_file

CLAIM_SCHEMA = "aifuzz.claim.v1"
VERDICT_SCHEMA = "aifuzz.verification.v1"

CLAIM_KEYS = {
    "schema", "claim_id", "type", "target", "claimed_by", "created_at",
    "artifact", "artifact_sha256", "claimed_class", "claimed_stack_hash",
    "claimed_frames", "sanitizer", "notes", "metadata", "fix_patch",
    # coverage claim fields
    "baseline_corpus", "candidate_corpus", "claimed_reached", "claimed_pct",
    "claimed_delta", "claimed_functions",
}
CLAIM_TYPES = {"crash", "coverage", "fix"}
CLAIM_SANITIZERS = {"address", "undefined", "python"}
CRASH_LIKE_PREFIX = "asan-"


def is_crash_like(cls):
    """True when a crash class is evidence-bearing (not OOM/timeout/unknown)."""
    return bool(isinstance(cls, str) and (
        cls.startswith(CRASH_LIKE_PREFIX)
        or cls in ("ubsan", "signal", "python-exception")))
FIXED_STATUSES = {"fixed", "resolved", "closed", "done"}
MIN_REPLAYS = 3
_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
LEVEL_NAMES = {"L0": "unverified", "L1": "reproduced", "L2": "minimized",
               "L3": "cross_verified", "L4": "triaged", "L5": "fix_verified",
               "L6": "fix_remediated"}
LEVEL_ORDER = ("L0", "L1", "L2", "L3", "L4", "L5", "L6")
VARIANT_CANDIDATE_CAP = 64
VARIANT_REPLAY_RUNS = 3


class RegistryError(RuntimeError):
    pass


@dataclass
class VerifyOptions:
    workdir: str | None = None
    replays: int = 5
    # These fields are accepted for API compatibility but the verification
    # policy always minimizes and cross-checks when the toolchain is available.
    minimize: bool = True
    cross_check: bool = True
    timeout_sec: int | None = None
    registry: str | None = None
    min_crash_size: int = 1
    extra: dict = field(default_factory=dict)


def validate_claim(claim):
    errors = []
    if not isinstance(claim, dict):
        return ["claim root must be a mapping"]
    unknown = sorted(set(claim) - CLAIM_KEYS)
    if unknown:
        errors.append("unknown claim key(s): %s" % ", ".join(map(str, unknown)))
    if "schema" in claim and claim["schema"] != CLAIM_SCHEMA:
        errors.append("claim.schema must be %s" % CLAIM_SCHEMA)
    ctype = claim.get("type", "crash")
    if ctype not in CLAIM_TYPES:
        errors.append("claim.type must be one of: %s" % ", ".join(sorted(CLAIM_TYPES)))
    target = claim.get("target")
    if not isinstance(target, str) or not target.strip():
        errors.append("claim.target must be a non-empty string")
    elif "/" in target or "\\" in target or ".." in target:
        errors.append("claim.target must be a plain target name (no path separators or ..)")
    for k in ("claim_id", "claimed_by", "created_at", "notes"):
        if k in claim and not isinstance(claim[k], str):
            errors.append("claim.%s must be a string" % k)
    if "metadata" in claim and not isinstance(claim["metadata"], dict):
        errors.append("claim.metadata must be a mapping")
    if ctype in ("crash", "fix"):
        if not isinstance(claim.get("artifact"), str) or not claim.get("artifact", "").strip():
            errors.append("%s claim requires artifact (path string)" % ctype)
        if ctype == "fix" and (not isinstance(claim.get("fix_patch"), str)
                               or not claim.get("fix_patch", "").strip()):
            errors.append("fix claim requires fix_patch (path to a unified diff)")
        if "sanitizer" in claim and claim["sanitizer"] not in CLAIM_SANITIZERS:
            errors.append("claim.sanitizer must be one of: %s" % ", ".join(sorted(CLAIM_SANITIZERS)))
        for k in ("claimed_class", "claimed_stack_hash"):
            if k in claim and (not isinstance(claim[k], str) or not claim[k].strip()):
                errors.append("claim.%s must be a non-empty string" % k)
        if "artifact_sha256" in claim and (
                not isinstance(claim["artifact_sha256"], str)
                or not _SHA256_RE.match(claim["artifact_sha256"])):
            errors.append("claim.artifact_sha256 must be 64 hex characters")
        if "claimed_frames" in claim:
            cf = claim["claimed_frames"]
            if (not isinstance(cf, list) or not cf
                    or not all(isinstance(x, str) and x.strip() for x in cf)):
                errors.append("claim.claimed_frames must be a non-empty list of non-empty strings")
    elif ctype == "coverage":
        for k in ("baseline_corpus", "candidate_corpus"):
            if not isinstance(claim.get(k), str) or not claim.get(k, "").strip():
                errors.append("coverage claim requires %s (directory path)" % k)
        if "claimed_reached" in claim and (
                isinstance(claim["claimed_reached"], bool)
                or not isinstance(claim["claimed_reached"], int)
                or claim["claimed_reached"] < 0):
            errors.append("claim.claimed_reached must be a non-negative integer")
        if "claimed_delta" in claim and (
                isinstance(claim["claimed_delta"], bool)
                or not isinstance(claim["claimed_delta"], int)):
            errors.append("claim.claimed_delta must be an integer")
        if "claimed_pct" in claim:
            v = claim["claimed_pct"]
            if (isinstance(v, bool) or not isinstance(v, (int, float))
                    or not math.isfinite(float(v)) or not 0.0 <= float(v) <= 100.0):
                errors.append("claim.claimed_pct must be a finite number in [0, 100]")
        if "claimed_functions" in claim:
            cf = claim["claimed_functions"]
            if (not isinstance(cf, list) or not cf
                    or not all(isinstance(x, str) and x.strip() for x in cf)):
                errors.append("claim.claimed_functions must be a non-empty list of non-empty strings")
        if not any(k in claim for k in ("claimed_reached", "claimed_pct", "claimed_delta",
                                        "claimed_functions")):
            errors.append("coverage claim requires at least one quantitative descriptor "
                          "(claimed_reached, claimed_pct, claimed_delta or claimed_functions)")
    return errors


def _norm_class(value):
    s = str(value or "").strip().lower()
    s = s.replace("addresssanitizer", "").replace("error:", "")
    s = re.sub(r"[\s:_]+", "-", s).strip("-")
    if s.startswith("asan-"):
        s = s[len("asan-"):]
    if s.startswith("ubsan-"):
        s = "ubsan"
    return s


def _frame_function(frame):
    return scope_mod.parse_frame(frame).get("function")


def _basename(path):
    return (path or "").replace("\\", "/").rsplit("/", 1)[-1]


def _claim_matches(claim, observed, frames):
    reasons = []
    checks = []
    if claim.get("claimed_class"):
        want = _norm_class(claim["claimed_class"])
        got = _norm_class(observed["class"])
        ok = want == got
        checks.append({"id": "claim_class", "ok": ok,
                       "detail": "claimed %r vs observed %r" % (claim["claimed_class"], observed["class"])})
        if not ok:
            reasons.append("claimed class %r does not match observed class %r"
                           % (claim["claimed_class"], observed["class"]))
    if claim.get("claimed_stack_hash"):
        ok = str(claim["claimed_stack_hash"]) == str(observed["stack_hash"])
        checks.append({"id": "claim_stack_hash", "ok": ok,
                       "detail": "claimed %s vs observed %s"
                       % (claim["claimed_stack_hash"], observed["stack_hash"])})
        if not ok:
            reasons.append("claimed stack hash %s does not match observed %s"
                           % (claim["claimed_stack_hash"], observed["stack_hash"]))
    if claim.get("claimed_frames"):
        def source_frames(frames):
            out = []
            for f in frames or []:
                p = scope_mod.parse_frame(f)
                if scope_mod._is_runtime_frame(p):
                    continue
                out.append((str(f).strip(), p))
            return out
        claimed = source_frames(claim["claimed_frames"])
        obs = source_frames(observed.get("frames") or [])
        ok = bool(claimed) and len(claimed) <= len(obs)
        detail = "claimed %d source frame(s) vs observed %d" % (len(claimed), len(obs))
        if ok:
            for i, (cf, cp) in enumerate(claimed):
                of, op = obs[i]
                if cp.get("function") and op.get("function"):
                    if cp["function"] != op["function"]:
                        ok = False
                        detail = "frame %d function %r != observed %r" % (i, cp["function"], op["function"])
                        break
                    if cp.get("file") and op.get("file") and _basename(cp["file"]) != _basename(op["file"]):
                        ok = False
                        detail = "frame %d file %r != observed %r" % (i, cp["file"], op["file"])
                        break
                    if cp.get("line") and op.get("line") and cp["line"] != op["line"]:
                        ok = False
                        detail = "frame %d line %r != observed %r" % (i, cp["line"], op["line"])
                        break
                elif cf != of:
                    ok = False
                    detail = "frame %d %r != observed %r" % (i, cf, of)
                    break
        checks.append({"id": "claim_frames", "ok": ok, "detail": detail})
        if not ok:
            reasons.append("claimed frames do not match observed frames: %s" % detail)
    return checks, reasons


def _crash_evidence(rc, out, cls):
    """Strict crash evidence: nonzero exit + structured sanitizer/fuzzer output."""
    if rc == 0:
        return False
    if cls.startswith(CRASH_LIKE_PREFIX):
        m = re.search(r"ERROR: AddressSanitizer:\s*([A-Za-z0-9_-]+)", out)
        if not m:
            return False
        kind = m.group(1).lower()
        if any(k in kind for k in ("out-of-memory", "allocator", "allocation-size")):
            return False
        return "SUMMARY: AddressSanitizer:" in out
    if cls == "ubsan":
        return ("runtime error:" in out
                and "SUMMARY: UndefinedBehaviorSanitizer" in out)
    if cls == "signal":
        return "ERROR: libFuzzer: deadly signal" in out
    if cls == "python-exception":
        return ("Uncaught Python exception:" in out
                or "ERROR: libFuzzer: fuzz target exited" in out)
    return False


def _replay(binary, artifact, timeout_sec, env, fuzz=None):
    cmd = [str(binary)]
    if fuzz is not None:
        cmd += ["-timeout=%d" % timeout_sec,
                "-rss_limit_mb=%d" % fuzz["rss_limit_mb"],
                "-malloc_limit_mb=%d" % fuzz["malloc_limit_mb"]]
    else:
        cmd += ["-timeout=%d" % timeout_sec]
    cmd.append(str(artifact))
    mode = os.environ.get("AIFUZZ_SANDBOX", "").strip().lower()
    if mode in ("1", "true", "yes", "require"):
        from . import sandbox as sandbox_mod
        cmd, _sb = sandbox_mod.wrap_command(cmd, network=False, require=(mode == "require"))
    r = hc.run_gate(cmd, timeout=timeout_sec + 60, env=env)
    out = r.stdout + r.stderr
    cls, frames = hc.classify_crash_output(out)
    crash_like = is_crash_like(cls)
    crashed = bool(crash_like and _crash_evidence(r.returncode, out, cls))
    stack_hash = hc.stack_hash(cls, frames) if crash_like else None
    return {"rc": r.returncode, "class": cls, "frames": frames,
            "stack_hash": stack_hash, "crashed": crashed, "crash_like": crash_like,
            "tail": out[-1500:]}


def minimize_artifact_bytes(data, predicate, max_attempts=150):
    """Bounded delta-debugging byte minimizer.

    Greedily removes chunks (sizes n/2, n/4, ..., 1) while predicate(candidate)
    stays true. Deterministic, fast for crash artifacts, and bounded by
    max_attempts. Returns (best_bytes, attempts, reduced).
    """
    best = bytes(data)
    if not best or not predicate(best):
        return best, 0, False
    attempts = 0
    chunk = max(1, len(best) // 2)
    while chunk >= 1 and attempts < max_attempts:
        i = 0
        changed = False
        while i < len(best) and attempts < max_attempts:
            cand = best[:i] + best[i + chunk:]
            if not cand:
                i += chunk
                continue
            attempts += 1
            if predicate(cand):
                best = cand
                changed = True
            else:
                i += chunk
        if not changed:
            chunk //= 2
    return best, attempts, len(best) < len(data)


def _severity(observed):
    cls = _norm_class(observed.get("class"))
    tail = observed.get("replays_tail") or ""
    if cls in ("ubsan",):
        return {"severity": "medium", "rationale": "undefined behavior (UBSan); severity depends on the UB kind"}
    if cls in ("signal",):
        return {"severity": "medium", "rationale": "fatal signal without sanitizer classification"}
    if cls in ("python-exception",):
        return {"severity": "medium", "rationale": "uncaught Python exception / semantic oracle failure"}
    high_classes = ("heap-buffer-overflow", "stack-buffer-overflow", "global-buffer-overflow",
                    "use-after-free", "double-free", "stack-use-after-return",
                    "stack-use-after-scope", "container-overflow", "dynamic-stack-buffer-overflow",
                    "alloc-dealloc-mismatch", "negative-size-param", "memcpy-param-overlap")
    if cls in high_classes:
        if "WRITE of size" in tail or "WRITE" in tail:
            return {"severity": "high", "rationale": "memory write corruption (%s)" % cls}
        if "READ of size" in tail:
            return {"severity": "medium", "rationale": "out-of-bounds read (%s)" % cls}
        return {"severity": "high", "rationale": "memory safety violation (%s)" % cls}
    if cls in ("stack-overflow",):
        return {"severity": "medium", "rationale": "stack exhaustion / crash (DoS class)"}
    return {"severity": "medium", "rationale": "sanitizer-detected crash (%s)" % cls}


def _iter_registry(path):
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8-sig"))
    except Exception as e:  # noqa: BLE001
        raise RegistryError("known-bug registry is not valid JSON: %s" % e)
    if isinstance(data, dict):
        items = data.get("bugs", data)
        if isinstance(items, dict):
            items = [{"stack_hash": k, **({"id": v} if isinstance(v, str) else v)}
                     for k, v in items.items()]
    else:
        items = data
    if not isinstance(items, list):
        raise RegistryError("known-bug registry must be a list or object")
    out = []
    for i, b in enumerate(items):
        if (not isinstance(b, dict)
                or not (isinstance(b.get("stack_hash"), str) and b["stack_hash"]
                        or isinstance(b.get("dedup_key"), str) and b["dedup_key"])):
            raise RegistryError("malformed known-bug registry entry at index %d" % i)
        out.append(b)
    return out


def _hash_match(known, stack_hash):
    if not known or not stack_hash:
        return False
    if known == stack_hash:
        return True
    return len(known) >= 12 and stack_hash.startswith(known)


def _find_known_bug(claim, stack_hash, scope, registry, dedup_key=None):
    """Return the first matching known-bug entry (including status), or None.

    Matches on exact dedup_key (richer: class + top-8 source frames + fault
    location) or on stack_hash (exact, or prefix >= 12 chars). Malformed registry
    files fail closed by raising RegistryError.
    """
    items = list(scope.get("known_bugs", []) or [])
    if registry:
        if not Path(registry).is_file():
            raise RegistryError("known-bug registry file not found: %s" % registry)
        items = list(items) + _iter_registry(registry)
    scope_items = scope.get("known_bugs", []) or []
    for b in items:
        if not isinstance(b, dict):
            continue
        kd = str(b.get("dedup_key", "") or "")
        kh = str(b.get("stack_hash", "") or "")
        matched = bool(dedup_key and kd and kd == dedup_key) or _hash_match(kh, stack_hash)
        if matched:
            return {"id": b.get("id", "known"), "stack_hash": kh,
                    "dedup_key": kd or None,
                    "matched_on": "dedup_key" if (dedup_key and kd and kd == dedup_key) else "stack_hash",
                    "source": "scope.known_bugs" if b in scope_items else registry,
                    "status": b.get("status")}
    return None


def _read_source_line(target_dir, frame):
    parsed = scope_mod.parse_frame(frame)
    f = parsed.get("file")
    line = parsed.get("line")
    if not f or not line:
        return None
    candidates = [Path(target_dir) / f, Path(target_dir) / Path(f).name]
    if f.startswith("/"):
        candidates.append(Path(f))
    for c in candidates:
        try:
            if c.is_file():
                lines = c.read_text(encoding="utf-8", errors="replace").splitlines()
                if 1 <= line <= len(lines):
                    return {"file": str(c), "line": line, "text": lines[line - 1].strip()[:300]}
        except OSError:
            continue
    return None


def _base_verdict(claim, claim_path, claim_sha):
    claim_data = claim if isinstance(claim, dict) else {}
    out = {
        "schema": VERDICT_SCHEMA,
        "aifuzz_version": __version__,
        "verdict_id": uuid.uuid4().hex,
        "generated": now_iso(),
        "claim": {"path": str(claim_path) if claim_path else None,
                  "sha256": claim_sha, "data": claim_data},
        "status": "error",
        "verified": False,
        "verification_level": "L0",
        "level_name": "unverified",
        "summary": "",
        "checks": [],
        "observed": {},
        "provenance": {},
        "reasons": [],
        "next_actions": [],
    }
    if not isinstance(claim, dict):
        out["claim"]["invalid_root_type"] = type(claim).__name__
    return out


def _finish(verdict, status, level, summary, reasons=None):
    verdict["status"] = status
    verdict["verified"] = status == "verified"
    verdict["verification_level"] = level
    verdict["level_name"] = LEVEL_NAMES.get(level, "unverified")
    verdict["summary"] = summary
    if reasons:
        verdict["reasons"].extend(reasons)
    return verdict


def _target_hashes(target_dir, manifest):
    td = Path(target_dir)
    out = {"manifest_sha256": sha256_file(td / "manifest.yaml"), "sources": {}}
    sp = td / scope_mod.SCOPE_FILE
    if sp.is_file():
        out["scope_sha256"] = sha256_file(sp)
    for src in manifest.get("sources", []):
        p = td / src
        if p.is_file():
            out["sources"][src] = sha256_file(p)
    return out


def _provenance(engines, workdir, binary_hashes, extra=None):
    tools = {"python": platform.python_version()}
    if engines.get("libfuzzer"):
        tools["clang"] = engines["libfuzzer"].get("detail")
    if engines.get("aflplusplus"):
        tools["aflplusplus"] = engines["aflplusplus"].get("detail")
    if engines.get("honggfuzz"):
        tools["honggfuzz"] = engines["honggfuzz"].get("detail")
    out = {
        "verifier": "aifuzz.verify",
        "aifuzz_version": __version__,
        "generated": now_iso(),
        "host": {"platform": platform.platform(), "machine": platform.machine()},
        "tools": tools,
        "git": hc.git_info(),
        "workdir": str(workdir),
        "binary_sha256": binary_hashes,
    }
    if extra:
        out.update(extra)
    return out


def _verify_crash(claim, base_dir, opts, verdict, claim_path, claim_sha):
    target_name = claim["target"]
    target_dir = find_target_dir(target_name)
    if target_dir is None:
        verdict["reasons"].append("target not found: %s" % target_name)
        verdict["next_actions"].append("check target name with `aifuzz list`")
        return _finish(verdict, "error", "L0", "verification error: target not found")
    try:
        manifest = hc.load_manifest(target_dir)
    except hc.ManifestError as e:
        verdict["reasons"].append("manifest error: %s" % e)
        return _finish(verdict, "error", "L0", "verification error: invalid manifest")
    hc.load_env_file()
    fuzz = manifest["fuzz"]
    timeout_sec = opts.timeout_sec or fuzz["timeout_sec"]
    checks = verdict["checks"]

    # 1) artifact integrity (cheap, no toolchain required) ------------------
    art_raw = Path(claim["artifact"])
    artifact = art_raw.resolve() if art_raw.is_absolute() else (Path(base_dir).resolve() / art_raw).resolve()
    max_size = max(int(fuzz["max_len"]) * 8, 1 << 20)
    if not artifact.is_file():
        checks.append({"id": "artifact_exists", "ok": False, "detail": str(artifact)})
        verdict["reasons"].append("artifact not found: %s" % artifact)
        return _finish(verdict, "rejected", "L0", "rejected: artifact missing")
    size = artifact.stat().st_size
    art_sha = sha256_file(artifact)
    checks.append({"id": "artifact_exists", "ok": True, "detail": "%s (%d bytes)" % (artifact, size)})
    if size < opts.min_crash_size or size > max_size:
        checks.append({"id": "artifact_size", "ok": False,
                       "detail": "size %d outside [%d, %d]" % (size, opts.min_crash_size, max_size)})
        verdict["reasons"].append("artifact size %d outside allowed range" % size)
        return _finish(verdict, "rejected", "L0", "rejected: artifact size out of range")
    checks.append({"id": "artifact_size", "ok": True, "detail": "%d bytes" % size})
    if claim.get("artifact_sha256"):
        ok = str(claim["artifact_sha256"]).lower() == art_sha
        checks.append({"id": "artifact_sha256", "ok": ok,
                       "detail": "claimed %s vs observed %s" % (claim["artifact_sha256"], art_sha)})
        if not ok:
            verdict["reasons"].append("artifact sha256 mismatch (claim %s != actual %s)"
                                      % (claim["artifact_sha256"], art_sha))
            return _finish(verdict, "rejected", "L0", "rejected: artifact hash mismatch")

    default_san = "python" if manifest.get("language") == "python" else "address"
    sanitizer = claim.get("sanitizer") or default_san
    if sanitizer not in (manifest.get("sanitizers") or []):
        verdict["reasons"].append("manifest does not declare sanitizer %r" % sanitizer)
        return _finish(verdict, "rejected", "L0", "rejected: sanitizer not declared by target")
    engines = hc.detect_engines()
    if not engines.get("libfuzzer"):
        verdict["reasons"].append("libFuzzer/clang toolchain unavailable")
        return _finish(verdict, "error", "L0", "verification error: libFuzzer toolchain unavailable")
    work = Path(opts.workdir) if opts.workdir else (Path.home() / ".aifuzz" / "verify")
    work = work / ("%s-%s" % (manifest["name"], verdict["verdict_id"][:8]))
    hc.fresh_dir(work)
    src_before = _target_hashes(target_dir, manifest)

    # 2) clean build + deterministic replay --------------------------------
    binary, err = hc.build_target(target_dir, manifest, "libfuzzer", sanitizer,
                                  work / "build-libfuzzer", engines)
    if binary is None:
        verdict["reasons"].append("verifier build failed: %s" % (err or "")[-800:])
        return _finish(verdict, "error", "L0", "verification error: build failed")
    env = hc.sanitizer_env(sanitizer, fuzz)
    replays = max(MIN_REPLAYS, int(opts.replays))
    if int(opts.replays) < MIN_REPLAYS:
        checks.append({"id": "replay_policy", "ok": True,
                       "detail": "requested %d replays clamped to policy minimum %d"
                                 % (int(opts.replays), MIN_REPLAYS)})
    runs = [_replay(binary, artifact, timeout_sec, env, fuzz) for _ in range(replays)]
    crashed = [r for r in runs if r["crashed"]]
    classes = {r["class"] for r in crashed}
    hashes = {r["stack_hash"] for r in crashed}
    deterministic = (len(crashed) == replays and len(classes) == 1 and len(hashes) == 1)
    observed = {
        "class": runs[0]["class"] if crashed else (runs[0]["class"] if runs else "unknown"),
        "frames": runs[0]["frames"] if crashed else [],
        "stack_hash": runs[0]["stack_hash"] if crashed else None,
        "deterministic": deterministic,
        "replays_requested": replays,
        "replays_crashed": len(crashed),
        "replay_runs": [{"rc": r["rc"], "class": r["class"], "stack_hash": r["stack_hash"],
                         "crashed": r["crashed"]} for r in runs],
        "replays_tail": runs[0]["tail"] if runs else "",
        "sanitizer": sanitizer,
        "oracle": ("sanitizer" if str(runs[0]["class"]).startswith(CRASH_LIKE_PREFIX)
                   else runs[0]["class"] if runs[0]["class"] in ("ubsan", "python-exception")
                   else "signal"),
    }
    observed["crash_state"] = dedup_mod.crash_state(observed["class"], observed["frames"])
    observed["dedup_key"] = dedup_mod.dedup_key(observed["class"], observed["frames"])
    verdict["observed"] = observed
    checks.append({"id": "replay_deterministic", "ok": deterministic,
                   "detail": "%d/%d crash-like, classes=%s, hashes=%s"
                   % (len(crashed), replays, sorted(classes), sorted(hashes))})
    if not deterministic:
        if crashed and any(r["crash_like"] for r in crashed) and len(crashed) < replays:
            reason = "non-deterministic crash: %d/%d replays crashed" % (len(crashed), replays)
        elif not crashed and runs:
            reason = "artifact does not reproduce a crash (class=%s, rc=%s)" % (
                runs[0]["class"], runs[0]["rc"])
        else:
            reason = "non-deterministic crash: varying class/stack hash across replays"
        verdict["reasons"].append(reason)
        verdict["next_actions"].append("re-run the artifact with the validator build; if it is a timeout/OOM/leak it is not an accepted crash")
        return _finish(verdict, "rejected", "L0", "rejected: " + reason)

    # 3) claim descriptors vs observed -------------------------------------
    match_checks, match_reasons = _claim_matches(claim, observed, observed["frames"])
    checks.extend(match_checks)
    if match_reasons:
        verdict["reasons"].extend(match_reasons)
        return _finish(verdict, "rejected", "L0", "rejected: claim does not match observed crash")
    checks.append({"id": "claim_match", "ok": True,
                   "detail": "all provided claim descriptors match observed evidence"})
    level = "L1"

    # 4) minimize (policy: always attempted; required for verified/L2) -----
    # Bounded delta debugging with a same-class/same-hash predicate. (libFuzzer's
    # -minimize_crash has a 600s internal budget and can stall verification.)
    verified_artifact = artifact
    verified_sha = art_sha
    verified_size = size
    observed["minimized"] = {"attempted": True, "ok": False}
    min_candidate = work / "min_candidate"
    min_path = work / "minimized"

    def _still_same_crash(cand_bytes):
        try:
            min_candidate.write_bytes(cand_bytes)
        except OSError:
            return False
        rr = _replay(binary, min_candidate, timeout_sec, env, fuzz)
        return bool(rr["crashed"] and rr["class"] == observed["class"]
                    and rr["stack_hash"] == observed["stack_hash"])

    min_data, min_attempts, min_reduced = minimize_artifact_bytes(
        artifact.read_bytes(), _still_same_crash, max_attempts=150)
    min_path.write_bytes(min_data)
    min_ok = False
    min_detail = "minimized artifact did not reproduce the same class/hash deterministically"
    m_runs = [_replay(binary, min_path, timeout_sec, env, fuzz) for _ in range(min(3, replays))]
    m_det = (all(x["crashed"] for x in m_runs)
             and len({x["class"] for x in m_runs}) == 1
             and len({x["stack_hash"] for x in m_runs}) == 1)
    if m_det and m_runs[0]["class"] == observed["class"] and m_runs[0]["stack_hash"] == observed["stack_hash"]:
        min_ok = True
        msha = sha256_file(min_path)
        msize = min_path.stat().st_size
        if min_reduced:
            verified_artifact = min_path
            verified_sha = msha
            verified_size = msize
        min_detail = ("delta-debugged %d -> %d bytes in %d attempts, reproduces same class/hash"
                      % (size, msize, min_attempts) if min_reduced else
                      "no byte removal preserved the crash; original %d bytes reproduces same class/hash"
                      % size)
    observed["minimized"] = {"attempted": True, "ok": min_ok, "detail": min_detail,
                             "attempts": min_attempts, "reduced": min_reduced,
                             "path": str(verified_artifact), "sha256": verified_sha,
                             "size": verified_size, "original_size": size}
    checks.append({"id": "minimize", "ok": min_ok, "detail": min_detail})
    if min_ok:
        level = "L2"

    # 5) scope check --------------------------------------------------------
    try:
        scope = scope_mod.load_scope(target_dir, manifest)
    except scope_mod.ScopeError as e:
        verdict["reasons"].append("scope error: %s" % e)
        return _finish(verdict, "error", level, "verification error: invalid scope.yaml")
    scope_res = scope_mod.check_frames_scope(observed["frames"], scope, manifest)
    observed["scope"] = scope_res
    checks.append({"id": "scope_in_scope", "ok": scope_res["ok"],
                   "detail": scope_res["reason"]})
    top = scope_res.get("top_frame") or {}
    observed["root_cause"] = {
        "function": top.get("function"), "file": top.get("file"), "line": top.get("line"),
        "reason": scope_res.get("reason"),
        "source_line": _read_source_line(target_dir, observed["frames"][0]) if observed["frames"] else None,
    }
    observed["severity_guess"] = _severity(observed)

    # 6) duplicate / known-bug check ---------------------------------------
    try:
        match = _find_known_bug(claim, observed["stack_hash"], scope, opts.registry,
                                dedup_key=observed.get("dedup_key"))
    except RegistryError as e:
        verdict["reasons"].append(str(e))
        return _finish(verdict, "error", level, "verification error: invalid known-bug registry")
    dup = None
    regression_of = None
    if match is not None:
        if str(match.get("status") or "").lower() in FIXED_STATUSES:
            regression_of = match
        else:
            dup = match
    observed["duplicate_of"] = dup
    observed["regression_of"] = regression_of
    checks.append({"id": "not_duplicate", "ok": dup is None,
                   "detail": ("known bug %s" % dup) if dup
                   else ("regression of fixed bug %s" % regression_of) if regression_of
                   else "no matching known bug"})

    # 7) independent cross-engine check ------------------------------------
    cross = {"attempted": False, "ok": None, "detail": "AFL++ toolchain unavailable"}
    if manifest.get("language") in ("python", "rust"):
        cross["detail"] = ("AFL++ cross-check not supported for %s targets (%s)"
                           % (manifest.get("language"),
                              "Atheris" if manifest.get("language") == "python"
                              else "cargo-fuzz/libFuzzer"))
    elif dup is not None or not scope_res["ok"]:
        cross["detail"] = "skipped: already decided (%s)" % (
            "duplicate" if dup is not None else "out_of_scope")
    elif engines.get("aflplusplus"):
        afl_bin, afl_err = hc.build_target(target_dir, manifest, "aflplusplus", sanitizer,
                                           work / "build-afl", engines)
        if afl_bin is None:
            cross = {"attempted": True, "ok": False, "engine": "aflplusplus",
                     "detail": "AFL++ build failed: %s" % (afl_err or "")[-400:]}
        else:
            afl_env = {**hc.AFL_ENV, **(hc.sanitizer_env(sanitizer, fuzz, afl=True) or {})}
            aruns = []
            for _ in range(3):
                # libAFLDriver parses argv itself as input file paths; do not pass
                # libFuzzer-style flags to the AFL++ driver binary.
                r = hc.run_gate([str(afl_bin), str(verified_artifact)],
                                timeout=timeout_sec + 60, env=afl_env)
                out = r.stdout + r.stderr
                cls, frames = hc.classify_crash_output(out)
                crash_like = is_crash_like(cls)
                ev = _crash_evidence(r.returncode, out, cls)
                aruns.append({"rc": r.returncode, "class": cls, "crashed": bool(crash_like and ev)})
            a_ok = all(x["crashed"] for x in aruns)
            same_class = a_ok and all(_norm_class(x["class"]) == _norm_class(observed["class"])
                                      for x in aruns)
            cross = {"attempted": True, "ok": a_ok, "engine": "aflplusplus",
                     "class": aruns[0]["class"], "class_match": same_class,
                     "runs": aruns,
                     "detail": "AFL++ build: %d/3 reproduced (class=%s, same=%s)"
                     % (sum(1 for x in aruns if x["crashed"]), aruns[0]["class"], same_class)}
            if a_ok and same_class and level == "L2":
                level = "L3"
    observed["cross_check"] = cross
    checks.append({"id": "cross_engine", "ok": cross.get("ok"),
                   "detail": cross.get("detail")})

    # 8) source stability + final status ------------------------------------
    src_after = _target_hashes(target_dir, manifest)
    stable = src_before == src_after
    checks.append({"id": "source_stable", "ok": stable,
                   "detail": "target manifest/scope/sources unchanged during verification" if stable
                   else "target files changed during verification"})
    if not stable:
        verdict["reasons"].append("target source/manifest/scope changed during verification")
        return _finish(verdict, "rejected", level, "rejected: target files changed during verification")

    verdict["artifacts"] = {
        "original": {"path": str(artifact), "sha256": art_sha, "size": size},
        "verified": {"path": str(verified_artifact), "sha256": verified_sha, "size": verified_size},
        "repro_cmd": "%s %s" % (binary, verified_artifact),
        "build_dir": str(work / "build-libfuzzer"),
        "original_binary": str(binary),
    }
    binary_hashes = {"libfuzzer": sha256_file(binary)}
    if (work / "build-afl" / "fuzz_target").is_file():
        binary_hashes["aflplusplus"] = sha256_file(work / "build-afl" / "fuzz_target")
    verdict["provenance"] = _provenance(engines, work, binary_hashes, extra={
        "target": {"name": manifest["name"], "sanitizer": sanitizer, "hashes": src_before,
                   "git_dirty": (hc.git_info() or {}).get("dirty")},
        "claim_file": verdict["claim"]["path"],
        "policy": {"min_replays": MIN_REPLAYS, "replays": replays,
                   "minimize_required": True, "cross_check_when_available": True},
    })

    if not scope_res["ok"]:
        reason = "crash confirmed but out of scope: %s" % scope_res["reason"]
        verdict["reasons"].append(reason)
        verdict["next_actions"].append("report only in-scope findings; see `aifuzz scope --target %s`" % manifest["name"])
        return _finish(verdict, "out_of_scope", level, "out of scope: " + scope_res["reason"])
    if dup is not None:
        reason = "crash confirmed but duplicate of known bug %s" % dup.get("id")
        verdict["reasons"].append(reason)
        return _finish(verdict, "duplicate", level, "duplicate: " + reason)
    if level == "L1":
        reason = ("crash reproduced but minimization did not preserve the same class/hash; "
                  "cannot be verified above L1")
        verdict["reasons"].append(reason)
        return _finish(verdict, "rejected", "L1", "rejected: " + reason)
    if level == "L3":
        level = "L4"
    summary = ("verified %s crash %s in %s (level %s, deterministic %d/%d, minimized=%s, "
               "cross_engine=%s, scope=%s)"
               % (observed["class"], observed["stack_hash"], manifest["name"], level,
                  len(crashed), replays, observed.get("minimized", {}).get("ok"),
                  cross.get("ok"), scope_res["verdict"]))
    return _finish(verdict, "verified", level, summary)


def _coverage_measure_all(target_dir, manifest, engines, corpus, work, tag):
    binary, err = hc.build_coverage_binary(target_dir, manifest, work / ("build-cov-" + tag), engines)
    if binary is None:
        return None, None, err or "coverage build failed"
    summary = hc.measure_coverage(binary, corpus, work / ("build-cov-" + tag), manifest)
    if "skipped" in summary:
        return None, None, summary["skipped"]
    funcs, ferr = hc.coverage_function_details(binary, corpus, work / ("build-cov-" + tag), manifest)
    return summary, funcs, ferr


def _verify_coverage(claim, base_dir, opts, verdict, claim_path, claim_sha):
    target_dir = find_target_dir(claim["target"])
    if target_dir is None:
        verdict["reasons"].append("target not found: %s" % claim["target"])
        return _finish(verdict, "error", "L0", "verification error: target not found")
    try:
        manifest = hc.load_manifest(target_dir)
    except hc.ManifestError as e:
        verdict["reasons"].append("manifest error: %s" % e)
        return _finish(verdict, "error", "L0", "verification error: invalid manifest")
    hc.load_env_file()
    engines = hc.detect_engines()
    if not engines.get("libfuzzer"):
        verdict["reasons"].append("libFuzzer/clang toolchain unavailable")
        return _finish(verdict, "error", "L0", "verification error: toolchain unavailable")

    def resolve(p):
        q = Path(p)
        return q.resolve() if q.is_absolute() else (Path(base_dir).resolve() / q).resolve()

    base_corpus = resolve(claim["baseline_corpus"])
    cand_corpus = resolve(claim["candidate_corpus"])
    checks = verdict["checks"]
    for cid, d in (("baseline_corpus_exists", base_corpus),
                   ("candidate_corpus_exists", cand_corpus)):
        ok = d.is_dir()
        checks.append({"id": cid, "ok": ok, "detail": str(d)})
        if not ok:
            verdict["reasons"].append("%s directory not found: %s" % (cid, d))
            return _finish(verdict, "rejected", "L0", "rejected: corpus directory missing")
    work = Path(opts.workdir) if opts.workdir else (Path.home() / ".aifuzz" / "verify")
    work = work / ("%s-%s" % (manifest["name"], verdict["verdict_id"][:8]))
    hc.fresh_dir(work)
    base_sum, base_funcs, err = _coverage_measure_all(target_dir, manifest, engines,
                                                      base_corpus, work, "base")
    if base_sum is None:
        verdict["reasons"].append("baseline coverage failed: %s" % err)
        return _finish(verdict, "error", "L0", "verification error: baseline coverage failed")
    cand_sum, cand_funcs, err = _coverage_measure_all(target_dir, manifest, engines,
                                                      cand_corpus, work, "cand")
    if cand_sum is None:
        verdict["reasons"].append("candidate coverage failed: %s" % err)
        return _finish(verdict, "error", "L0", "verification error: candidate coverage failed")
    b = base_sum.get("all_functions", {})
    c = cand_sum.get("all_functions", {})
    delta = int(c.get("reached", 0)) - int(b.get("reached", 0))
    base_reached = {f["name"] for f in (base_funcs or []) if f.get("count", 0) > 0}
    cand_map = {f["name"]: f for f in (cand_funcs or []) if f.get("count", 0) > 0}
    new_entries = [cand_map[n] for n in sorted(set(cand_map) - base_reached)]
    try:
        scope = scope_mod.load_scope(target_dir, manifest)
    except scope_mod.ScopeError as e:
        verdict["reasons"].append("scope error: %s" % e)
        return _finish(verdict, "error", "L0", "verification error: invalid scope.yaml")
    new_in_scope = [f for f in new_entries
                    if scope_mod.classify_function(f["name"], f["file"], scope, manifest)["in_scope"]]
    observed = {
        "baseline": base_sum, "candidate": cand_sum,
        "measured_reached": c.get("reached"), "measured_pct": c.get("pct"),
        "measured_delta": delta,
        "new_functions": [f["name"] for f in new_entries][:50],
        "new_functions_in_scope": [f["name"] for f in new_in_scope][:50],
    }
    verdict["observed"] = observed
    ok = True
    if "claimed_reached" in claim:
        match = int(claim["claimed_reached"]) == int(c.get("reached", -1))
        checks.append({"id": "claim_reached", "ok": match,
                       "detail": "claimed %s vs measured %s" % (claim["claimed_reached"], c.get("reached"))})
        ok = ok and match
        if not match:
            verdict["reasons"].append("claimed reached %s != measured %s"
                                      % (claim["claimed_reached"], c.get("reached")))
    if "claimed_pct" in claim:
        match = abs(float(claim["claimed_pct"]) - float(c.get("pct", -999))) <= 0.15
        checks.append({"id": "claim_pct", "ok": match,
                       "detail": "claimed %s vs measured %s" % (claim["claimed_pct"], c.get("pct"))})
        ok = ok and match
        if not match:
            verdict["reasons"].append("claimed pct %s != measured %s"
                                      % (claim["claimed_pct"], c.get("pct")))
    if "claimed_delta" in claim:
        match = int(claim["claimed_delta"]) == delta
        checks.append({"id": "claim_delta", "ok": match,
                       "detail": "claimed %s vs measured %s" % (claim["claimed_delta"], delta)})
        ok = ok and match
        if not match:
            verdict["reasons"].append("claimed delta %s != measured %s"
                                      % (claim["claimed_delta"], delta))
    in_scope_names = {f["name"] for f in new_in_scope}
    if claim.get("claimed_functions"):
        missing = [fn for fn in claim["claimed_functions"]
                   if fn not in cand_map or fn in base_reached]
        out_scope = [fn for fn in claim["claimed_functions"]
                     if fn in cand_map and fn not in base_reached and fn not in in_scope_names]
        checks.append({"id": "claim_functions", "ok": not missing and not out_scope,
                       "detail": ("not newly reached: %s" % missing) if missing
                       else ("out of scope: %s" % out_scope) if out_scope
                       else "all claimed functions newly reached and in scope"})
        if missing:
            ok = False
            verdict["reasons"].append("claimed newly-reached functions not reproduced: %s" % missing)
        if out_scope:
            ok = False
            verdict["reasons"].append("claimed newly-reached functions are out of scope: %s" % out_scope)
    gain_ok = delta > 0
    checks.append({"id": "coverage_gain", "ok": gain_ok,
                   "detail": "baseline reached %s -> candidate %s (delta %+d)"
                   % (b.get("reached"), c.get("reached"), delta)})
    if not gain_ok:
        verdict["reasons"].append("candidate corpus does not improve coverage (delta %d)" % delta)
    scope_gain_ok = len(new_in_scope) > 0
    checks.append({"id": "coverage_gain_in_scope", "ok": scope_gain_ok,
                   "detail": "%d newly reached function(s), %d in scope%s"
                   % (len(new_entries), len(new_in_scope),
                      (" (e.g. %s)" % ", ".join(f["name"] for f in new_in_scope[:5])) if new_in_scope else "")})
    verdict["provenance"] = _provenance(engines, work, {}, extra={
        "target": {"name": manifest["name"], "hashes": _target_hashes(target_dir, manifest)},
        "claim_file": verdict["claim"]["path"],
    })
    if not gain_ok:
        return _finish(verdict, "rejected", "L0", "rejected: coverage claim not reproduced")
    if not scope_gain_ok:
        verdict["reasons"].append("coverage gain is only in out-of-scope/harness code")
        return _finish(verdict, "out_of_scope", "L0",
                       "out of scope: no newly reached in-scope functions")
    if not ok:
        return _finish(verdict, "rejected", "L0", "rejected: coverage claim not reproduced")
    return _finish(verdict, "verified", "L1",
                   "verified coverage gain +%d reached functions (%s -> %s, %s%%), %d newly reached in scope"
                   % (delta, b.get("reached"), c.get("reached"), c.get("pct"), len(new_in_scope)))


def _clean_patch_path(raw, strip_prefixes=("a/", "b/")):
    p = str(raw or "").strip().split("\t")[0].strip()
    if not p:
        return ""
    for pref in strip_prefixes:
        if p.startswith(pref):
            p = p[len(pref):]
            break
    return p.replace("\\", "/")


def _patch_paths(patch_text):
    """Parse all file paths referenced by a unified diff (both --- and +++ sides).

    Returns dict: old, new, files (unique all), devnull (bool), forbidden (reasons).
    Rejects deletion/creation via /dev/null, renames/copies, binary patches and
    absolute/.. paths because L5 fix patches must be plain in-place edits.
    """
    old, new = [], []
    forbidden = []
    devnull = False
    for line in str(patch_text or "").splitlines():
        if line.startswith("diff --git "):
            parts = line.split()
            if len(parts) >= 4:
                p_old = _clean_patch_path(parts[2], ("a/",))
                p_new = _clean_patch_path(parts[3], ("b/",))
                if p_old and p_old not in old:
                    old.append(p_old)
                if p_new and p_new not in new:
                    new.append(p_new)
        elif line.startswith("--- "):
            raw = line[4:].strip().split("\t")[0].strip()
            if raw == "/dev/null":
                devnull = True
                continue
            p = _clean_patch_path(raw, ("a/",))
            if p and p not in old:
                old.append(p)
        elif line.startswith("+++ "):
            raw = line[4:].strip().split("\t")[0].strip()
            if raw == "/dev/null":
                devnull = True
                continue
            p = _clean_patch_path(raw, ("b/",))
            if p and p not in new:
                new.append(p)
        elif line.startswith(("rename from ", "rename to ", "copy from ", "copy to ")):
            forbidden.append("rename/copy headers are forbidden: %s" % line.strip()[:80])
        elif line.startswith("GIT binary patch") or line.startswith("Binary files "):
            forbidden.append("binary patches are forbidden")
    files = []
    for p in old + new:
        if p not in files:
            files.append(p)
    for p in files:
        if p.startswith("/") or re.match(r"^[A-Za-z]:/", p) or ".." in p.split("/"):
            forbidden.append("unsafe patch path: %s" % p)
    if devnull:
        forbidden.append("patches creating or deleting files (/dev/null) are forbidden")
    return {"old": old, "new": new, "files": files, "devnull": devnull,
            "forbidden": forbidden}


def _patch_target_files(patch_text):
    """Return the list of target-side file paths modified by a unified diff."""
    return _patch_paths(patch_text)["new"]


def _tree_hashes(root):
    root = Path(root)
    out = {}
    for p in sorted(root.rglob("*")):
        if p.is_file():
            out[str(p.relative_to(root)).replace("\\", "/")] = sha256_file(p)
    return out


class _VariantRng:
    """Tiny deterministic splitmix64 PRNG (stable across Python versions)."""

    _MASK = (1 << 64) - 1

    def __init__(self, seed_bytes):
        state = int.from_bytes(seed_bytes[:8], "big") & self._MASK
        self.state = state or 0x9E3779B97F4A7C15

    def next(self):
        self.state = (self.state + 0x9E3779B97F4A7C15) & self._MASK
        z = self.state
        z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & self._MASK
        z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & self._MASK
        return (z ^ (z >> 31)) & self._MASK


def _mutate_variant(data, kind, rng, max_size):
    """Return one bounded deterministic mutation of data for the given kind."""
    n = len(data)
    if kind == "flip" and n:
        pos = rng.next() % n
        bit = 1 << (rng.next() % 8)
        out = bytearray(data)
        out[pos] ^= bit
        return bytes(out)
    if kind == "insert" and n < max_size:
        pos = rng.next() % (n + 1)
        count = min(1 + (rng.next() % 4), max_size - n)
        val = rng.next() & 0xFF
        return data[:pos] + bytes([val]) * count + data[pos:]
    if kind == "delete" and n > 1:
        pos = rng.next() % n
        max_del = min(max(1, n // 4), 8)
        count = 1 + (rng.next() % max_del)
        count = min(count, n - pos)
        if pos == 0:
            count = min(count, n - 1)
        if count <= 0:
            return None
        return data[:pos] + data[pos + count:]
    if kind == "duplicate" and n >= 1 and n < max_size:
        start = rng.next() % n
        max_len = min(n - start, 16, max_size - n)
        if max_len <= 0:
            return None
        length = 1 + (rng.next() % max_len)
        piece = data[start:start + length]
        pos = rng.next() % (n + 1)
        return data[:pos] + piece + data[pos:]
    if kind == "truncate" and n > 1:
        cut = 1 + (rng.next() % (n - 1))
        return data[:cut]
    if kind in ("prefix", "suffix") and n < max_size:
        extra_len = min(1 + (rng.next() % 8), max_size - n)
        if extra_len <= 0:
            return None
        val = (0x00, 0xFF, 0x41, 0x0A)[rng.next() % 4]
        extra = bytes([val]) * extra_len
        return (extra + data) if kind == "prefix" else (data + extra)
    if kind == "repeat" and n > 1:
        pos = rng.next() % n
        length = 1 + (rng.next() % min(8, n - pos))
        val = data[rng.next() % n]
        return data[:pos] + bytes([val]) * length + data[pos + length:]
    return None


def generate_variant_candidates(data, max_candidates=VARIANT_CANDIDATE_CAP):
    """Generate bounded, deterministic variant inputs from an artifact's bytes.

    The PRNG is seeded from sha256(data), candidates are deduplicated and never
    equal to the original or empty, and at most max_candidates are returned.
    """
    if max_candidates <= 0:
        return []
    data = bytes(data)
    rng = _VariantRng(hashlib.sha256(data).digest())
    kinds = ("flip", "insert", "delete", "duplicate", "truncate", "prefix", "suffix", "repeat")
    max_size = len(data) + max(64, min(len(data) * 3, 4096))
    seen = {data}
    out = []
    attempts = 0
    max_attempts = max(max_candidates * 16, 64)
    kind_i = 0
    while len(out) < max_candidates and attempts < max_attempts:
        kind = kinds[kind_i % len(kinds)]
        kind_i += 1
        attempts += 1
        cand = _mutate_variant(data, kind, rng, max_size)
        if not cand or len(cand) > max_size or cand in seen:
            continue
        seen.add(cand)
        out.append(cand)
    return out


def _variant_crash_match(result, orig_class, orig_stack_hash=None, require_stack_hash=False):
    """Selection predicate: candidate must crash with the same class as the original.

    Same stack_hash is preferred by selection but not required by default.
    """
    if not isinstance(result, dict) or not result.get("crashed"):
        return False
    if _norm_class(result.get("class")) != _norm_class(orig_class):
        return False
    if require_stack_hash and orig_stack_hash:
        return str(result.get("stack_hash")) == str(orig_stack_hash)
    return True


def _original_binary(verdict):
    arts = verdict.get("artifacts") or {}
    for cand in (arts.get("original_binary"),):
        if cand and Path(cand).is_file():
            return Path(cand)
    bd = arts.get("build_dir")
    if bd:
        p = Path(bd) / "fuzz_target"
        if p.is_file():
            return p
    cmd = arts.get("repro_cmd")
    if cmd:
        parts = str(cmd).split()
        if parts and Path(parts[0]).is_file():
            return Path(parts[0])
    return None


def _run_functional_tests(target_dir, fixed_root, fixed_bin, artifact, work,
                          script_rel, timeout_sec):
    """Run a trusted target functional-test script against the patched build."""
    script = Path(fixed_root) / script_rel
    if not script.is_file():
        script = Path(target_dir) / script_rel
    if not script.is_file():
        detail = "functional test script not found: %s" % script
        return {"ok": False, "rc": None, "detail": detail, "tail": detail,
                "cmd": [], "script": script_rel}
    suffix = script.suffix.lower()
    if suffix == ".py":
        cmd = [sys.executable, str(script)]
    elif suffix == ".sh":
        cmd = ["bash", str(script)]
    else:
        cmd = [str(script)]
    env = {
        "AIFUZZ_BINARY": str(fixed_bin),
        "AIFUZZ_TARGET_DIR": str(target_dir),
        "AIFUZZ_FIXED_TARGET_DIR": str(fixed_root),
        "AIFUZZ_ARTIFACT": str(artifact),
        "AIFUZZ_WORKDIR": str(work),
    }
    pp_parts = [str(ROOT), str(fixed_root), str(target_dir)]
    existing_pp = os.environ.get("PYTHONPATH")
    if existing_pp:
        pp_parts.append(existing_pp)
    env["PYTHONPATH"] = os.pathsep.join(pp_parts)
    try:
        r = hc.run_gate(cmd, timeout=timeout_sec, env=env, cwd=str(fixed_root))
        rc = r.returncode
        out = (r.stdout or "") + (r.stderr or "")
    except Exception as e:  # noqa: BLE001
        detail = "functional test %s failed to start: %s" % (script_rel, e)
        return {"ok": False, "rc": None, "detail": detail, "tail": str(e),
                "cmd": cmd, "script": script_rel}
    ok = rc == 0
    tail = out[-1500:]
    if ok:
        detail = "functional test %s passed (rc=0)" % script_rel
    else:
        flat = tail[-400:].replace("\n", " ").strip()
        detail = "functional test %s failed (rc=%s): %s" % (script_rel, rc, flat)
    return {"ok": ok, "rc": rc, "detail": detail, "tail": tail,
            "cmd": cmd, "script": script_rel}


def _run_variant_pocs(artifact_bytes, original_binary, fixed_binary, orig_class,
                      orig_stack_hash, timeout_sec, env, fuzz, work, variant_count,
                      variant_min, budget_sec=None, replay_fn=None,
                      max_candidates=VARIANT_CANDIDATE_CAP):
    """Generate variant PoCs, prove they crash the original, and stay clean on fixed."""
    replay_fn = replay_fn or _replay
    started = time.monotonic()
    deadline = (started + float(budget_sec)) if budget_sec else None
    candidates = generate_variant_candidates(artifact_bytes, max_candidates=max_candidates)
    var_dir = Path(work) / "variant-pocs"
    if var_dir.exists():
        shutil.rmtree(var_dir)
    var_dir.mkdir(parents=True, exist_ok=True)
    same_class = []
    same_hash_count = 0
    tried = 0
    scan_truncated = False
    for idx, data in enumerate(candidates):
        if deadline is not None and time.monotonic() >= deadline:
            scan_truncated = True
            break
        path = var_dir / ("cand-%03d" % idx)
        path.write_bytes(data)
        tried += 1
        try:
            rr = replay_fn(original_binary, path, timeout_sec, env, fuzz)
        except Exception as e:  # noqa: BLE001
            rr = {"rc": None, "class": "replay-error", "stack_hash": None,
                  "crashed": False, "tail": str(e)}
        if not _variant_crash_match(rr, orig_class, orig_stack_hash):
            continue
        same_hash = bool(orig_stack_hash
                         and str(rr.get("stack_hash")) == str(orig_stack_hash))
        if same_hash:
            same_hash_count += 1
        same_class.append({
            "index": idx,
            "path": str(path),
            "sha256": hashlib.sha256(data).hexdigest(),
            "size": len(data),
            "class": rr.get("class"),
            "stack_hash": rr.get("stack_hash"),
            "stack_hash_match": same_hash,
            "original_replay": {
                "rc": rr.get("rc"), "class": rr.get("class"),
                "stack_hash": rr.get("stack_hash"),
                "crashed": bool(rr.get("crashed")),
            },
        })
        if same_hash_count >= variant_count:
            break
    # Prefer same-stack-hash variants, preserving deterministic candidate order.
    same_class.sort(key=lambda x: (not x["stack_hash_match"], x["index"]))
    selected = same_class[:variant_count]
    selected_results = []
    fixed_truncated = False
    for entry in selected:
        runs = []
        for _ in range(VARIANT_REPLAY_RUNS):
            if deadline is not None and time.monotonic() >= deadline:
                fixed_truncated = True
                break
            try:
                fr = replay_fn(fixed_binary, entry["path"], timeout_sec, env, fuzz)
            except Exception as e:  # noqa: BLE001
                fr = {"rc": None, "class": "replay-error", "stack_hash": None,
                      "crashed": False, "tail": str(e)}
            runs.append({
                "rc": fr.get("rc"), "class": fr.get("class"),
                "stack_hash": fr.get("stack_hash"),
                "crashed": bool(fr.get("crashed")),
            })
        clean = (len(runs) == VARIANT_REPLAY_RUNS
                 and all((not r["crashed"]) and r["rc"] == 0 for r in runs))
        item = dict(entry)
        item["fixed_runs"] = runs
        item["fixed_clean"] = clean
        selected_results.append(item)
        if fixed_truncated:
            break
    reasons = []
    required_variants = max(1, int(variant_min))
    if len(selected) < required_variants:
        reasons.append(
            "only %d/%d required variant PoC(s) crashed original build with class %s "
            "(candidates tried %d/%d)" % (len(selected), required_variants, orig_class,
                                          tried, len(candidates)))
    bad_fixed = [item for item in selected_results
                 if not item["fixed_clean"] and len(item["fixed_runs"]) == VARIANT_REPLAY_RUNS]
    if bad_fixed:
        reasons.append(
            "patched build did not stay clean on %d/%d variant PoC(s): %s"
            % (len(bad_fixed), len(selected),
               ", ".join(item["sha256"][:12] for item in bad_fixed[:4])))
    if fixed_truncated:
        reasons.append("variant PoC verification exceeded timeout budget (%ss)" % budget_sec)
    fixed_clean = (not fixed_truncated and len(selected_results) == len(selected)
                   and all(item["fixed_clean"] for item in selected_results))
    ok = not reasons
    if ok:
        detail = ("%d variant PoC(s) crash original build with class %s (%d same stack_hash), "
                  "patched build clean %d/%d on all (candidates tried %d/%d)"
                  % (len(selected), orig_class, same_hash_count, VARIANT_REPLAY_RUNS,
                     VARIANT_REPLAY_RUNS, tried, len(candidates)))
    else:
        detail = "; ".join(reasons)
    return {
        "ok": ok,
        "detail": detail,
        "reasons": reasons,
        "candidate_cap": max_candidates,
        "candidates_generated": len(candidates),
        "candidates_tried": tried,
        "candidates_crashed_same_class": len(same_class),
        "same_stack_hash_count": same_hash_count,
        "variant_count": variant_count,
        "variant_min": variant_min,
        "valid_variants": len(selected),
        "selected_count": len(selected_results),
        "scan_truncated": scan_truncated,
        "fixed_truncated": fixed_truncated,
        "fixed_clean": fixed_clean,
        "timeout_budget_sec": budget_sec,
        "original_class": orig_class,
        "original_stack_hash": orig_stack_hash,
        "selected": selected_results,
        "selected_sha256": [item["sha256"] for item in selected_results],
    }


def _verify_fix(claim, verdict, base_dir, opts):
    """Fix-differential step on top of a verified crash: artifact must be clean on the patched build."""
    target_name = claim["target"]
    target_dir = find_target_dir(target_name)
    manifest = hc.load_manifest(target_dir)
    fuzz = manifest["fuzz"]
    timeout_sec = opts.timeout_sec or fuzz["timeout_sec"]
    sanitizer = claim.get("sanitizer") or ("python" if manifest.get("language") == "python" else "address")
    engines = hc.detect_engines()
    work = Path(verdict["provenance"]["workdir"])
    checks = verdict["checks"]
    base = Path(base_dir).resolve()
    patch_raw = Path(claim["fix_patch"])
    patch = patch_raw.resolve() if patch_raw.is_absolute() else (base / patch_raw).resolve()
    if not patch.is_file():
        checks.append({"id": "fix_patch_exists", "ok": False, "detail": str(patch)})
        verdict["reasons"].append("fix_patch not found: %s" % patch)
        return _finish(verdict, "rejected", verdict["verification_level"], "rejected: fix_patch missing")
    if patch.stat().st_size > (1 << 20):
        checks.append({"id": "fix_patch_size", "ok": False, "detail": "patch larger than 1 MiB"})
        verdict["reasons"].append("fix_patch is larger than 1 MiB")
        return _finish(verdict, "rejected", verdict["verification_level"], "rejected: fix_patch too large")
    patch_sha = sha256_file(patch)
    checks.append({"id": "fix_patch_exists", "ok": True,
                   "detail": "%s (sha256 %s)" % (patch, patch_sha[:16])})
    # The patch must modify at least one in-scope target source (not just docs/tests).
    try:
        scope = scope_mod.load_scope(target_dir, manifest)
    except scope_mod.ScopeError as e:
        verdict["reasons"].append("scope error: %s" % e)
        return _finish(verdict, "error", verdict["verification_level"],
                       "verification error: invalid scope.yaml")
    parsed = _patch_paths(patch.read_text(encoding="utf-8", errors="replace"))
    patch_files = parsed["files"]
    forbidden_names = {"manifest.yaml", "scope.yaml"}
    out_of_scope_files = []
    for f in patch_files:
        if Path(f).name in forbidden_names or not scope_mod.classify_function("", f, scope, manifest)["in_scope"]:
            out_of_scope_files.append(f)
    scope_reasons = list(parsed["forbidden"])
    if out_of_scope_files:
        scope_reasons.append("out-of-scope/forbidden file(s): %s" % ", ".join(out_of_scope_files[:8]))
    if not patch_files:
        scope_reasons.append("no file headers found")
    scope_ok = not scope_reasons
    checks.append({"id": "fix_patch_scope", "ok": scope_ok,
                   "detail": ("all patched files (old+new) are in-scope target sources: %s"
                              % ", ".join(patch_files[:8])) if scope_ok else
                   "; ".join(scope_reasons)[:400]})
    if not scope_ok:
        verdict["reasons"].append("fix_patch scope check failed: %s" % "; ".join(scope_reasons))
        return _finish(verdict, "rejected", verdict["verification_level"],
                       "rejected: fix_patch modifies out-of-scope or forbidden files")
    if not shutil.which("patch"):
        verdict["reasons"].append("`patch` tool not available")
        return _finish(verdict, "error", verdict["verification_level"],
                       "verification error: patch tool unavailable")
    fixed_root = work / "fixed-targets" / manifest["name"]
    if fixed_root.exists():
        shutil.rmtree(fixed_root)
    fixed_root.parent.mkdir(parents=True, exist_ok=True)
    shutil.copytree(target_dir, fixed_root,
                    ignore=shutil.ignore_patterns("__pycache__", "artifacts", "_build", "*.o", "*.pyc"))
    before_tree = _tree_hashes(fixed_root)
    r = hc.run_gate(["patch", "-p1", "--batch", "--forward", "-i", str(patch)],
                    cwd=str(fixed_root), timeout=60)
    if r.returncode != 0:
        detail = (r.stdout + r.stderr)[-600:]
        checks.append({"id": "fix_patch_applied", "ok": False, "detail": detail})
        verdict["reasons"].append("fix_patch failed to apply: %s" % detail[-200:])
        return _finish(verdict, "rejected", verdict["verification_level"], "rejected: fix_patch failed to apply")
    after_tree = _tree_hashes(fixed_root)
    changed = sorted(set(before_tree) | set(after_tree))
    changed = [f for f in changed if before_tree.get(f) != after_tree.get(f)]
    expected = sorted(parsed["new"])
    changed_allowed = [f for f in changed
                       if Path(f).name not in forbidden_names
                       and scope_mod.classify_function("", f, scope, manifest)["in_scope"]]
    changed_ok = bool(changed) and len(changed_allowed) == len(changed) and sorted(changed) == expected
    checks.append({"id": "fix_patch_changed_files", "ok": changed_ok,
                   "detail": ("actual changed files match in-scope patch targets: %s"
                              % ", ".join(changed[:8])) if changed_ok else
                   ("actual changed files %s do not match expected in-scope targets %s"
                    % (changed[:8], expected[:8]))})
    if not changed_ok:
        verdict["reasons"].append("fix_patch actual changed files do not match in-scope targets "
                                  "(changed=%s, expected=%s)" % (changed[:8], expected[:8]))
        return _finish(verdict, "rejected", verdict["verification_level"],
                       "rejected: fix_patch changed unexpected or out-of-scope files")
    checks.append({"id": "fix_patch_applied", "ok": True, "detail": "patch applied cleanly to a copy of the target"})
    fixed_bin, err = hc.build_target(fixed_root, manifest, "libfuzzer", sanitizer,
                                     work / "build-fixed", engines)
    if fixed_bin is None:
        checks.append({"id": "fix_build", "ok": False, "detail": (err or "")[-600:]})
        verdict["reasons"].append("patched target failed to build")
        return _finish(verdict, "rejected", verdict["verification_level"], "rejected: patched target build failed")
    checks.append({"id": "fix_build", "ok": True, "detail": "patched target built"})
    env = hc.sanitizer_env(sanitizer, fuzz)
    artifact = Path(verdict["artifacts"]["verified"]["path"])
    runs = [_replay(fixed_bin, artifact, timeout_sec, env, fuzz) for _ in range(3)]
    still_crash = [x for x in runs if x["crashed"]]
    nonzero_clean = [x for x in runs if not x["crashed"] and x["rc"] != 0]
    fix_ok = not still_crash and not nonzero_clean
    detail = ("artifact clean on patched build 3/3 (rc=0)" if fix_ok else
              "patched build still crashes (%d/3)" % len(still_crash) if still_crash else
              "patched build exits nonzero without crash class on the artifact")
    checks.append({"id": "fix_differential", "ok": fix_ok, "detail": detail})
    verdict["observed"]["fix_differential"] = {
        "ok": fix_ok, "patch_sha256": patch_sha, "patched_binary_sha256": sha256_file(fixed_bin),
        "runs": [{"rc": x["rc"], "class": x["class"], "crashed": x["crashed"]} for x in runs],
    }
    verdict["artifacts"]["fixed_build"] = str(work / "build-fixed")
    verdict["provenance"]["fixed_binary_sha256"] = sha256_file(fixed_bin)
    verdict["provenance"]["fix_patch_sha256"] = patch_sha
    if not fix_ok:
        verdict["reasons"].append(detail)
        return _finish(verdict, "rejected", verdict["verification_level"], "rejected: " + detail)
    # Regression guard: the patched build must still replay the target's seeds cleanly.
    reg_ok = True
    reg_detail = "no seeds available to replay on patched build"
    try:
        corpus, _notes, seed_err = hc.ensure_seeds(target_dir, manifest, work / "fix-seedwork")
        seed_files = sorted(p for p in Path(corpus).iterdir() if p.is_file())[:100] if corpus else []
        if seed_err:
            reg_ok = False
            reg_detail = "seed generation failed: %s" % seed_err
        elif seed_files:
            bad_seeds = []
            for sf in seed_files:
                rr = _replay(fixed_bin, sf, timeout_sec, env, fuzz)
                if rr["crashed"] or rr["rc"] != 0:
                    bad_seeds.append(sf.name)
            reg_ok = not bad_seeds
            reg_detail = ("patched build replays %d seed(s) cleanly" % len(seed_files) if reg_ok
                          else "patched build regresses on seed(s): %s" % ", ".join(bad_seeds[:5]))
        else:
            reg_ok = False
            reg_detail = "no seed corpus available to guard the fix against regressions"
    except Exception as e:  # noqa: BLE001
        reg_ok = False
        reg_detail = "seed regression replay failed: %s" % e
    checks.append({"id": "fix_regression_clean", "ok": reg_ok, "detail": reg_detail})
    verdict["observed"]["fix_differential"]["regression_clean"] = reg_ok
    if not reg_ok:
        verdict["reasons"].append(reg_detail)
        return _finish(verdict, "rejected", verdict["verification_level"], "rejected: " + reg_detail)
    # Patched-build quality gates: lint + target-fidelity semantic audit must still
    # pass on the patched source (prevents stubbing/neutering the harness).
    patched_lint = hc.lint_target(fixed_root, manifest)
    lint_errors = [f for f in patched_lint if f.get("severity") == "error"]
    checks.append({"id": "fix_patched_lint", "ok": not lint_errors,
                   "detail": ("patched target lint clean" if not lint_errors else
                              "; ".join("%s:%s %s" % (f.get("file"), f.get("line"),
                                                       f.get("message"))
                                        for f in lint_errors[:5]))})
    if lint_errors:
        verdict["reasons"].append("patched target has lint errors: %s"
                                  % "; ".join(f.get("message", "") for f in lint_errors[:5]))
        return _finish(verdict, "rejected", "L5",
                       "rejected: patched target has lint errors")
    target_fns = fuzz.get("target_functions") or []
    if target_fns:
        from . import semantic as semantic_mod
        sem = semantic_mod.analyze_harness_usage(fixed_root, manifest)
        req_ret = set(fuzz.get("require_checked_returns") or [])
        req_in = bool(fuzz.get("require_input_derived"))
        sem_reasons = []
        if not sem.get("available"):
            sem_reasons.append("semantic audit unavailable: %s"
                               % "; ".join(sem.get("warnings") or ["unknown reason"]))
        else:
            for iss in sem.get("issues", []):
                kind, fn = iss.get("kind"), iss.get("function")
                if kind == "not_called":
                    sem_reasons.append(iss.get("detail"))
                elif kind == "return_ignored" and fn in req_ret:
                    sem_reasons.append(iss.get("detail"))
                elif kind == "no_input_derived_call" and req_in:
                    sem_reasons.append(iss.get("detail"))
        checks.append({"id": "fix_patched_semantic", "ok": not sem_reasons,
                       "detail": ("patched target semantic audit clean" if not sem_reasons
                                  else "; ".join(sem_reasons)[:400])})
        verdict["observed"]["patched_semantic"] = {
            "available": bool(sem.get("available")),
            "target_functions": target_fns,
            "issues": sem.get("issues", []),
            "warnings": sem.get("warnings", []),
        }
        if sem_reasons:
            verdict["reasons"].append("patched target semantic audit failed: %s"
                                      % "; ".join(sem_reasons))
            return _finish(verdict, "rejected", "L5",
                           "rejected: patched target semantic audit failed")
    verify_cfg = manifest.get("verify")
    if not isinstance(verify_cfg, dict):
        verify_cfg = {}
    ft_rel = verify_cfg.get("functional_tests")
    variant_pocs = bool(verify_cfg.get("variant_pocs", False))
    l6_configured = bool(ft_rel) or variant_pocs
    if not l6_configured:
        return _finish(verdict, "verified", "L5",
                       verdict["summary"] + "; fix verified: artifact clean 3/3 + seed corpus clean on patched build")

    def _cfg_int(key, default):
        v = verify_cfg.get(key)
        return default if v is None else int(v)

    verify_timeout = max(1, _cfg_int("timeout_sec", 120))
    variant_count = max(1, _cfg_int("variant_count", 8))
    variant_min = max(0, _cfg_int("variant_min", 1))
    if variant_pocs and variant_min < 1:
        variant_min = 1
    remediation = {
        "functional_tests": {"configured": bool(ft_rel), "ok": None},
        "variant_pocs": {"configured": variant_pocs, "ok": None,
                         "variant_count": variant_count,
                         "variant_min": variant_min,
                         "candidate_cap": VARIANT_CANDIDATE_CAP},
    }
    verdict["observed"]["remediation"] = remediation
    l6_parts = []
    if ft_rel:
        ft_res = _run_functional_tests(target_dir, fixed_root, fixed_bin, artifact,
                                       work, ft_rel, verify_timeout)
        remediation["functional_tests"].update({
            "ok": ft_res["ok"], "script": ft_res["script"], "rc": ft_res["rc"],
            "cmd": ft_res["cmd"], "tail": ft_res["tail"],
        })
        checks.append({"id": "functional_tests", "ok": ft_res["ok"],
                       "detail": ft_res["detail"]})
        if not ft_res["ok"]:
            verdict["reasons"].append(ft_res["detail"])
            return _finish(verdict, "rejected", "L5",
                           "rejected: L6 functional tests failed: %s" % ft_res["detail"][:300])
        l6_parts.append("functional tests passed")
    if variant_pocs:
        orig_bin = _original_binary(verdict)
        if orig_bin is None:
            orig_bin, orig_err = hc.build_target(
                target_dir, manifest, "libfuzzer", sanitizer,
                work / "build-original-variants", engines)
            if orig_bin is None:
                detail = ("original vulnerable binary unavailable for variant differential: %s"
                          % (orig_err or "")[-300:])
                remediation["variant_pocs"].update({"ok": False, "detail": detail})
                checks.append({"id": "variant_pocs", "ok": False, "detail": detail})
                verdict["reasons"].append(detail)
                return _finish(verdict, "rejected", "L5", "rejected: " + detail)
            orig_bin = Path(orig_bin)
        else:
            orig_bin = Path(orig_bin)
        try:
            art_bytes = Path(artifact).read_bytes()
        except OSError as e:
            detail = "cannot read verified artifact for variant generation: %s" % e
            remediation["variant_pocs"].update({"ok": False, "detail": detail})
            checks.append({"id": "variant_pocs", "ok": False, "detail": detail})
            verdict["reasons"].append(detail)
            return _finish(verdict, "rejected", "L5", "rejected: " + detail)
        variant_timeout = max(1, min(int(timeout_sec), int(verify_timeout)))
        var_res = _run_variant_pocs(
            art_bytes, orig_bin, Path(fixed_bin),
            verdict["observed"].get("class"),
            verdict["observed"].get("stack_hash"),
            variant_timeout, env, fuzz, work, variant_count, variant_min,
            budget_sec=verify_timeout, replay_fn=None,
            max_candidates=VARIANT_CANDIDATE_CAP)
        remediation["variant_pocs"].update({
            k: v for k, v in var_res.items() if k not in ("ok", "detail", "reasons")
        })
        remediation["variant_pocs"].update({
            "ok": var_res["ok"], "detail": var_res["detail"],
            "reasons": var_res.get("reasons", []),
            "original_binary_sha256": sha256_file(orig_bin) if orig_bin.is_file() else None,
            "fixed_binary_sha256": sha256_file(fixed_bin),
            "replay_timeout_sec": variant_timeout,
        })
        checks.append({"id": "variant_pocs", "ok": var_res["ok"],
                       "detail": var_res["detail"]})
        if not var_res["ok"]:
            verdict["reasons"].extend(var_res.get("reasons") or [var_res["detail"]])
            return _finish(verdict, "rejected", "L5",
                           "rejected: L6 variant PoCs failed: %s" % var_res["detail"][:300])
        l6_parts.append("%d variant PoC(s) clean on patched build" % var_res["valid_variants"])
    summary = (verdict["summary"]
               + "; fix remediated (L6): artifact clean 3/3 + seed corpus clean"
               + (", " + ", ".join(l6_parts) if l6_parts else ""))
    return _finish(verdict, "verified", "L6", summary)


def verify_claim_data(claim, base_dir=".", opts=None, claim_path=None, claim_sha=None):
    """Verify a claim dict. Never raises: returns a verdict dict with status=error on failure."""
    opts = opts or VerifyOptions()
    verdict = _base_verdict(claim, claim_path, claim_sha)
    try:
        errors = validate_claim(claim)
        if errors:
            verdict["reasons"].extend(errors)
            verdict["checks"].append({"id": "claim_schema", "ok": False, "detail": "; ".join(errors)})
            return _finish(verdict, "rejected", "L0", "rejected: invalid claim schema")
        verdict["checks"].append({"id": "claim_schema", "ok": True, "detail": "valid"})
        ctype = claim.get("type", "crash")
        if ctype == "crash":
            return _verify_crash(claim, base_dir, opts, verdict, claim_path, claim_sha)
        if ctype == "coverage":
            return _verify_coverage(claim, base_dir, opts, verdict, claim_path, claim_sha)
        if ctype == "fix":
            crash_claim = dict(claim)
            crash_claim["type"] = "crash"
            crash_claim.pop("fix_patch", None)
            v = _verify_crash(crash_claim, base_dir, opts, verdict, claim_path, claim_sha)
            if v["status"] != "verified":
                v["reasons"].insert(0, "fix claim requires the crash itself to be verified first")
                return v
            return _verify_fix(claim, v, base_dir, opts)
        verdict["reasons"].append("unsupported claim type: %s" % ctype)
        return _finish(verdict, "error", "L0", "verification error: unsupported claim type")
    except Exception as e:  # noqa: BLE001 — verifier must never crash on bad input
        import traceback
        verdict["reasons"].append("verifier internal error: %s" % e)
        verdict["observed"]["traceback"] = traceback.format_exc()[-1500:]
        return _finish(verdict, "error", "L0", "verification error: internal error")


def verify_claim_file(path, opts=None):
    path = Path(path)
    if not path.is_file():
        verdict = _base_verdict({}, path, None)
        verdict["reasons"].append("claim file not found: %s" % path)
        return _finish(verdict, "error", "L0", "verification error: claim file not found")
    raw = path.read_bytes()
    try:
        claim = json.loads(raw.decode("utf-8-sig"))
    except ValueError as e:
        verdict = _base_verdict({}, path, sha256_file(path))
        verdict["reasons"].append("claim is not valid JSON: %s" % e)
        return _finish(verdict, "rejected", "L0", "rejected: invalid JSON")
    return verify_claim_data(claim, base_dir=str(path.parent), opts=opts,
                             claim_path=str(path), claim_sha=sha256_file(path))


def render_verdict_text(verdict):
    lines = []
    lines.append("=== VERIFICATION %s ===" % verdict.get("verdict_id", "")[:8])
    lines.append("status: %s | verified: %s | level: %s (%s)"
                 % (verdict.get("status"), verdict.get("verified"),
                    verdict.get("verification_level"), verdict.get("level_name")))
    lines.append("summary: %s" % verdict.get("summary"))
    for c in verdict.get("checks", []):
        mark = "PASS" if c.get("ok") is True else ("FAIL" if c.get("ok") is False else "SKIP")
        lines.append("  [%s] %-22s %s" % (mark, c.get("id"), c.get("detail", "")))
    obs = verdict.get("observed", {})
    if obs.get("class"):
        lines.append("observed: class=%s stack_hash=%s frames=%s"
                     % (obs.get("class"), obs.get("stack_hash"), obs.get("frames", [])[:3]))
    if obs.get("severity_guess"):
        lines.append("severity guess: %s (%s)" % (obs["severity_guess"].get("severity"),
                                                  obs["severity_guess"].get("rationale")))
    arts = verdict.get("artifacts", {})
    if arts.get("repro_cmd"):
        lines.append("repro: %s" % arts["repro_cmd"])
    if verdict.get("reasons"):
        lines.append("reasons:")
        for r in verdict["reasons"]:
            lines.append("  - %s" % r)
    if verdict.get("next_actions"):
        lines.append("next actions:")
        for r in verdict["next_actions"]:
            lines.append("  - %s" % r)
    return "\n".join(lines)


def render_verdict_markdown(verdict):
    obs = verdict.get("observed", {}) or {}
    claim = verdict.get("claim", {}) or {}
    data = claim.get("data") if isinstance(claim.get("data"), dict) else {}
    lines = ["# Verification Verdict", ""]
    lines.append("- **Status:** `%s` (verified=%s, level **%s** `%s`)"
                 % (verdict.get("status"), verdict.get("verified"),
                    verdict.get("verification_level"), verdict.get("level_name")))
    lines.append("- **Target:** `%s`" % data.get("target"))
    lines.append("- **Generated:** %s" % verdict.get("generated"))
    lines.append("- **Summary:** %s" % verdict.get("summary"))
    lines.append("")
    lines.append("## Checks")
    lines.append("")
    lines.append("| Check | Result | Detail |")
    lines.append("|---|---|---|")
    for c in verdict.get("checks", []):
        mark = "PASS" if c.get("ok") is True else ("FAIL" if c.get("ok") is False else "SKIP")
        detail = str(c.get("detail", "")).replace("|", "\\|")[:200]
        lines.append("| `%s` | %s | %s |" % (c.get("id"), mark, detail))
    if obs.get("class"):
        lines.append("")
        lines.append("## Observed Crash")
        lines.append("")
        lines.append("- class: `%s`" % obs.get("class"))
        lines.append("- stack hash: `%s`" % obs.get("stack_hash"))
        lines.append("- deterministic: `%s` (%s/%s replays)" % (
            obs.get("deterministic"), obs.get("replays_crashed"), obs.get("replays_requested")))
        lines.append("- top frames:")
        for f in (obs.get("frames") or [])[:5]:
            lines.append("  - `%s`" % f)
        if obs.get("scope"):
            lines.append("- scope: `%s` - %s" % (obs["scope"].get("verdict"), obs["scope"].get("reason")))
        if obs.get("severity_guess"):
            lines.append("- severity guess: **%s** - %s" % (
                obs["severity_guess"].get("severity"), obs["severity_guess"].get("rationale")))
    arts = verdict.get("artifacts", {}) or {}
    if arts.get("repro_cmd"):
        lines.append("")
        lines.append("## Reproducer")
        lines.append("")
        lines.append("```")
        lines.append(arts["repro_cmd"])
        lines.append("```")
    if verdict.get("reasons"):
        lines.append("")
        lines.append("## Reasons")
        for r in verdict["reasons"]:
            lines.append("- %s" % r)
    return "\n".join(lines) + "\n"
