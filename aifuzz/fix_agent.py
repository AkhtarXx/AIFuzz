#!/usr/bin/env python3
"""AIFuzz Fix Agent: AI-driven fix remediation with independent proof.

Given a crash claim or crash artifact, the fix agent first asks the independent
verifier (aifuzz.verify) to confirm the crash. Only a verified crash is eligible
for remediation. The LLM then proposes a unified-diff patch; the same verifier
checks the fix claim (patch scope, apply, rebuild, artifact clean, seed corpus
clean -> L5/L6). Rejection reasons and failing check details are fed back into
the next prompt so the model can iteratively repair its patch.

LLM output is treated strictly as data: the extracted diff is written to the
work directory and handed to the verifier; it is never executed.
"""
from __future__ import annotations

import argparse
import copy
import json
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from . import __version__
from . import scope as scope_mod
from . import validator as hc
from . import verify as verify_mod
from .common import (dump_json, find_target_dir, now_iso, sha256_file,
                     sha256_text)

RESULT_SCHEMA = "aifuzz.fix_result.v1"
DEFAULT_ACCEPTED_LEVELS = ("L5", "L6")
NON_FIXABLE_VERDICT_STATUSES = {"out_of_scope", "duplicate", "error"}
DEFAULT_LLM_TIMEOUT = 600
MAX_PATCH_TEXT_IN_TRANSCRIPT = 20000
MAX_LLM_RESPONSE_IN_TRANSCRIPT = 20000
MAX_LLM_OUTPUT_BYTES = 2 * 1024 * 1024
MAX_PATCH_BYTES = 1 << 20

PATCH_RULES = """PATCH RULES:
- Output ONLY a unified diff that fixes the verified crash at its root cause. You may wrap it in one ```diff fenced block or emit the raw diff starting with `--- a/<path>`.
- Use a/ and b/ path prefixes relative to the target directory, e.g. `--- a/parser.c` and `+++ b/parser.c`.
- Patch only existing in-scope target source files. Never modify manifest.yaml, scope.yaml, out-of-scope files, tests, docs, or build files.
- No new files, no deletions (/dev/null), no renames or copies, no binary patches, no absolute paths, and no `..` path components.
- Fix the root cause. Do not disable, remove, short-circuit, or bypass the fuzz entry point or target API calls; do not merely suppress the sanitizer or catch the fault.
- The verifier applies the patch with `patch -p1 --batch --forward` to a clean copy of the target, rebuilds it, replays the crash artifact (must be clean 3/3), and replays the seed corpus (must not regress).
- Do not include prose, explanations, or code outside the unified diff."""


# ---------------------------------------------------------------------------
# Diff parsing
# ---------------------------------------------------------------------------
_FENCE_BLOCK_RE = re.compile(r"```[^\n]*\n(.*?)```", re.S)


def _normalize_newlines(text):
    return str(text or "").replace("\r\n", "\n").replace("\r", "\n")


def _looks_like_unified_diff(text):
    lines = _normalize_newlines(text).split("\n")
    has_old = any(line.startswith("--- ") for line in lines)
    has_new = any(line.startswith("+++ ") for line in lines)
    has_hunk = any(line.startswith("@@") for line in lines)
    return has_old and has_new and has_hunk


def _trim_diff_text(text):
    lines = _normalize_newlines(text).split("\n")
    while lines and lines[0] == "":
        lines.pop(0)
    while lines and (lines[-1] == "" or lines[-1].strip() == "```"):
        lines.pop()
    if not lines:
        return ""
    return "\n".join(lines) + "\n"


def _diff_start_index(lines):
    """Locate the first line that begins a plausible unified diff."""
    for i, line in enumerate(lines):
        if line.startswith("diff --git "):
            window = lines[i:i + 40]
            if (any(x.startswith("+++ ") for x in window)
                    and any(x.startswith("@@") for x in window)):
                return i
        if line.startswith("--- "):
            for j in range(i + 1, min(i + 4, len(lines))):
                if lines[j].startswith("+++ "):
                    if any(x.startswith("@@") for x in lines[j + 1:j + 500]):
                        return i
                    break
    return None


_DIFF_LINE_PREFIXES = (
    " ", "+", "-", "@", "\\", "diff ", "index ", "--- ", "+++ ",
    "new file", "deleted file", "old mode", "new mode", "similarity index",
    "rename ", "copy ", "Binary files", "GIT binary",
)


def _trim_trailing_prose(lines):
    """Drop trailing prose after a raw diff while keeping multi-file diffs."""
    out = []
    for i, line in enumerate(lines):
        if i > 0 and line == "":
            nxt = lines[i + 1] if i + 1 < len(lines) else ""
            if nxt.startswith("diff --git ") or nxt.startswith("--- "):
                out.append(line)
                continue
            break
        if i > 0 and not line.startswith(_DIFF_LINE_PREFIXES):
            break
        out.append(line)
    return out


def extract_diff(text):
    """Extract a unified diff from an LLM response (fenced block or raw text).

    Returns the normalized diff text ending in a newline, or "" when the
    response contains no usable unified diff.
    """
    raw = _normalize_newlines(text)
    if not raw.strip():
        return ""
    # Prefer a fenced block that actually contains a unified diff.
    for match in _FENCE_BLOCK_RE.finditer(raw):
        body = match.group(1)
        if _looks_like_unified_diff(body):
            body_lines = _trim_trailing_prose(_normalize_newlines(body).split("\n"))
            return _trim_diff_text("\n".join(body_lines))
    # Fallback: raw diff, possibly preceded/followed by prose.
    lines = raw.split("\n")
    start = _diff_start_index(lines)
    if start is None:
        return ""
    candidate = lines[start:]
    for idx, line in enumerate(candidate):
        if line.strip() == "```":
            candidate = candidate[:idx]
            break
    candidate = _trim_trailing_prose(candidate)
    joined = "\n".join(candidate)
    if not _looks_like_unified_diff(joined):
        return ""
    return _trim_diff_text(joined)


# ---------------------------------------------------------------------------
# LLM invocation (stdin -> stdout, shell command)
# ---------------------------------------------------------------------------
def run_llm_fix(command, prompt, timeout=DEFAULT_LLM_TIMEOUT):
    """Run the LLM shell command with prompt on stdin. Returns (stdout, error).

    Output is redirected to temporary files and read with a hard byte cap so a
    runaway/malicious command cannot exhaust memory or fill the transcript.
    """
    out_path = err_path = None
    try:
        with tempfile.NamedTemporaryFile(delete=False, mode="w+", encoding="utf-8",
                                         errors="replace") as out_f, \
                tempfile.NamedTemporaryFile(delete=False, mode="w+", encoding="utf-8",
                                            errors="replace") as err_f:
            out_path, err_path = out_f.name, err_f.name
            proc = subprocess.Popen(
                command, shell=True, stdin=subprocess.PIPE, stdout=out_f,
                stderr=err_f, text=True, encoding="utf-8", errors="replace")
            try:
                proc.communicate(input=prompt, timeout=timeout)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.communicate()
                return None, "llm-command timed out after %ss" % timeout
        with open(out_path, "r", encoding="utf-8", errors="replace") as fh:
            out = fh.read(MAX_LLM_OUTPUT_BYTES + 1)
        if len(out.encode("utf-8", "replace")) > MAX_LLM_OUTPUT_BYTES:
            return None, "llm-command output exceeded %d bytes" % MAX_LLM_OUTPUT_BYTES
        with open(err_path, "r", encoding="utf-8", errors="replace") as fh:
            err = fh.read(4096)
        if proc.returncode != 0:
            return None, ("llm-command failed (rc=%d): %s"
                          % (proc.returncode, err[-500:]))
        return out, None
    except OSError as e:
        return None, "llm-command failed to start: %s" % e
    finally:
        for p in (out_path, err_path):
            if p:
                try:
                    Path(p).unlink()
                except OSError:
                    pass


# ---------------------------------------------------------------------------
# Target context / source context
# ---------------------------------------------------------------------------
def _resolve_input_path(raw, workdir):
    p = Path(str(raw)).expanduser()
    if p.is_absolute():
        return p
    candidate = Path(workdir) / p
    if candidate.exists():
        return candidate.resolve()
    return p.resolve()


def _resolve_target_file(root, file):
    """Resolve a frame file inside the target tree only (never read outside)."""
    root = Path(root).resolve()
    f = str(file or "").replace("\\", "/").strip()
    if not f:
        return None
    p = Path(f)
    candidates = [p] if p.is_absolute() else [root / f, root / p.name]
    for cand in candidates:
        try:
            resolved = cand.resolve()
            if not resolved.is_file():
                continue
            if not resolved.is_relative_to(root):
                continue
            if resolved.stat().st_size > 2_000_000:
                continue
            return resolved
        except OSError:
            continue
    return None


def read_source_context(target_dir, crash_verdict, max_frames=4, context_lines=12,
                        max_chars=6000):
    """Read source excerpts around crash frames / root cause (read-only)."""
    if not target_dir:
        return ""
    root = Path(target_dir).resolve()
    if not root.is_dir():
        return ""
    observed = (crash_verdict or {}).get("observed") or {}
    entries = []
    for frame in (observed.get("frames") or [])[:max_frames]:
        parsed = scope_mod.parse_frame(frame)
        f = parsed.get("file")
        line = parsed.get("line")
        if f and line:
            entries.append((f, int(line), parsed.get("function"), str(frame)))
    rc = observed.get("root_cause") or {}
    if rc.get("file") and rc.get("line"):
        try:
            rc_line = int(rc["line"])
        except (TypeError, ValueError):
            rc_line = None
        if rc_line is not None and not any(
                e[0] == rc.get("file") and e[1] == rc_line for e in entries):
            entries.insert(0, (rc["file"], rc_line, rc.get("function"), "root_cause"))
    out = []
    used = 0
    seen = set()
    for f, line, fn, label in entries[:max_frames]:
        path = _resolve_target_file(root, f)
        if path is None:
            continue
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        if not lines:
            continue
        line = max(1, min(int(line), len(lines)))
        start = max(1, line - context_lines)
        end = min(len(lines), line + context_lines)
        rel = str(path.relative_to(root)).replace("\\", "/")
        key = (rel, start, end)
        if key in seen:
            continue
        seen.add(key)
        which = "root cause" if label == "root_cause" else "crash"
        header = ("--- %s (lines %d-%d; %s at %s line %d) ---"
                  % (rel, start, end, fn or "?", which, line))
        block_lines = [header]
        for n in range(start, end + 1):
            marker = ">>" if n == line else "  "
            block_lines.append("%s %4d: %s" % (marker, n, lines[n - 1]))
        block = "\n".join(block_lines)
        if used + len(block) > max_chars:
            remaining = max_chars - used
            if remaining > 200:
                out.append(block[:remaining])
            break
        out.append(block)
        used += len(block) + 2
    return "\n".join(out)


def load_target_context(target, target_dir=None):
    """Load (target_dir, manifest, scope) best-effort; never raises."""
    td = None
    if target_dir is not None:
        try:
            td = Path(target_dir).expanduser().resolve()
        except OSError:
            td = Path(target_dir)
    else:
        td = find_target_dir(target)
    manifest = None
    scope = None
    if td is not None:
        try:
            manifest = hc.load_manifest(td)
        except Exception:  # noqa: BLE001 — prompt context is best-effort
            manifest = None
        if manifest is not None:
            try:
                scope = scope_mod.load_scope(td, manifest)
            except Exception:  # noqa: BLE001
                scope = None
    return td, manifest, scope


# ---------------------------------------------------------------------------
# Prompt building
# ---------------------------------------------------------------------------
def format_verdict_feedback(verdict, max_reasons=12, max_checks=12, max_chars=4000):
    """Concise verdict reasons + failing check details for the next prompt."""
    if not isinstance(verdict, dict):
        return str(verdict)[:max_chars]
    lines = []
    lines.append("status: %s | verified: %s | verification_level: %s (%s)"
                 % (verdict.get("status"), verdict.get("verified"),
                    verdict.get("verification_level"), verdict.get("level_name")))
    if verdict.get("summary"):
        lines.append("summary: %s" % str(verdict["summary"])[:1000])
    reasons = verdict.get("reasons") or []
    if reasons:
        lines.append("reasons:")
        for reason in reasons[:max_reasons]:
            lines.append("  - %s" % str(reason)[:600])
        if len(reasons) > max_reasons:
            lines.append("  - ... (%d more reason(s))" % (len(reasons) - max_reasons))
    failing = [c for c in (verdict.get("checks") or [])
               if isinstance(c, dict) and c.get("ok") is False]
    if failing:
        lines.append("failing checks:")
        for c in failing[:max_checks]:
            lines.append("  - [%s] %s" % (c.get("id"), str(c.get("detail", ""))[:600]))
        if len(failing) > max_checks:
            lines.append("  - ... (%d more failing check(s))" % (len(failing) - max_checks))
    if not reasons and not failing:
        checks = verdict.get("checks") or []
        lines.append("checks: %d recorded, none marked failed" % len(checks))
    return "\n".join(lines)[:max_chars]


def build_fix_prompt(target, manifest, scope, crash_verdict, previous_verdict=None,
                     previous_error=None, source_context=None, target_dir=None):
    """Build the remediation prompt for one LLM attempt."""
    manifest = manifest or {}
    scope = scope or {}
    observed = (crash_verdict or {}).get("observed") or {}
    parts = []
    parts.append(
        "You are an AI remediation agent. A crash was independently verified by the "
        "AIFuzz verifier. Propose a unified-diff patch that fixes the crash at its root "
        "cause in the target source. Your patch will be independently verified (L5 fix "
        "differential: applies cleanly, builds, crash artifact clean, seed corpus clean).")
    parts.append("")

    fuzz = manifest.get("fuzz") or {}
    fuzz_summary = {k: fuzz.get(k) for k in (
        "max_len", "timeout_sec", "expected_crash", "target_functions", "dict", "seeds")
        if k in fuzz and fuzz.get(k) not in (None, [], {})}
    manifest_summary = {
        "name": manifest.get("name", target),
        "description": str(manifest.get("description", ""))[:1000],
        "language": manifest.get("language", "c"),
        "sources": manifest.get("sources", []),
        "build": manifest.get("build", {}),
        "fuzz": fuzz_summary,
        "engines": manifest.get("engines", []),
        "sanitizers": manifest.get("sanitizers", []),
    }
    parts.append("TARGET MANIFEST:")
    parts.append(json.dumps(manifest_summary, indent=2, default=str)[:3000])
    if target_dir:
        parts.append("target directory: %s" % target_dir)
    parts.append("")

    scope_summary = {
        "in_scope": scope.get("in_scope", []),
        "out_of_scope": scope.get("out_of_scope", []),
        "entry_points": scope.get("entry_points", []),
        "oracles": scope.get("oracles", []),
    }
    patchable = []
    for src in manifest.get("sources", []) or []:
        try:
            if scope_mod.classify_function("", src, scope, manifest).get("in_scope"):
                patchable.append(src)
        except Exception:  # noqa: BLE001
            continue
    parts.append("SCOPE RULES / ENTRY POINTS (server-side verifier enforces these; "
                 "only in-scope target source files are patchable):")
    parts.append("in-scope patchable source files: %s"
                 % (", ".join(patchable) if patchable else "(none detected)"))
    parts.append(json.dumps(scope_summary, indent=2, default=str)[:3000])
    parts.append("")

    frames = observed.get("frames") or []
    root = observed.get("root_cause") or {}
    parts.append("VERIFIED CRASH (must be fixed at root cause):")
    parts.append("target: %s" % target)
    parts.append("class: %s" % observed.get("class", "unknown"))
    parts.append("stack_hash: %s" % observed.get("stack_hash", "unknown"))
    if frames:
        parts.append("frames:")
        for frame in frames[:10]:
            parts.append("  - %s" % frame)
    if root:
        parts.append("root_cause: function=%s file=%s line=%s"
                     % (root.get("function"), root.get("file"), root.get("line")))
        if root.get("reason"):
            parts.append("root_cause reason: %s" % root.get("reason"))
        if root.get("source_line"):
            parts.append("root_cause source line: %s" % root.get("source_line"))
    scope_obs = observed.get("scope") or {}
    if scope_obs:
        parts.append("scope verdict: %s (%s)"
                     % (scope_obs.get("verdict"), scope_obs.get("reason")))
    sev = observed.get("severity_guess") or {}
    if sev:
        parts.append("severity guess: %s - %s"
                     % (sev.get("severity"), sev.get("rationale")))
    tail = observed.get("replays_tail")
    if tail:
        parts.append("sanitizer excerpt:\n%s" % str(tail)[-1200:])
    parts.append("")

    parts.append("SOURCE CONTEXT (read-only excerpts around crash frames):")
    parts.append(source_context[:6000] if source_context else "(source context unavailable)")
    parts.append("")
    parts.append(PATCH_RULES)

    if previous_verdict is not None:
        parts.append("")
        parts.append("PREVIOUS ATTEMPT FAILED. Independent verifier verdict:")
        parts.append(format_verdict_feedback(previous_verdict))
        parts.append("Produce a corrected unified diff that fixes every reason and "
                     "failing check above.")
    if previous_error:
        parts.append("")
        parts.append("PREVIOUS ATTEMPT ERROR (no usable fix was accepted): %s"
                     % str(previous_error)[:2000])
        parts.append("Return ONLY a valid unified diff.")
    parts.append("")
    parts.append("Output the unified diff for the fix now.")
    return "\n".join(parts)


# ---------------------------------------------------------------------------
# Verdict / result summaries
# ---------------------------------------------------------------------------
def _error_verdict(message):
    return {
        "schema": verify_mod.VERDICT_SCHEMA,
        "aifuzz_version": __version__,
        "status": "error",
        "verified": False,
        "verification_level": "L0",
        "level_name": "unverified",
        "summary": message,
        "reasons": [message],
        "checks": [],
        "observed": {},
        "artifacts": {},
        "provenance": {},
        "next_actions": [],
    }


def summarize_verdict(verdict):
    """Compact verdict summary for transcript entries."""
    if not isinstance(verdict, dict):
        return None
    checks = verdict.get("checks") or []
    passed = sum(1 for c in checks if isinstance(c, dict) and c.get("ok") is True)
    failed = sum(1 for c in checks if isinstance(c, dict) and c.get("ok") is False)
    skipped = len(checks) - passed - failed
    failing_checks = [
        {"id": c.get("id"), "detail": str(c.get("detail", ""))[:800]}
        for c in checks if isinstance(c, dict) and c.get("ok") is False
    ]
    concise_checks = [
        {"id": c.get("id"), "ok": c.get("ok"),
         "detail": str(c.get("detail", ""))[:300]}
        for c in checks[:30] if isinstance(c, dict)
    ]
    return {
        "status": verdict.get("status"),
        "verified": verdict.get("verified"),
        "verification_level": verdict.get("verification_level"),
        "level_name": verdict.get("level_name"),
        "summary": verdict.get("summary"),
        "reasons": [str(r) for r in (verdict.get("reasons") or [])],
        "failing_checks": failing_checks,
        "checks_summary": {"total": len(checks), "passed": passed,
                           "failed": failed, "skipped": skipped},
        "checks": concise_checks,
    }


def summarize_crash_verification(verdict):
    obs = (verdict or {}).get("observed") or {}
    return {
        "status": (verdict or {}).get("status"),
        "verified": (verdict or {}).get("verified"),
        "verification_level": (verdict or {}).get("verification_level"),
        "level_name": (verdict or {}).get("level_name"),
        "summary": (verdict or {}).get("summary"),
        "reasons": list((verdict or {}).get("reasons") or []),
        "observed": {
            "class": obs.get("class"),
            "stack_hash": obs.get("stack_hash"),
            "frames": obs.get("frames") or [],
            "root_cause": obs.get("root_cause"),
            "scope": obs.get("scope"),
            "severity_guess": obs.get("severity_guess"),
        },
    }


def _tree_hashes(root):
    out = {}
    if root is None:
        return out
    root = Path(root)
    try:
        if not root.is_dir():
            return out
        for p in sorted(root.rglob("*")):
            if not p.is_file():
                continue
            try:
                out[str(p.relative_to(root)).replace("\\", "/")] = sha256_file(p)
            except OSError:
                continue
    except OSError:
        pass
    return out


def _safe_name(value):
    s = str(value or "target").strip().replace("/", "_").replace("\\", "_")
    s = s.replace("..", "_")
    return s or "target"


# ---------------------------------------------------------------------------
# Fix agent
# ---------------------------------------------------------------------------
class FixAgent:
    """Verified-crash remediation loop: LLM diff -> verifier -> feedback -> retry."""

    def __init__(self, target, artifact=None, llm_command=None, workdir=None,
                 max_iterations=3, timeout=DEFAULT_LLM_TIMEOUT, registry=None,
                 claim=None, sanitizer=None, claimed_class=None,
                 claimed_frames=None, claimed_stack_hash=None,
                 accepted_levels=DEFAULT_ACCEPTED_LEVELS, verifier=None,
                 target_dir=None, verify_timeout=None, quiet=False):
        self.target = target
        self.artifact = artifact
        self.llm_command = llm_command
        self.workdir = workdir
        self.max_iterations = max_iterations
        self.timeout = timeout
        self.registry = registry
        self.claim = claim
        self.sanitizer = sanitizer
        self.claimed_class = claimed_class
        self.claimed_frames = claimed_frames
        self.claimed_stack_hash = claimed_stack_hash
        if accepted_levels is None:
            accepted_levels = DEFAULT_ACCEPTED_LEVELS
        if isinstance(accepted_levels, str):
            accepted_levels = (accepted_levels,)
        self.accepted_levels = tuple(accepted_levels)
        self.verifier = verifier
        self.explicit_target_dir = target_dir
        self.verify_timeout = verify_timeout
        self.quiet = quiet
        self.work = None
        self.transcript_path = None
        self.result_path = None
        self._target_dir = None

    # -- helpers ---------------------------------------------------------
    def _append_transcript(self, entry):
        with open(self.transcript_path, "a", encoding="utf-8") as tf:
            tf.write(json.dumps(entry, default=str) + "\n")

    def _write_result(self, result, before_hashes, started):
        after_hashes = _tree_hashes(self._target_dir)
        result["target_unchanged"] = (before_hashes == after_hashes)
        if before_hashes != after_hashes:
            changed = sorted(set(before_hashes) | set(after_hashes))
            changed = [f for f in changed if before_hashes.get(f) != after_hashes.get(f)]
            result["target_changed_files"] = changed
            if result.get("accepted") or result.get("status") == "accepted":
                msg = ("target tree changed during fix-agent run: %s"
                       % ", ".join(changed[:8]))
                result.update(
                    status="rejected", accepted=False,
                    stop_reason="target_mutated", error=msg,
                    last_error=msg,
                    reasons=list(result.get("reasons") or []) + [msg],
                )
        result["elapsed_seconds"] = round(time.time() - started, 3)
        result["transcript"] = str(self.transcript_path)
        result["result_path"] = str(self.result_path)
        try:
            dump_json(result, self.result_path)
        except OSError as e:
            result["result_write_error"] = str(e)
        return result

    def _call_verifier(self, verifier_fn, claim, base_dir, opts):
        try:
            verdict = verifier_fn(claim, base_dir=str(base_dir), opts=opts)
        except Exception as e:  # noqa: BLE001 — verifier failures become error verdicts
            return _error_verdict("verifier exception: %s: %s" % (type(e).__name__, e))
        if not isinstance(verdict, dict):
            return _error_verdict("verifier returned non-object verdict: %s"
                                  % type(verdict).__name__)
        return verdict

    def _build_crash_claim(self):
        if self.claim is not None:
            if not isinstance(self.claim, dict):
                raise ValueError("claim must be a JSON object")
            claim = copy.deepcopy(self.claim)
            ctype = claim.get("type", "crash")
            if ctype not in (None, "", "crash"):
                raise ValueError("claim must have type 'crash' (got %r)" % ctype)
            claim["type"] = "crash"
            claim.setdefault("schema", verify_mod.CLAIM_SCHEMA)
            if not claim.get("target"):
                claim["target"] = self.target
            elif self.target and claim.get("target") != self.target:
                raise ValueError("claim.target %r does not match target argument %r"
                                 % (claim.get("target"), self.target))
            claim.setdefault("claimed_by", "aifuzz.fix_agent")
            if not claim.get("artifact"):
                if not self.artifact:
                    raise ValueError("artifact path or claim.artifact is required")
                claim["artifact"] = str(_resolve_input_path(self.artifact, self.work))
            else:
                claim["artifact"] = str(_resolve_input_path(claim["artifact"], self.work))
            if "artifact_sha256" not in claim:
                ap = Path(claim["artifact"])
                if ap.is_file():
                    claim["artifact_sha256"] = sha256_file(ap)
            if self.sanitizer and self.sanitizer != "auto" and "sanitizer" not in claim:
                claim["sanitizer"] = self.sanitizer
            if self.claimed_class and "claimed_class" not in claim:
                claim["claimed_class"] = self.claimed_class
            if self.claimed_frames and "claimed_frames" not in claim:
                claim["claimed_frames"] = list(self.claimed_frames)
            if self.claimed_stack_hash and "claimed_stack_hash" not in claim:
                claim["claimed_stack_hash"] = self.claimed_stack_hash
            return claim, Path(claim["artifact"])

        if not self.artifact:
            raise ValueError("artifact path or claim is required")
        artifact = _resolve_input_path(self.artifact, self.work)
        claim = {
            "schema": verify_mod.CLAIM_SCHEMA,
            "type": "crash",
            "target": self.target,
            "claimed_by": "aifuzz.fix_agent",
            "artifact": str(artifact),
            "notes": "crash claim auto-built by fix agent",
        }
        if artifact.is_file():
            claim["artifact_sha256"] = sha256_file(artifact)
        if self.sanitizer and self.sanitizer != "auto":
            claim["sanitizer"] = self.sanitizer
        if self.claimed_class:
            claim["claimed_class"] = self.claimed_class
        if self.claimed_frames:
            claim["claimed_frames"] = list(self.claimed_frames)
        if self.claimed_stack_hash:
            claim["claimed_stack_hash"] = self.claimed_stack_hash
        return claim, artifact

    # -- main loop -------------------------------------------------------
    def run(self):
        started = time.time()
        td, _manifest, _scope = load_target_context(self.target, self.explicit_target_dir)
        self._target_dir = td
        work_raw = (Path(self.workdir).expanduser() if self.workdir is not None
                    else Path.home() / ".aifuzz" / "fix-agent" / _safe_name(self.target))
        work = work_raw.resolve()

        # Workdir safety: never write inside the target tree.
        if td is not None:
            try:
                td_res = td.resolve()
                if work == td_res or td_res in work.parents:
                    return {
                        "schema": RESULT_SCHEMA, "aifuzz_version": __version__,
                        "generated": now_iso(), "target": self.target,
                        "artifact": self.artifact, "workdir": str(work),
                        "llm_command": self.llm_command,
                        "status": "error", "accepted": False,
                        "stop_reason": "unsafe_workdir", "iterations": 0,
                        "max_iterations": self.max_iterations, "verdict": None,
                        "patch_path": None, "patch_sha256": None,
                        "transcript": None,
                        "error": "workdir must not be inside the target tree: %s" % work,
                        "reasons": ["workdir must not be inside the target tree: %s" % work],
                        "elapsed_seconds": round(time.time() - started, 3),
                    }
            except OSError:
                pass
        if work.exists() and not work.is_dir():
            return {
                "schema": RESULT_SCHEMA, "aifuzz_version": __version__,
                "generated": now_iso(), "target": self.target,
                "artifact": self.artifact, "workdir": str(work),
                "llm_command": self.llm_command,
                "status": "error", "accepted": False,
                "stop_reason": "unsafe_workdir", "iterations": 0,
                "max_iterations": self.max_iterations, "verdict": None,
                "patch_path": None, "patch_sha256": None, "transcript": None,
                "error": "workdir path exists and is not a directory: %s" % work,
                "reasons": ["workdir path exists and is not a directory: %s" % work],
                "elapsed_seconds": round(time.time() - started, 3),
            }
        try:
            work.mkdir(parents=True, exist_ok=True)
        except OSError as e:
            return {
                "schema": RESULT_SCHEMA, "aifuzz_version": __version__,
                "generated": now_iso(), "target": self.target,
                "artifact": self.artifact, "workdir": str(work),
                "llm_command": self.llm_command,
                "status": "error", "accepted": False,
                "stop_reason": "workdir_error", "iterations": 0,
                "max_iterations": self.max_iterations, "verdict": None,
                "patch_path": None, "patch_sha256": None, "transcript": None,
                "error": "cannot create workdir: %s" % e,
                "reasons": ["cannot create workdir: %s" % e],
                "elapsed_seconds": round(time.time() - started, 3),
            }
        self.work = work
        self.transcript_path = work / "transcript.jsonl"
        self.result_path = work / "fix-result.json"
        try:
            self.transcript_path.write_text("", encoding="utf-8")
        except OSError as e:
            return {
                "schema": RESULT_SCHEMA, "aifuzz_version": __version__,
                "generated": now_iso(), "target": self.target,
                "artifact": self.artifact, "workdir": str(work),
                "llm_command": self.llm_command,
                "status": "error", "accepted": False,
                "stop_reason": "workdir_error", "iterations": 0,
                "max_iterations": self.max_iterations, "verdict": None,
                "patch_path": None, "patch_sha256": None,
                "transcript": str(self.transcript_path),
                "error": "cannot initialize transcript: %s" % e,
                "reasons": ["cannot initialize transcript: %s" % e],
                "elapsed_seconds": round(time.time() - started, 3),
            }

        before_hashes = _tree_hashes(td)
        result = {
            "schema": RESULT_SCHEMA,
            "aifuzz_version": __version__,
            "generated": now_iso(),
            "target": self.target,
            "artifact": str(self.artifact) if self.artifact is not None else None,
            "workdir": str(work),
            "llm_command": self.llm_command,
            "status": "error",
            "accepted": False,
            "stop_reason": None,
            "iterations": 0,
            "max_iterations": self.max_iterations,
            "verdict": None,
            "verdict_summary": None,
            "patch_path": None,
            "patch_sha256": None,
            "transcript": str(self.transcript_path),
            "crash_verification": None,
            "target_unchanged": None,
            "elapsed_seconds": None,
        }

        # Configuration checks -------------------------------------------------
        config_errors = []
        if (not isinstance(self.llm_command, str)) or not self.llm_command.strip():
            config_errors.append("llm_command is required")
        if (isinstance(self.max_iterations, bool)
                or not isinstance(self.max_iterations, int) or self.max_iterations < 1):
            config_errors.append("max_iterations must be a positive integer")
        if (isinstance(self.timeout, bool) or not isinstance(self.timeout, (int, float))
                or self.timeout <= 0):
            config_errors.append("timeout must be a positive number")
        if not self.accepted_levels:
            config_errors.append("accepted_levels must not be empty")
        if config_errors:
            msg = "; ".join(config_errors)
            result.update(status="error", accepted=False, stop_reason="invalid_config",
                          error=msg, reasons=[msg])
            return self._write_result(result, before_hashes, started)

        # Build + verify the crash claim --------------------------------------
        try:
            crash_claim, artifact_path = self._build_crash_claim()
        except Exception as e:  # noqa: BLE001
            msg = "invalid crash claim input: %s" % e
            result.update(status="error", accepted=False, stop_reason="invalid_config",
                          error=msg, reasons=[msg])
            return self._write_result(result, before_hashes, started)
        result["artifact"] = str(artifact_path)
        crash_claim_path = work / "crash-claim.json"
        try:
            dump_json(crash_claim, crash_claim_path)
            result["crash_claim_path"] = str(crash_claim_path)
        except OSError:
            pass

        verifier_fn = self.verifier or verify_mod.verify_claim_data
        crash_opts = verify_mod.VerifyOptions(
            workdir=str(work / "verify-crash"), registry=self.registry,
            timeout_sec=self.verify_timeout)
        crash_verdict = self._call_verifier(verifier_fn, crash_claim, work, crash_opts)
        result["crash_verification"] = summarize_crash_verification(crash_verdict)
        self._append_transcript({
            "ts": now_iso(),
            "event": "crash_verification",
            "target": self.target,
            "artifact": str(artifact_path),
            "status": crash_verdict.get("status"),
            "verified": crash_verdict.get("verified"),
            "verification_level": crash_verdict.get("verification_level"),
            "summary": crash_verdict.get("summary"),
            "reasons": list(crash_verdict.get("reasons") or []),
            "elapsed_seconds": round(time.time() - started, 3),
        })
        if crash_verdict.get("status") != "verified":
            reasons = list(crash_verdict.get("reasons") or [])
            if not reasons:
                reasons = ["crash verification status=%s (level %s)"
                           % (crash_verdict.get("status"),
                              crash_verdict.get("verification_level"))]
            result.update(
                status="crash_unverified", accepted=False,
                stop_reason="crash_unverified", iterations=0,
                error="crash claim is not verified (status=%s)" % crash_verdict.get("status"),
                reasons=reasons,
            )
            return self._write_result(result, before_hashes, started)

        # Prompt context ------------------------------------------------------
        td, manifest, scope = load_target_context(self.target, self.explicit_target_dir)
        self._target_dir = td
        source_context = read_source_context(td, crash_verdict)

        previous_verdict = None
        previous_error = None
        last_verdict = None
        last_patch_path = None
        last_patch_sha = None
        last_error = None

        for iteration in range(1, self.max_iterations + 1):
            iter_started = time.time()
            prompt = build_fix_prompt(
                self.target, manifest, scope, crash_verdict,
                previous_verdict=previous_verdict, previous_error=previous_error,
                source_context=source_context, target_dir=td)
            t_llm = time.time()
            raw, llm_err = run_llm_fix(self.llm_command, prompt, timeout=self.timeout)
            llm_seconds = round(time.time() - t_llm, 3)
            entry = {
                "ts": now_iso(),
                "event": "iteration",
                "iteration": iteration,
                "prompt_sha256": sha256_text(prompt),
                "prompt_chars": len(prompt),
                "prompt_excerpt": prompt[:500],
                "llm_command": self.llm_command,
                "llm_seconds": llm_seconds,
            }
            if raw is None:
                entry.update({
                    "llm_response": None, "llm_response_sha256": None,
                    "llm_error": llm_err, "patch_path": None,
                    "patch_sha256": None, "patch_text": None,
                    "verdict": None, "accepted": False,
                    "elapsed_seconds": round(time.time() - iter_started, 3),
                })
                self._append_transcript(entry)
                result.update(
                    status="llm_error", accepted=False, stop_reason="llm_error",
                    iterations=iteration, error=llm_err, reasons=[llm_err],
                    verdict=last_verdict,
                    verdict_summary=summarize_verdict(last_verdict) if last_verdict else None,
                    patch_path=str(last_patch_path) if last_patch_path else None,
                    patch_sha256=last_patch_sha, last_error=llm_err,
                )
                return self._write_result(result, before_hashes, started)

            entry["llm_response_sha256"] = sha256_text(raw)
            entry["llm_response_bytes"] = len(raw.encode("utf-8", "replace"))
            entry["llm_response_excerpt"] = raw[:2000]
            entry["llm_response"] = raw[:MAX_LLM_RESPONSE_IN_TRANSCRIPT]
            entry["llm_response_truncated"] = len(raw) > MAX_LLM_RESPONSE_IN_TRANSCRIPT

            patch = extract_diff(raw)
            if not patch:
                err = "LLM response did not contain a valid unified diff"
                last_error = err
                previous_error = err
                entry.update({
                    "patch_path": None, "patch_sha256": None, "patch_text": None,
                    "error": err, "verdict": None, "accepted": False,
                    "elapsed_seconds": round(time.time() - iter_started, 3),
                })
                self._append_transcript(entry)
                continue

            patch_bytes = patch.encode("utf-8")
            if len(patch_bytes) > MAX_PATCH_BYTES:
                err = "LLM patch exceeded %d bytes" % MAX_PATCH_BYTES
                last_error = err
                previous_error = err
                entry.update({
                    "patch_path": None, "patch_sha256": None, "patch_text": None,
                    "error": err, "verdict": None, "accepted": False,
                    "elapsed_seconds": round(time.time() - iter_started, 3),
                })
                self._append_transcript(entry)
                continue
            patch_path = work / ("iter-%d.patch" % iteration)
            patch_path.write_bytes(patch_bytes)
            patch_sha = sha256_file(patch_path)
            last_patch_path = patch_path
            last_patch_sha = patch_sha
            entry.update({
                "patch_path": str(patch_path),
                "patch_sha256": patch_sha,
                "patch_bytes": patch_path.stat().st_size,
                "patch_text": patch[:MAX_PATCH_TEXT_IN_TRANSCRIPT],
                "patch_text_truncated": len(patch) > MAX_PATCH_TEXT_IN_TRANSCRIPT,
            })

            fix_claim = copy.deepcopy(crash_claim)
            fix_claim["schema"] = verify_mod.CLAIM_SCHEMA
            fix_claim["type"] = "fix"
            fix_claim["fix_patch"] = str(patch_path)
            fix_claim_path = work / ("iter-%d-claim.json" % iteration)
            try:
                dump_json(fix_claim, fix_claim_path)
            except OSError:
                pass
            fix_opts = verify_mod.VerifyOptions(
                workdir=str(work / "verify-fix"), registry=self.registry,
                timeout_sec=self.verify_timeout)
            t_ver = time.time()
            verdict = self._call_verifier(verifier_fn, fix_claim, work, fix_opts)
            verifier_seconds = round(time.time() - t_ver, 3)
            last_verdict = verdict
            level = verdict.get("verification_level")
            accepted = (verdict.get("status") == "verified"
                        and level in self.accepted_levels)
            verdict_summary = summarize_verdict(verdict)
            entry.update({
                "verifier_seconds": verifier_seconds,
                "verdict": verdict_summary,
                "accepted": accepted,
                "elapsed_seconds": round(time.time() - iter_started, 3),
            })
            self._append_transcript(entry)

            if accepted:
                result.update(
                    status="accepted", accepted=True, stop_reason="accepted",
                    iterations=iteration, verdict=verdict,
                    verdict_summary=verdict_summary,
                    patch_path=str(patch_path), patch_sha256=patch_sha,
                    last_error=None,
                )
                return self._write_result(result, before_hashes, started)

            if verdict.get("status") in NON_FIXABLE_VERDICT_STATUSES:
                reasons = list(verdict.get("reasons") or [])
                if not reasons:
                    reasons = [verdict.get("summary")
                               or "non-fixable verdict status=%s" % verdict.get("status")]
                result.update(
                    status="rejected", accepted=False,
                    stop_reason="non_fixable_verdict", iterations=iteration,
                    verdict=verdict, verdict_summary=verdict_summary,
                    patch_path=str(patch_path), patch_sha256=patch_sha,
                    reasons=reasons,
                    last_error=verdict.get("summary") or verdict.get("status"),
                )
                return self._write_result(result, before_hashes, started)

            previous_verdict = verdict
            previous_error = None
            if verdict.get("status") == "verified" and level not in self.accepted_levels:
                previous_error = (
                    "verifier reported status=verified at level %s, but fix acceptance "
                    "requires verification_level in %s"
                    % (level, list(self.accepted_levels)))
                last_error = previous_error
            else:
                last_error = (verdict.get("summary")
                              or "; ".join(str(r) for r in (verdict.get("reasons") or []))
                              or "verdict status=%s level=%s"
                              % (verdict.get("status"), level))

        # Iteration budget exhausted -----------------------------------------
        if last_verdict is not None:
            reasons = list(last_verdict.get("reasons") or [])
            if not reasons:
                reasons = [last_verdict.get("summary") or "fix not accepted"]
        elif last_error:
            reasons = [last_error]
        else:
            reasons = ["fix not accepted within %d iteration(s)" % self.max_iterations]
        if last_error and last_error not in reasons:
            reasons = list(reasons) + [last_error]
        msg = "fix not accepted within %d iteration(s)" % self.max_iterations
        result.update(
            status="rejected", accepted=False, stop_reason="max_iterations",
            iterations=self.max_iterations, verdict=last_verdict,
            verdict_summary=summarize_verdict(last_verdict) if last_verdict else None,
            patch_path=str(last_patch_path) if last_patch_path else None,
            patch_sha256=last_patch_sha, reasons=reasons,
            last_error=last_error, error=msg,
        )
        return self._write_result(result, before_hashes, started)


def run_fix_agent(target, artifact=None, llm_command=None, workdir=None,
                  max_iterations=3, timeout=DEFAULT_LLM_TIMEOUT, registry=None,
                  claim=None, sanitizer=None, claimed_class=None,
                  claimed_frames=None, claimed_stack_hash=None,
                  accepted_levels=DEFAULT_ACCEPTED_LEVELS, verifier=None,
                  target_dir=None, verify_timeout=None, quiet=False):
    """Run the fix-remediation loop and return the fix-result dict."""
    agent = FixAgent(
        target, artifact=artifact, llm_command=llm_command, workdir=workdir,
        max_iterations=max_iterations, timeout=timeout, registry=registry,
        claim=claim, sanitizer=sanitizer, claimed_class=claimed_class,
        claimed_frames=claimed_frames, claimed_stack_hash=claimed_stack_hash,
        accepted_levels=accepted_levels, verifier=verifier, target_dir=target_dir,
        verify_timeout=verify_timeout, quiet=quiet)
    return agent.run()


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="aifuzz fix-agent",
        description=("AIFuzz Fix Agent: LLM proposes a unified-diff fix for a verified "
                     "crash; independent verification gates each attempt and rejection "
                     "reasons are fed back for iterative repair"),
        epilog=("llm-command contract: reads the prompt on stdin, writes a unified diff "
                "(raw or in a fenced code block) on stdout. Examples: "
                "'ollama run qwen2.5-coder', 'python3 my_api_script.py', 'cat fix.patch'"))
    ap.add_argument("--target", required=True, help="target name")
    ap.add_argument("--artifact", default=None,
                    help="verified crash artifact path (optional when --claim includes artifact)")
    ap.add_argument("--llm-command", required=True)
    ap.add_argument("--workdir", default=None,
                    help="work directory for patches/transcript/result (must not be inside the target)")
    ap.add_argument("--max-iterations", type=int, default=3)
    ap.add_argument("--timeout", type=int, default=DEFAULT_LLM_TIMEOUT,
                    help="LLM command timeout in seconds")
    ap.add_argument("--registry", default=None, help="JSON file with known stack hashes")
    ap.add_argument("--claim", default=None,
                    help="optional crash claim JSON file to verify instead of building a minimal claim")
    ap.add_argument("--sanitizer", choices=["auto", "address", "undefined", "python"],
                    default="auto")
    ap.add_argument("--require-level", choices=["L5", "L6"], default="L5",
                    help="minimum fix verification level to accept (L5 accepts L5/L6; L6 accepts only L6)")
    ap.add_argument("--json", default=None, help="write fix result JSON to this path")
    ap.add_argument("--quiet", action="store_true")
    opts = ap.parse_args(argv)

    claim = None
    if opts.claim:
        try:
            claim = json.loads(Path(opts.claim).read_text(encoding="utf-8-sig"))
        except Exception as e:  # noqa: BLE001
            print("error: cannot read claim JSON %s: %s" % (opts.claim, e), file=sys.stderr)
            return 2
    if not opts.artifact and not (isinstance(claim, dict) and claim.get("artifact")):
        print("error: --artifact is required unless --claim provides artifact", file=sys.stderr)
        return 2
    accepted_levels = ("L6",) if opts.require_level == "L6" else ("L5", "L6")
    sanitizer = None if opts.sanitizer == "auto" else opts.sanitizer
    workdir = opts.workdir or str(Path.home() / ".aifuzz" / "fix-agent"
                                  / _safe_name(opts.target))
    result = run_fix_agent(
        opts.target, opts.artifact, opts.llm_command, workdir,
        max_iterations=opts.max_iterations, timeout=opts.timeout,
        registry=opts.registry, claim=claim, sanitizer=sanitizer,
        accepted_levels=accepted_levels, quiet=opts.quiet)
    if opts.json:
        try:
            dump_json(result, opts.json)
        except OSError as e:
            print("error: cannot write JSON result: %s" % e, file=sys.stderr)
            return 2
    if not opts.quiet:
        print("fix-agent: status=%s accepted=%s iterations=%s stop_reason=%s"
              % (result.get("status"), result.get("accepted"),
                 result.get("iterations"), result.get("stop_reason")))
        if result.get("patch_path"):
            print("patch: %s (sha256 %s)" % (result.get("patch_path"),
                                             result.get("patch_sha256")))
        verdict = result.get("verdict")
        if isinstance(verdict, dict) and verdict.get("summary"):
            print("verdict: %s" % verdict.get("summary"))
        if result.get("error"):
            print("error: %s" % result.get("error"))
        if result.get("result_path"):
            print("result: %s" % result.get("result_path"))
    status = result.get("status")
    if status == "accepted":
        verdict = result.get("verdict") or {}
        if (result.get("accepted") is True
                and verdict.get("status") == "verified"
                and verdict.get("verification_level") in accepted_levels):
            return 0
        return 1
    if status == "rejected":
        return 1
    return 2


if __name__ == "__main__":
    sys.exit(main())
