"""Local unit tests for the AIFuzz fix-remediation agent (no clang/LLM needed)."""
import copy
import json
import sys
import textwrap
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from aifuzz import fix_agent as fa  # noqa: E402
from aifuzz import verify as vf  # noqa: E402
from aifuzz.common import sha256_file, sha256_text  # noqa: E402


PARSER_SOURCE = """#include <stdint.h>
#include <stddef.h>

static void parse_header(const unsigned char *data, size_t len) {
  char buf[4];
  for (size_t i = 0; i < len; i++) {
    buf[i] = data[i];
  }
  (void)buf;
}
"""

FUZZ_SOURCE = """#include <stdint.h>
#include <stddef.h>
extern void parse_header(const unsigned char *data, size_t len);
int LLVMFuzzerTestOneInput(const uint8_t *d, size_t s) {
  parse_header(d, s);
  return 0;
}
"""

VALID_PATCH = """--- a/parser.c
+++ b/parser.c
@@ -4,7 +4,7 @@
 static void parse_header(const unsigned char *data, size_t len) {
   char buf[4];
   for (size_t i = 0; i < len; i++) {
-    buf[i] = data[i];
+    buf[i & 3] = data[i];
   }
   (void)buf;
 }
"""

VALID_PATCH_2 = """--- a/parser.c
+++ b/parser.c
@@ -4,7 +4,7 @@
 static void parse_header(const unsigned char *data, size_t len) {
   char buf[4];
   for (size_t i = 0; i < len; i++) {
-    buf[i] = data[i];
+    buf[i % 4] = data[i];
   }
   (void)buf;
 }
"""


def _make_target(tmp_path, name="fixdemo"):
    td = tmp_path / "targets" / name
    td.mkdir(parents=True)
    (td / "parser.c").write_text(PARSER_SOURCE, encoding="utf-8")
    (td / "fuzz_target.c").write_text(FUZZ_SOURCE, encoding="utf-8")
    (td / "manifest.yaml").write_text(textwrap.dedent("""\
        name: %s
        description: fix agent unit fixture
        language: c
        sources: [parser.c, fuzz_target.c]
        fuzz:
          max_len: 64
          timeout_sec: 3
        engines: [libfuzzer]
        sanitizers: [address]
    """ % name), encoding="utf-8")
    (td / "scope.yaml").write_text(textwrap.dedent("""\
        schema: aifuzz.scope.v1
        target: %s
        in_scope:
          - pattern: parser.c
            reason: parser library code is in scope
            priority: high
        out_of_scope:
          - pattern: fuzz_target.c
            reason: fuzzing harness glue is out of scope
        entry_points:
          - function: LLVMFuzzerTestOneInput
            file: fuzz_target.c
            description: fuzz entry point
    """ % name), encoding="utf-8")
    return td


def _setup(monkeypatch, tmp_path, name="fixdemo"):
    td = _make_target(tmp_path, name)
    monkeypatch.setenv("AIFUZZ_TARGETS_DIRS", str(tmp_path / "targets"))
    artifact = tmp_path / "crash.bin"
    artifact.write_bytes(b"CRASH")
    work = tmp_path / "work"
    return td, artifact, work


def _tree_snapshot(root):
    root = Path(root)
    return {
        str(p.relative_to(root)).replace("\\", "/"): sha256_file(p)
        for p in sorted(root.rglob("*")) if p.is_file()
    }


def _crash_verdict(status="verified", level="L4", reasons=None, **obs_overrides):
    observed = {
        "class": "asan-heap-buffer-overflow",
        "frames": ["parse_header parser.c:7", "LLVMFuzzerTestOneInput fuzz_target.c:4"],
        "stack_hash": "deadbeef12345678",
        "root_cause": {
            "function": "parse_header", "file": "parser.c", "line": 7,
            "reason": "root frame parse_header is in scope",
            "source_line": "    buf[i] = data[i];",
        },
        "scope": {
            "ok": status == "verified",
            "verdict": "in_scope" if status == "verified" else "out_of_scope",
            "reason": "root frame parse_header is in scope",
        },
        "severity_guess": {
            "severity": "high",
            "rationale": "memory write corruption (asan-heap-buffer-overflow)",
        },
        "replays_tail": (
            "ERROR: AddressSanitizer: heap-buffer-overflow on address 0x1\n"
            "WRITE of size 1 at 0x1 in parse_header"
        ),
    }
    observed.update(obs_overrides)
    verified = status == "verified"
    return {
        "schema": vf.VERDICT_SCHEMA,
        "status": status,
        "verified": verified,
        "verification_level": level if verified else "L0",
        "level_name": "triaged" if verified else "unverified",
        "summary": (
            "verified %s crash %s in fixdemo" % (observed["class"], observed["stack_hash"])
            if verified else "rejected: artifact does not reproduce a crash"
        ),
        "reasons": list(reasons or ([] if verified else ["artifact does not reproduce a crash"])),
        "checks": [
            {"id": "replay_deterministic", "ok": verified,
             "detail": "5/5 crash-like" if verified else "0/5 crashed"},
            {"id": "scope_in_scope", "ok": verified,
             "detail": "root frame parse_header is in scope"},
        ],
        "observed": observed,
        "artifacts": {"verified": {"path": "/tmp/minimized", "sha256": "0" * 64, "size": 5}},
        "provenance": {"verifier": "fake"},
    }


def _fix_verdict(status="verified", level="L5", reasons=None, checks=None, summary=None):
    verified = status == "verified"
    if summary is None:
        summary = ("verified fix: artifact clean 3/3 + seed corpus clean on patched build"
                   if verified else "rejected: patched build still crashes (3/3)")
    if checks is None:
        checks = (
            [{"id": "fix_differential", "ok": True,
              "detail": "artifact clean on patched build 3/3 (rc=0)"},
             {"id": "fix_regression_clean", "ok": True,
              "detail": "patched build replays 1 seed(s) cleanly"}]
            if verified else
            [{"id": "fix_differential", "ok": False,
              "detail": "patched build still crashes (3/3)"}]
        )
    return {
        "schema": vf.VERDICT_SCHEMA,
        "status": status,
        "verified": verified,
        "verification_level": level,
        "level_name": "fix_verified" if level in ("L5", "L6") else "triaged",
        "summary": summary,
        "reasons": list(reasons or ([] if verified else ["patched build still crashes (3/3)"])),
        "checks": list(checks),
        "observed": {},
        "artifacts": {},
        "provenance": {},
    }


class FakeVerifier:
    """Dependency-injected verifier: records claims and returns scripted verdicts."""

    def __init__(self, crash_verdict=None, fix_verdicts=None,
                 crash_exc=None, fix_exc_first=False):
        self.crash_verdict = crash_verdict if crash_verdict is not None else _crash_verdict()
        self.fix_verdicts = list(fix_verdicts or [_fix_verdict()])
        self.crash_exc = crash_exc
        self.fix_exc_first = fix_exc_first
        self.calls = []
        self._fix_index = 0
        self._fix_called = 0

    def __call__(self, claim, base_dir=".", opts=None):
        rec = {"claim": copy.deepcopy(claim), "base_dir": base_dir, "opts": opts}
        if isinstance(claim, dict) and claim.get("type") == "fix":
            fp = claim.get("fix_patch")
            if fp and Path(fp).is_file():
                rec["patch_text"] = Path(fp).read_text(encoding="utf-8")
        self.calls.append(rec)
        ctype = claim.get("type") if isinstance(claim, dict) else None
        if ctype == "crash":
            if self.crash_exc is not None:
                raise self.crash_exc
            return copy.deepcopy(self.crash_verdict)
        if ctype == "fix":
            self._fix_called += 1
            if self.fix_exc_first and self._fix_called == 1:
                raise RuntimeError("boom from verifier")
            idx = min(self._fix_index, len(self.fix_verdicts) - 1)
            self._fix_index += 1
            return copy.deepcopy(self.fix_verdicts[idx])
        raise AssertionError("unexpected claim type %r" % (ctype,))


def _calls_of(fake, ctype):
    return [c for c in fake.calls if c["claim"].get("type") == ctype]


def _make_llm(tmp_path, responses, name="fake_llm"):
    script = tmp_path / (name + ".py")
    payload = tmp_path / (name + ".responses.json")
    counter = tmp_path / (name + ".count")
    log = tmp_path / (name + ".prompts.jsonl")
    payload.write_text(json.dumps(responses), encoding="utf-8")
    script.write_text(textwrap.dedent("""\
        import json, pathlib, sys
        payload = pathlib.Path(sys.argv[1])
        counter = pathlib.Path(sys.argv[2])
        log = pathlib.Path(sys.argv[3])
        prompt = sys.stdin.read()
        with log.open("a", encoding="utf-8") as f:
            f.write(json.dumps({"prompt": prompt}) + "\\n")
        responses = json.loads(payload.read_text(encoding="utf-8"))
        n = int(counter.read_text(encoding="utf-8")) if counter.exists() else 0
        counter.write_text(str(n + 1), encoding="utf-8")
        r = responses[min(n, len(responses) - 1)]
        if isinstance(r, dict):
            sys.stderr.write(r.get("stderr", ""))
            sys.exit(int(r.get("rc", 0)))
        sys.stdout.write(r)
    """), encoding="utf-8")
    cmd = '"%s" "%s" "%s" "%s" "%s"' % (sys.executable, script, payload, counter, log)
    return cmd, log


def _make_slow_llm(tmp_path):
    script = tmp_path / "slow_llm.py"
    script.write_text("import time\ntime.sleep(0.8)\nprint('no diff')\n", encoding="utf-8")
    return '"%s" "%s"' % (sys.executable, script)


def _read_prompts(log_path):
    if not log_path.exists():
        return []
    return [json.loads(line)["prompt"]
            for line in log_path.read_text(encoding="utf-8").splitlines() if line.strip()]


def _read_transcript(work):
    lines = (Path(work) / "transcript.jsonl").read_text(encoding="utf-8").splitlines()
    return [json.loads(line) for line in lines if line.strip()]


def _iteration_entries(entries):
    return [e for e in entries if e.get("event") == "iteration"]


# ---------------------------------------------------------------------------
# Diff extraction + prompt building
# ---------------------------------------------------------------------------
def test_extract_diff_fences_raw_and_rejects_empty():
    assert fa.extract_diff("```diff\n" + VALID_PATCH + "```") == VALID_PATCH
    assert fa.extract_diff("```\n" + VALID_PATCH + "```") == VALID_PATCH
    mixed = ("preamble\n```python\nprint('not a diff')\n```\n"
             "```diff\n" + VALID_PATCH + "```\npost")
    assert fa.extract_diff(mixed) == VALID_PATCH
    raw = "Here is the fix:\n\n" + VALID_PATCH + "\nHope this helps.\n"
    assert fa.extract_diff(raw) == VALID_PATCH
    assert fa.extract_diff(VALID_PATCH.replace("\n", "\r\n")) == VALID_PATCH
    assert fa.extract_diff("") == ""
    assert fa.extract_diff(None) == ""
    assert fa.extract_diff("Sorry, I cannot fix this.") == ""
    assert fa.extract_diff("--- a/parser.c\n+++ b/parser.c\n") == ""
    assert fa.extract_diff("```diff\nno diff here\n```") == ""


def test_build_prompt_contains_scope_frames_source_and_feedback(monkeypatch, tmp_path):
    td, _artifact, _work = _setup(monkeypatch, tmp_path)
    td_loaded, manifest, scope = fa.load_target_context("fixdemo")
    assert td_loaded == td.resolve()
    assert manifest is not None and scope is not None
    crash_verdict = _crash_verdict()
    source_ctx = fa.read_source_context(td, crash_verdict)
    assert "parser.c" in source_ctx and "buf[i] = data[i]" in source_ctx
    prev = _fix_verdict(
        status="rejected", level="L5",
        reasons=["fix_patch failed to apply: hunk FAILED"],
        checks=[{"id": "fix_patch_applied", "ok": False,
                 "detail": "patch does not apply cleanly"},
                {"id": "claim_schema", "ok": True, "detail": "valid"}],
        summary="rejected: fix_patch failed to apply")
    prompt = fa.build_fix_prompt(
        "fixdemo", manifest, scope, crash_verdict,
        previous_verdict=prev,
        previous_error="LLM response did not contain a valid unified diff",
        source_context=source_ctx, target_dir=td)
    needles = [
        "fixdemo", "parser.c", "parser library code is in scope",
        "fuzzing harness glue is out of scope", "LLVMFuzzerTestOneInput",
        "asan-heap-buffer-overflow", "parse_header parser.c:7",
        "root_cause", "buf[i] = data[i]", "PREVIOUS ATTEMPT FAILED",
        "fix_patch failed to apply: hunk FAILED", "fix_patch_applied",
        "patch does not apply cleanly",
        "LLM response did not contain a valid unified diff",
        "PATCH RULES", "unified diff", "a/", "manifest.yaml", "Do not disable",
    ]
    for needle in needles:
        assert needle in prompt, needle


# ---------------------------------------------------------------------------
# Core loop behavior
# ---------------------------------------------------------------------------
def test_accepted_on_first_valid_patch(monkeypatch, tmp_path):
    td, artifact, work = _setup(monkeypatch, tmp_path)
    fake = FakeVerifier(fix_verdicts=[_fix_verdict("verified", "L5")])
    cmd, log = _make_llm(tmp_path, ["```diff\n" + VALID_PATCH + "```"])
    before = _tree_snapshot(td)
    result = fa.run_fix_agent(
        "fixdemo", str(artifact), cmd, str(work),
        max_iterations=3, timeout=30, verifier=fake, quiet=True)

    assert result["status"] == "accepted" and result["accepted"] is True
    assert result["iterations"] == 1 and result["stop_reason"] == "accepted"
    patch_path = work / "iter-1.patch"
    assert Path(result["patch_path"]) == patch_path.resolve()
    assert patch_path.read_text(encoding="utf-8") == VALID_PATCH
    assert result["patch_sha256"] == sha256_file(patch_path) == sha256_text(VALID_PATCH)
    assert result["verdict"]["status"] == "verified"
    assert result["verdict"]["verification_level"] == "L5"

    crash_calls = _calls_of(fake, "crash")
    fix_calls = _calls_of(fake, "fix")
    assert len(crash_calls) == 1 and len(fix_calls) == 1
    crash_claim = crash_calls[0]["claim"]
    assert crash_claim["type"] == "crash"
    assert crash_claim["target"] == "fixdemo"
    assert crash_claim["artifact"] == str(artifact.resolve())
    assert crash_claim["artifact_sha256"] == sha256_file(artifact)
    fix_claim = fix_calls[0]["claim"]
    assert fix_claim["type"] == "fix"
    assert Path(fix_claim["fix_patch"]) == patch_path.resolve()
    assert fix_claim["artifact"] == crash_claim["artifact"]
    assert fix_calls[0]["patch_text"] == VALID_PATCH
    assert Path(crash_calls[0]["opts"].workdir) == (work / "verify-crash").resolve()
    assert Path(fix_calls[0]["opts"].workdir) == (work / "verify-fix").resolve()

    prompts = _read_prompts(log)
    assert len(prompts) == 1 and "parser.c" in prompts[0]

    transcript_path = work / "transcript.jsonl"
    result_path = work / "fix-result.json"
    assert Path(result["transcript"]) == transcript_path.resolve()
    assert result_path.is_file()
    saved = json.loads(result_path.read_text(encoding="utf-8"))
    assert saved["status"] == "accepted"
    assert saved["patch_sha256"] == result["patch_sha256"]
    assert saved["iterations"] == 1
    entries = _read_transcript(work)
    assert entries[0]["event"] == "crash_verification"
    assert entries[0]["status"] == "verified"
    iters = _iteration_entries(entries)
    assert len(iters) == 1
    it = iters[0]
    assert it["iteration"] == 1 and it["accepted"] is True
    assert it["prompt_sha256"] == sha256_text(prompts[0])
    assert it["llm_response_sha256"] == sha256_text("```diff\n" + VALID_PATCH + "```")
    assert it["patch_sha256"] == result["patch_sha256"]
    assert it["patch_text"] == VALID_PATCH
    assert it["verdict"]["status"] == "verified"
    assert it["verdict"]["verification_level"] == "L5"
    assert it["verdict"]["checks_summary"]["total"] == 2
    assert isinstance(it["elapsed_seconds"], (int, float))

    assert _tree_snapshot(td) == before
    assert result["target_unchanged"] is True


def test_accepted_after_rejection_feedback_on_iteration_2(monkeypatch, tmp_path):
    td, artifact, work = _setup(monkeypatch, tmp_path)
    reject = _fix_verdict(
        status="rejected", level="L5",
        reasons=["patched target failed to build"],
        checks=[{"id": "fix_build", "ok": False,
                 "detail": "parser.c:7: error: expected ';'"},
                {"id": "fix_patch_applied", "ok": True,
                 "detail": "patch applied cleanly"}],
        summary="rejected: patched target build failed")
    accept = _fix_verdict("verified", "L5")
    fake = FakeVerifier(fix_verdicts=[reject, accept])
    cmd, log = _make_llm(tmp_path, ["```diff\n" + VALID_PATCH + "```",
                                    "```diff\n" + VALID_PATCH_2 + "```"])
    result = fa.run_fix_agent(
        "fixdemo", str(artifact), cmd, str(work),
        max_iterations=3, verifier=fake, quiet=True)

    assert result["status"] == "accepted" and result["iterations"] == 2
    prompts = _read_prompts(log)
    assert len(prompts) == 2
    assert "PREVIOUS ATTEMPT FAILED" in prompts[1]
    assert "patched target failed to build" in prompts[1]
    assert "fix_build" in prompts[1] and "parser.c:7: error" in prompts[1]
    assert "fix_patch_applied" not in prompts[1]
    assert Path(result["patch_path"]) == (work / "iter-2.patch").resolve()
    assert result["patch_sha256"] == sha256_file(work / "iter-2.patch")
    assert (work / "iter-1.patch").is_file() and (work / "iter-2.patch").is_file()

    fix_calls = _calls_of(fake, "fix")
    assert len(fix_calls) == 2
    assert Path(fix_calls[0]["claim"]["fix_patch"]) == (work / "iter-1.patch").resolve()
    assert Path(fix_calls[1]["claim"]["fix_patch"]) == (work / "iter-2.patch").resolve()
    iters = _iteration_entries(_read_transcript(work))
    assert len(iters) == 2
    assert iters[0]["accepted"] is False
    assert iters[0]["verdict"]["status"] == "rejected"
    assert iters[0]["verdict"]["failing_checks"][0]["id"] == "fix_build"
    assert iters[1]["accepted"] is True
    assert iters[1]["verdict"]["status"] == "verified"
    assert iters[1]["prompt_sha256"] == sha256_text(prompts[1])
    saved = json.loads((work / "fix-result.json").read_text(encoding="utf-8"))
    assert saved["iterations"] == 2
    assert saved["patch_sha256"] == result["patch_sha256"]


def test_exhaust_max_iterations(monkeypatch, tmp_path):
    td, artifact, work = _setup(monkeypatch, tmp_path)
    reject = _fix_verdict(
        status="rejected", level="L5",
        reasons=["patched build still crashes (3/3)"],
        checks=[{"id": "fix_differential", "ok": False,
                 "detail": "patched build still crashes (3/3)"}])
    fake = FakeVerifier(fix_verdicts=[reject, reject])
    cmd, log = _make_llm(tmp_path, [VALID_PATCH, VALID_PATCH_2])
    result = fa.run_fix_agent(
        "fixdemo", str(artifact), cmd, str(work),
        max_iterations=2, verifier=fake, quiet=True)

    assert result["status"] == "rejected" and result["accepted"] is False
    assert result["stop_reason"] == "max_iterations"
    assert result["iterations"] == 2
    assert Path(result["patch_path"]) == (work / "iter-2.patch").resolve()
    assert result["patch_sha256"] == sha256_file(work / "iter-2.patch")
    assert result["verdict"]["status"] == "rejected"
    assert any("still crashes" in r for r in result["reasons"])
    prompts = _read_prompts(log)
    assert len(prompts) == 2 and "still crashes" in prompts[1]
    iters = _iteration_entries(_read_transcript(work))
    assert len(iters) == 2 and all(e["accepted"] is False for e in iters)
    assert len(_calls_of(fake, "fix")) == 2
    assert (work / "fix-result.json").is_file()


def test_malformed_llm_output_no_diff_exhausts_without_verifier(monkeypatch, tmp_path):
    td, artifact, work = _setup(monkeypatch, tmp_path)
    fake = FakeVerifier(fix_verdicts=[_fix_verdict()])
    cmd, log = _make_llm(tmp_path, ["Sorry, I cannot help with that.",
                                    "```diff\nnot a real diff\n```"])
    result = fa.run_fix_agent(
        "fixdemo", str(artifact), cmd, str(work),
        max_iterations=2, verifier=fake, quiet=True)

    assert result["status"] == "rejected" and result["accepted"] is False
    assert result["stop_reason"] == "max_iterations"
    assert result["iterations"] == 2
    assert result["patch_path"] is None and result["patch_sha256"] is None
    assert "valid unified diff" in (result.get("last_error") or "")
    assert not (work / "iter-1.patch").exists()
    assert not (work / "iter-2.patch").exists()
    assert len(_calls_of(fake, "fix")) == 0
    prompts = _read_prompts(log)
    assert len(prompts) == 2
    assert "valid unified diff" in prompts[1]
    iters = _iteration_entries(_read_transcript(work))
    assert len(iters) == 2
    assert all(e["verdict"] is None and e["accepted"] is False for e in iters)
    assert all("valid unified diff" in e["error"] for e in iters)
    saved = json.loads((work / "fix-result.json").read_text(encoding="utf-8"))
    assert saved["status"] == "rejected"
    assert "valid unified diff" in saved["last_error"]


def test_malformed_then_valid_recovers_on_iteration_2(monkeypatch, tmp_path):
    td, artifact, work = _setup(monkeypatch, tmp_path)
    fake = FakeVerifier(fix_verdicts=[_fix_verdict("verified", "L5")])
    cmd, log = _make_llm(tmp_path, ["no diff at all",
                                    "```diff\n" + VALID_PATCH + "```"])
    result = fa.run_fix_agent(
        "fixdemo", str(artifact), cmd, str(work),
        max_iterations=2, verifier=fake, quiet=True)
    assert result["status"] == "accepted" and result["iterations"] == 2
    prompts = _read_prompts(log)
    assert "valid unified diff" in prompts[1]
    assert not (work / "iter-1.patch").exists()
    assert (work / "iter-2.patch").is_file()
    assert len(_calls_of(fake, "fix")) == 1
    iters = _iteration_entries(_read_transcript(work))
    assert iters[0]["patch_path"] is None and iters[1]["accepted"] is True


def test_llm_command_failure_stops(monkeypatch, tmp_path):
    td, artifact, work = _setup(monkeypatch, tmp_path)
    fake = FakeVerifier()
    cmd, _log = _make_llm(tmp_path, [{"rc": 3, "stderr": "model exploded"}])
    result = fa.run_fix_agent(
        "fixdemo", str(artifact), cmd, str(work),
        max_iterations=3, verifier=fake, quiet=True)
    assert result["status"] == "llm_error" and result["accepted"] is False
    assert result["stop_reason"] == "llm_error"
    assert result["iterations"] == 1
    assert "rc=3" in result["error"] and "model exploded" in result["error"]
    assert result["patch_path"] is None
    assert len(_calls_of(fake, "fix")) == 0
    iters = _iteration_entries(_read_transcript(work))
    assert len(iters) == 1 and "rc=3" in iters[0]["llm_error"]
    assert (work / "fix-result.json").is_file()


def test_llm_command_timeout_stops(monkeypatch, tmp_path):
    td, artifact, work = _setup(monkeypatch, tmp_path)
    fake = FakeVerifier()
    slow = _make_slow_llm(tmp_path)
    result = fa.run_fix_agent(
        "fixdemo", str(artifact), slow, str(work),
        max_iterations=3, timeout=0.2, verifier=fake, quiet=True)
    assert result["status"] == "llm_error" and result["accepted"] is False
    assert result["stop_reason"] == "llm_error"
    assert "timed out" in result["error"]
    assert len(_calls_of(fake, "fix")) == 0


@pytest.mark.parametrize("crash_status", ["rejected", "out_of_scope", "error"])
def test_unverified_crash_stops_before_llm(monkeypatch, tmp_path, crash_status):
    td, artifact, work = _setup(monkeypatch, tmp_path)
    crash_verdict = _crash_verdict(
        status=crash_status, level="L0",
        reasons=["crash not reproducible: %s" % crash_status])
    fake = FakeVerifier(crash_verdict=crash_verdict)
    cmd, log = _make_llm(tmp_path, ["should never be called"])
    result = fa.run_fix_agent(
        "fixdemo", str(artifact), cmd, str(work),
        max_iterations=3, verifier=fake, quiet=True)
    assert result["status"] == "crash_unverified"
    assert result["accepted"] is False
    assert result["stop_reason"] == "crash_unverified"
    assert result["iterations"] == 0
    assert not log.exists()
    assert any(crash_status in r for r in result["reasons"])
    assert len(_calls_of(fake, "crash")) == 1
    assert len(_calls_of(fake, "fix")) == 0
    assert result["crash_verification"]["status"] == crash_status
    assert not (work / "iter-1.patch").exists()
    entries = _read_transcript(work)
    assert entries and entries[0]["event"] == "crash_verification"
    assert entries[0]["status"] == crash_status
    saved = json.loads((work / "fix-result.json").read_text(encoding="utf-8"))
    assert saved["status"] == "crash_unverified"


def test_claim_dict_input_preserves_fields_in_crash_and_fix_claims(monkeypatch, tmp_path):
    td, artifact, work = _setup(monkeypatch, tmp_path)
    fake = FakeVerifier(fix_verdicts=[_fix_verdict("verified", "L5")])
    cmd, _log = _make_llm(tmp_path, [VALID_PATCH])
    claim = {
        "schema": vf.CLAIM_SCHEMA,
        "type": "crash",
        "target": "fixdemo",
        "claimed_by": "human-researcher",
        "artifact": str(artifact),
        "artifact_sha256": sha256_file(artifact),
        "claimed_class": "heap-buffer-overflow",
        "claimed_frames": ["parse_header parser.c:7"],
        "notes": "hand-crafted claim",
    }
    result = fa.run_fix_agent(
        "fixdemo", None, cmd, str(work), max_iterations=1,
        claim=claim, verifier=fake, quiet=True)
    assert result["status"] == "accepted"
    crash_claim = _calls_of(fake, "crash")[0]["claim"]
    assert crash_claim["type"] == "crash"
    assert crash_claim["claimed_by"] == "human-researcher"
    assert crash_claim["notes"] == "hand-crafted claim"
    assert crash_claim["claimed_class"] == "heap-buffer-overflow"
    assert crash_claim["claimed_frames"] == ["parse_header parser.c:7"]
    fix_claim = _calls_of(fake, "fix")[0]["claim"]
    assert fix_claim["type"] == "fix"
    assert fix_claim["claimed_by"] == "human-researcher"
    assert fix_claim["notes"] == "hand-crafted claim"
    assert fix_claim["claimed_class"] == "heap-buffer-overflow"
    assert Path(fix_claim["fix_patch"]) == (work / "iter-1.patch").resolve()
    assert claim["type"] == "crash" and "fix_patch" not in claim


# ---------------------------------------------------------------------------
# Verification-level policy + verdict feedback
# ---------------------------------------------------------------------------
def test_verified_l4_insufficient_level_is_rejected_with_feedback(monkeypatch, tmp_path):
    td, artifact, work = _setup(monkeypatch, tmp_path)
    l4 = _fix_verdict(
        status="verified", level="L4",
        summary="verified fix candidate but only L4 triaged")
    fake = FakeVerifier(fix_verdicts=[l4, l4])
    cmd, log = _make_llm(tmp_path, [VALID_PATCH, VALID_PATCH_2])
    result = fa.run_fix_agent(
        "fixdemo", str(artifact), cmd, str(work),
        max_iterations=2, verifier=fake, quiet=True)
    assert result["status"] == "rejected" and result["accepted"] is False
    assert result["stop_reason"] == "max_iterations"
    assert result["iterations"] == 2
    assert result["verdict"]["status"] == "verified"
    assert result["verdict"]["verification_level"] == "L4"
    assert any("L4" in r for r in result["reasons"])
    prompts = _read_prompts(log)
    assert "L4" in prompts[1] and "requires verification_level" in prompts[1]
    iters = _iteration_entries(_read_transcript(work))
    assert len(iters) == 2 and iters[0]["accepted"] is False
    assert iters[0]["verdict"]["status"] == "verified"
    assert iters[0]["verdict"]["verification_level"] == "L4"


def test_l5_and_l6_accepted_and_l6_can_be_required(monkeypatch, tmp_path):
    td, artifact, work = _setup(monkeypatch, tmp_path)

    fake_l6 = FakeVerifier(fix_verdicts=[_fix_verdict("verified", "L6")])
    cmd_l6, _ = _make_llm(tmp_path, [VALID_PATCH], name="llm_l6")
    res_l6 = fa.run_fix_agent(
        "fixdemo", str(artifact), cmd_l6, str(work / "l6"),
        max_iterations=1, verifier=fake_l6, quiet=True)
    assert res_l6["status"] == "accepted"
    assert res_l6["verdict"]["verification_level"] == "L6"

    fake_l5 = FakeVerifier(fix_verdicts=[_fix_verdict("verified", "L5")])
    cmd_l5, _ = _make_llm(tmp_path, [VALID_PATCH], name="llm_l5")
    res_l5 = fa.run_fix_agent(
        "fixdemo", str(artifact), cmd_l5, str(work / "l5"),
        max_iterations=1, verifier=fake_l5, quiet=True)
    assert res_l5["status"] == "accepted"
    assert res_l5["verdict"]["verification_level"] == "L5"

    fake_req = FakeVerifier(fix_verdicts=[_fix_verdict("verified", "L5")])
    cmd_req, _ = _make_llm(tmp_path, [VALID_PATCH], name="llm_req6")
    res_req = fa.run_fix_agent(
        "fixdemo", str(artifact), cmd_req, str(work / "req6"),
        max_iterations=1, accepted_levels=("L6",),
        verifier=fake_req, quiet=True)
    assert res_req["status"] == "rejected" and res_req["accepted"] is False
    assert res_req["verdict"]["verification_level"] == "L5"


def test_non_fixable_verdict_stops_immediately(monkeypatch, tmp_path):
    td, artifact, work = _setup(monkeypatch, tmp_path)
    oos = _fix_verdict(
        status="out_of_scope", level="L4",
        reasons=["crash confirmed but out of scope: root frame excluded"],
        summary="out of scope: root frame excluded")
    fake = FakeVerifier(fix_verdicts=[oos, _fix_verdict("verified", "L5")])
    cmd, log = _make_llm(tmp_path, [VALID_PATCH, VALID_PATCH_2])
    result = fa.run_fix_agent(
        "fixdemo", str(artifact), cmd, str(work),
        max_iterations=3, verifier=fake, quiet=True)
    assert result["status"] == "rejected" and result["accepted"] is False
    assert result["stop_reason"] == "non_fixable_verdict"
    assert result["iterations"] == 1
    assert len(_calls_of(fake, "fix")) == 1
    assert len(_read_prompts(log)) == 1
    assert any("out of scope" in r for r in result["reasons"])


def test_verifier_exception_becomes_error_verdict_and_stops(monkeypatch, tmp_path):
    td, artifact, work = _setup(monkeypatch, tmp_path)
    fake = FakeVerifier(fix_verdicts=[_fix_verdict("verified", "L5")],
                        fix_exc_first=True)
    cmd, log = _make_llm(tmp_path, [VALID_PATCH, VALID_PATCH_2])
    result = fa.run_fix_agent(
        "fixdemo", str(artifact), cmd, str(work),
        max_iterations=2, verifier=fake, quiet=True)
    assert result["status"] == "rejected" and result["accepted"] is False
    assert result["stop_reason"] == "non_fixable_verdict"
    assert result["iterations"] == 1
    assert len(_read_prompts(log)) == 1
    iters = _iteration_entries(_read_transcript(work))
    assert iters[0]["verdict"]["status"] == "error"
    assert iters[0]["verdict"]["verification_level"] == "L0"
    assert any("boom from verifier" in r for r in iters[0]["verdict"]["reasons"])
    assert iters[0]["accepted"] is False


def test_target_mutation_rejects_acceptance(monkeypatch, tmp_path):
    td, artifact, work = _setup(monkeypatch, tmp_path)
    fake = FakeVerifier(fix_verdicts=[_fix_verdict("verified", "L5")])
    script = tmp_path / "mutating_llm.py"
    script.write_text(
        "import pathlib, sys\n"
        "sys.stdin.read()\n"
        "pathlib.Path(%r).open('a', encoding='utf-8').write('// mutated\\n')\n"
        "sys.stdout.write(%r)\n" % (str(td / "fuzz_target.c"), VALID_PATCH),
        encoding="utf-8")
    cmd = '"%s" "%s"' % (sys.executable, script)
    result = fa.run_fix_agent(
        "fixdemo", str(artifact), cmd, str(work),
        max_iterations=1, verifier=fake, quiet=True)
    assert result["status"] == "rejected" and result["accepted"] is False
    assert result["stop_reason"] == "target_mutated"
    assert result["target_unchanged"] is False
    assert result["target_changed_files"]


# ---------------------------------------------------------------------------
# Safety / target-tree immutability / CLI
# ---------------------------------------------------------------------------
def test_workdir_inside_target_is_rejected_without_mutation(monkeypatch, tmp_path):
    td, artifact, _work = _setup(monkeypatch, tmp_path)
    before = _tree_snapshot(td)
    fake = FakeVerifier()
    cmd, log = _make_llm(tmp_path, [VALID_PATCH])
    unsafe = td / "work-inside"
    result = fa.run_fix_agent(
        "fixdemo", str(artifact), cmd, str(unsafe),
        max_iterations=1, verifier=fake, quiet=True)
    assert result["status"] == "error"
    assert result["stop_reason"] == "unsafe_workdir"
    assert result["accepted"] is False
    assert not unsafe.exists()
    assert len(fake.calls) == 0
    assert not log.exists()
    assert _tree_snapshot(td) == before


def test_no_target_tree_mutation_across_reject_then_accept(monkeypatch, tmp_path):
    td, artifact, work = _setup(monkeypatch, tmp_path)
    before = _tree_snapshot(td)
    reject = _fix_verdict("rejected", "L5",
                          reasons=["patched build still crashes (3/3)"])
    fake = FakeVerifier(fix_verdicts=[reject, _fix_verdict("verified", "L5")])
    cmd, _log = _make_llm(tmp_path, [VALID_PATCH, VALID_PATCH_2])
    result = fa.run_fix_agent(
        "fixdemo", str(artifact), cmd, str(work),
        max_iterations=2, verifier=fake, quiet=True)
    assert result["status"] == "accepted"
    assert result["target_unchanged"] is True
    assert _tree_snapshot(td) == before


def test_cli_exit_codes_with_fake_verifier(monkeypatch, tmp_path):
    td, artifact, work = _setup(monkeypatch, tmp_path)

    fake_ok = FakeVerifier(fix_verdicts=[_fix_verdict("verified", "L5")])
    monkeypatch.setattr(fa.verify_mod, "verify_claim_data", fake_ok)
    cmd_ok, _ = _make_llm(tmp_path, [VALID_PATCH], name="cli_llm_ok")
    out_ok = tmp_path / "cli-result-ok.json"
    rc = fa.main([
        "--target", "fixdemo", "--artifact", str(artifact),
        "--llm-command", cmd_ok, "--workdir", str(work / "ok"),
        "--max-iterations", "1", "--timeout", "30",
        "--json", str(out_ok), "--quiet",
    ])
    assert rc == 0
    saved_ok = json.loads(out_ok.read_text(encoding="utf-8"))
    assert saved_ok["status"] == "accepted" and saved_ok["accepted"] is True

    fake_rej = FakeVerifier(fix_verdicts=[_fix_verdict("rejected", "L5")])
    monkeypatch.setattr(fa.verify_mod, "verify_claim_data", fake_rej)
    cmd_rej, _ = _make_llm(tmp_path, [VALID_PATCH], name="cli_llm_rej")
    out_rej = tmp_path / "cli-result-rej.json"
    rc_rej = fa.main([
        "--target", "fixdemo", "--artifact", str(artifact),
        "--llm-command", cmd_rej, "--workdir", str(work / "rej"),
        "--max-iterations", "1", "--json", str(out_rej), "--quiet",
    ])
    assert rc_rej == 1
    assert json.loads(out_rej.read_text(encoding="utf-8"))["status"] == "rejected"

    fake_unv = FakeVerifier(crash_verdict=_crash_verdict(
        status="rejected", level="L0",
        reasons=["artifact does not reproduce a crash"]))
    monkeypatch.setattr(fa.verify_mod, "verify_claim_data", fake_unv)
    cmd_unv, log_unv = _make_llm(tmp_path, [VALID_PATCH], name="cli_llm_unv")
    out_unv = tmp_path / "cli-result-unv.json"
    rc_unv = fa.main([
        "--target", "fixdemo", "--artifact", str(artifact),
        "--llm-command", cmd_unv, "--workdir", str(work / "unv"),
        "--max-iterations", "1", "--json", str(out_unv), "--quiet",
    ])
    assert rc_unv == 2
    assert json.loads(out_unv.read_text(encoding="utf-8"))["status"] == "crash_unverified"
    assert not log_unv.exists()
