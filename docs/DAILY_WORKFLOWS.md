# Daily Workflows — One Repository for Manual, Automated and AI Fuzzing

Grounded in `docs/research/02_practitioner_workflows.md` (public docs, job postings,
issue threads, HN/talk/preprint sources, all fetched 2026-12-20) and the three
grounded personas: **NEW** (0–2 yrs), **MID** (3–7 yrs), **VETERAN** (8+ yrs), plus
**Platform/CI owner** and **Incident/triage responder**. Personas are composites;
this is desk research, not live interviews.

## Task → command map

| Daily task | Common tools it replaces/wraps | AIFuzz command | Personas |
|---|---|---|---|
| Check my machine is ready | manual `which clang afl-fuzz` | `aifuzz doctor` | NEW, MID, platform |
| See targets and what they need | README archaeology | `aifuzz list` | NEW, MID |
| Know where to look next | llvm-cov + Fuzz Introspector + gut feeling | `aifuzz scope --target T` (coverage + static reachability; `--format prompt` for agents) | MID, veteran, agent |
| Know where **not** to look | tribal knowledge, review comments | `scope.yaml` + `do_not_look` in `aifuzz scope` | MID, veteran, agent |
| Write/fix a harness | hand-writing, copy-paste tutorials | `aifuzz agent --spec S --llm-command C` | NEW, MID, agent |
| Validate a harness before trusting it | scattered build/smoke/lint scripts | `aifuzz check --target T` | NEW, MID, platform |
| Run a multi-engine campaign | `afl-fuzz -M/-S` + libFuzzer + honggfuzz glue | `aifuzz fuzz --target T --duration MIN` | MID, veteran |
| Run a plan across targets | tmux + shell scripts | `aifuzz orchestrate --plan FILE` | platform, veteran |
| Reproduce a crash exactly | `./fuzzer testcase`, sanitizer/env guesswork | `aifuzz verify claim.json` (rebuilds, replays 5×, repro cmd) | responder, MID, agent |
| Triage a folder of crashes | CASR/ClusterFuzz/gdb + manual dedup | `aifuzz triage --target T --artifacts DIR --md report.md` | responder, MID, veteran |
| Minimize a crash | `libFuzzer -minimize_crash`, `afl-tmin`, C-Reduce | built into `verify` and `triage` (bounded delta-debugging, same class/hash check) | responder, MID |
| Prove a fix | manual rebuild + replay | `aifuzz verify fix-claim.json` (`type: fix` → **L5 fix_verified**) | responder, MID, agent |
| Find the regression commit | `git bisect` + manual build script | `aifuzz bisect --target T --artifact A --good REV --bad REV` | responder, MID, veteran |
| Guard a corpus in CI | custom replay driver | `aifuzz regression --target T --corpus DIR` (exit 1 on crashes) | platform, MID |
| Shrink/merge a corpus | `libFuzzer -merge=1`, `afl-cmin` | `aifuzz corpus --target T --corpus D --out OUT` | MID, platform |
| Produce a report for humans | copy-paste from logs | `aifuzz report --input report.json --md report.md --sarif out.sarif` | all |
| Validate a Python harness | Atheris + manual scripts | `aifuzz check --target <python_target>` (Atheris adapter, `sanitizers: [python]`) | NEW, MID, agent |
| Check sandbox availability | manual bwrap/Docker flags | `aifuzz sandbox --probe`; `AIFUZZ_SANDBOX=1`/`require` for replay | platform, veteran |
| Let an AI agent work safely | custom prompts, trust me | `aifuzz mcp` (scope + verify tools) or `aifuzz agent` | agent, veteran reviewer |
| Submit an AI finding for acceptance | none (agent prose) | `aifuzz verify claim.json` → `status=verified` only | responder, veteran |
| CI: validate PR harnesses | CIFuzz/ClusterFuzzLite | `aifuzz check --crash-timeout 30` in GitHub Actions | platform |
| Short demo / smoke | manual | `aifuzz check --target kv_config --crash-timeout 15` | NEW |

## By persona

### NEW fuzzer (0–2 yrs)
- Start: `aifuzz doctor` → `aifuzz list` → `aifuzz check --target semver` (clean target) →
  `aifuzz check --target kv_config --crash-timeout 15` (watch a planted bug get found,
  minimized, classified and replay-verified).
- Learn from failures: validator diagnostics include `file:line` lint findings and gate
  reasons; `aifuzz scope --target libpng_decode` shows which functions are already
  reached and which are not.
- Reject triggers: needing Docker/Kubernetes before first value; opaque errors;
  unvalidated LLM output. (AIFuzz runs locally with clang; Docker is optional.)

### MID fuzzer (3–7 yrs)
- Daily loop: `aifuzz scope --target T --corpus <latest_corpus>` → write harness /
  seeds / dictionary → `aifuzz check` → `aifuzz fuzz --duration 30` → `aifuzz triage`
  → `aifuzz verify` on anything worth reporting → `aifuzz report`.
- Campaigns stack: `latest_corpus` is resumed unless `--fresh`; coverage time-series
  and unique bugs land in the campaign report.
- Reject triggers: hiding engine flags/artifacts, losing raw crash files, forced AI.
  Raw artifacts and engine logs remain on disk; legacy scripts and raw flags still work.

### VETERAN fuzzer (8+ yrs)
- Escape hatches: `AIFUZZ_TARGETS_DIRS` for external repos, `tools/harness_check.py`
  and `tools/campaign.py` shims, direct engine access to workdirs, `scope.yaml`
  overrides, `--registry` for known bugs, `--no-cross-check`/`--no-minimize` when
  triaging speed matters.
- Calibrated confidence: verdict status + L1–L4 ladder + explicit `reasons[]`;
  out-of-scope and duplicate verdicts preserve the reproduced evidence instead of
  pretending the crash does not exist.
- Reject triggers: black boxes, equating "crash" with "vulnerability", auto-closing
  bugs, unvalidated AI patches. AI output is never a verdict; the verifier is.

### Platform / CI owner
- `aifuzz check` exit codes are CI-safe: 0 pass, 1 gate failure, 2 nothing executed
  (fail-closed). `report.json` is written incrementally, schema-versioned, with
  provenance. `scripts/e2e_verify.py` is a self-test for the verification layer.
- `aifuzz orchestrate` runs a bounded worker pool; each campaign has its own dir.
- Reject triggers: local-path dependencies, no provenance, silent green runs.

### Incident / triage responder
- `aifuzz triage` collapses duplicates by stack hash while keeping `artifact_count`,
  rejects OOM/timeout/leak noise, minimizes with class/hash preservation, attaches
  scope, source line, severity heuristic and one-line repro.
- `aifuzz verify` is the acceptance gate for agent/human findings: `verified` only
  when reproducible, in scope and not a known duplicate.
- Reject triggers: AI verdict as final, lost raw evidence, no manual override.

## What "all-in-one" means here — and what it deliberately does not

**Means:** one harness contract (libFuzzer ABI + manifest), one artifact/provenance
schema, one lifecycle (scope → validate → campaign → triage → verify → report), one
CLI, one Python package, one MCP surface, persistent corpus, stable crash identity
evidence, and adapters with escape hatches.

**Does not mean:** reimplementing engines/sanitizers/coverage/debuggers, forcing every
engine or cloud/LLM use, hiding flags, bundling abandoned tools, or one corpus format
for every language. Engines stay best-of-breed; AIFuzz owns the contract and the
verification layer.

## Reality check

- **Research:** three fact-checked notes under `docs/research/` (SOTA verification,
  practitioner workflows, scope/harness quality) with 90+ primary sources.
- **Persona reviews:** three fresh-context reviewers (new / mid / veteran hats) read
  the repo and CLI and recorded what they would use and what they would reject —
  see `docs/PERSONA_REVIEWS.md`.
- **Empirical validation:** Colab high-RAM/GPU runs of the full validator, e2e
  verification (positive + 15 negative/edge cases), triage, campaigns, MCP tests and
  a real open-weight LLM harness-agent loop — see `docs/VALIDATION_REPORT.md`.
- **Honest limit:** no live human interviews were conducted; persona feedback is
  synthetic, grounded in the public practitioner sources above.
