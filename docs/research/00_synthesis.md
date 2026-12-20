# Research Synthesis — What the Evidence Changed in AIFuzz

> A fourth fact-check note, `04_gap_closing_factcheck.md`, audits the final
> gap-closing pass (CASR clustering algorithm, clang AST JSON caveats, SARIF 2.1.0 /
> GitHub requirements, bwrap vs unshare/Docker hardening, semantic-oracle evidence,
> AIxCC/ARVO fix verification, Fuzz Introspector / fuzz-reachability formats). Its
> corrections are applied in the code and docs (weighted-LCS + complete linkage,
> external `fun:`/`src:` + `reachability.json` v2 parsing, header-hash AST cache keys,
> all-patched-files-in-scope L5 + seed guard, 4-coordinate SARIF regions, honest
> sandbox/Colab claims).

Three fact-checked research notes (all sources accessed 2026-12-20) fed the v0.2
"agent harness" pass:

1. `01_sota_verification.md` — how OSS-Fuzz-Gen, Big Sleep, CodeMender, AIxCC,
   CyberGym, ClusterFuzz/OSS-Fuzz, FuzzBench, Magma, ARVO, CASR and reducers verify
   findings; failure modes (vacuous/fabricated harnesses, harness-induced crashes,
   OOM/timeout misclassification, stack-hash collisions ~16%, differential-oracle
   misattribution); P0 recommendations.
2. `02_practitioner_workflows.md` — three grounded personas (NEW / MID / VETERAN) plus
   platform/CI and incident/triage roles; daily task inventory; tool landscape;
   top 10 requirements; what "all-in-one" must and must not mean.
3. `03_scope_and_harness_quality.md` — Fuzz Introspector reachability, AFL++ allow/
   deny lists, llvm-cov export schema, harness quality beyond coverage (oracle
   strength, sensitivity, determinism, corpus, fault injection), static-analysis
   options, scope.yaml and claim-verification recommendations.

## Evidence → design decision → implementation

| Research finding | Design decision | Where it lives |
|---|---|---|
| Compile/coverage/crash-rate gates alone are gameable; agents produce vacuous or fabricated harnesses (FIDAGENT, QuartetFuzz, FSE'26) | Coverage-backed scope map: in-scope vs out-of-scope functions with reached/unreached status and ranked `look_here`; harness glue excluded from bug scope by default | `aifuzz/scope.py`, `scope.yaml` per target, `docs/AGENT_HARNESS.md` §3 |
| "Where not to look" needs explicit, justified exclusions (tests, third-party, generated, platform, accessors, non-exercised APIs) | `out_of_scope` rules with mandatory `reason`, aggregated `do_not_look` counts/examples; libpng SIMD kept in scope where compiled, write API excluded for decode harness | `scope.yaml` files, `build_scope_map` |
| A crash claim is only machine-verifiable if an independent runner rebuilds, replays deterministically, classifies sanitizer evidence, minimizes, checks scope/duplicates and records provenance (AIxCC PoV rules, ClusterFuzz lifecycle, ARVO) | Independent verifier with server-side policy: L1–L4 ladder, strict crash evidence (nonzero exit + structured sanitizer output), minimization required for `verified`, cross-engine same-class check, source hash stability, full provenance | `aifuzz/verify.py`, `docs/AGENT_HARNESS.md` §4 |
| OOM/timeout/leak are not security crashes; ASan OOM is a resource report | Resource classes rejected in verifier/triage; ASan OOM markers classified before ASan crash classes | `validator.py`, `verify.py`, `triage.py` |
| Stack-hash dedup alone collides (~16% cross-bug) and splits; keep raw evidence | Dedup key = class + top frames hash; triage retains every raw artifact with SHA-256, exposes `artifact_count` and all paths; known-bug matches explicit; fixed bugs become regressions; short prefixes not fuzzy-matched | `triage.py`, `verify.py` |
| Harness bugs are a real failure mode (QuartetFuzz 58 intercepted; AIxCC rejects harness-only PoVs) | Explicit scope: unlisted manifest sources are harness/entry glue, out of scope; frame roles (`root/in_scope/harness/out_of_scope/runtime`) | `scope.py`, `scope.yaml` examples |
| Static reachability (Fuzz Introspector) is the missing complement to dynamic coverage | Documented as the top scope-map gap/roadmap; scope map labels coverage source and warns when rules match nothing | `docs/AGENT_HARNESS.md` §10, warnings |
| Practitioners want one-command repro, teachable validation, resumable campaigns, evidence-first triage, escape hatches, no forced AI/cloud (persona research) | Unified CLI (`doctor/list/scope/scope-check/check/fuzz/orchestrate/triage/verify/corpus/report/agent/mcp`); external targets via `AIFUZZ_TARGETS_DIRS`; raw artifacts + logs kept; legacy scripts as shims; LLM optional | `aifuzz/cli.py`, `docs/DAILY_WORKFLOWS.md` |
| AI agents need a machine contract and tool boundary, not prose | `aifuzz.claim.v1` + `aifuzz.verification.v1` + `aifuzz.scope.v1` JSON Schemas; MCP stdio server with scope/guidance/verify/triage/validate tools; server instructions require `verified` verdicts only | `schemas/`, `aifuzz/mcp_server.py` |
| LLM harness generation needs scope + validator diagnostics + audit trail | Agent prompt includes scope guidance and full fzdata API; transcript.jsonl with hashes/timings; `agent-result.json`; expected-crash artifacts auto-verified | `aifuzz/agent.py` |
| Triage/tools churn: wrap mature tools, do not reimplement | libFuzzer/AFL++/honggfuzz/llvm-cov/libFuzzer minimize remain the engines; AIFuzz owns contract, scope, verification, evidence | `aifuzz/validator.py`, `campaign.py` |

## What the research says NOT to do (and we avoided)

- Do not reimplement engines, sanitizers, coverage or debuggers; do not hide raw flags
  or artifacts; do not force LLM/cloud; do not equate "crash" with "vulnerability";
  do not let an LLM's prose assign final severity or close bugs; do not dedup on stack
  hash alone as ground truth; do not claim static reachability from dynamic data.
