# AIFuzz

A verification-first, all-in-one fuzzing harness: orchestrates AFL++, libFuzzer and
honggfuzz behind one harness standard, tells humans and AI agents **where to look and
where not to look**, and **independently verifies every bug/coverage claim** before it
can be reported. Linux (WSL2 / Docker / Colab) and Windows.

**Docs**
- `docs/AGENT_HARNESS.md` — scope maps, claim verification protocol (L1–L4), triage, MCP server, CLI
- `docs/HARNESS_STANDARD.md` — harness contract (ABI, rules, gates, manifest, scope, verification)
- `docs/DAILY_WORKFLOWS.md` — task → command map for new / mid / veteran fuzzers, CI and triage roles
- `docs/research/` — fact-checked research: SOTA verification, practitioner workflows, scope & harness quality
- `docs/VALIDATION_REPORT.md` — empirical validation on a Colab high-RAM/GPU worker + adversarial review
- `RESEARCH_REPORT.md` — original state-of-the-art fuzzing blueprint
- `docs/HARNESS_REVIEW.md` — earlier multi-round expert review + remediation log

## Quickstart (WSL Ubuntu or any Debian/Ubuntu Linux)

Works with any WSL distro name and any checkout path. From a WSL shell inside the repo:

```bash
# one-time toolchain (clang, AFL++, honggfuzz, instrumented libpng16) + ~/.aifuzz/env.sh
sudo bash scripts/setup_wsl.sh

# sync repo into the WSL-local filesystem (fast builds), then verify everything
bash scripts/sync_to_wsl.sh "$(pwd)" "$HOME/AIFuzz"
cd ~/AIFuzz && python3 -m aifuzz doctor && python3 -m aifuzz check --crash-timeout 30
# first "it is real" demo: positive + 15 negative claim-verification cases
python3 scripts/e2e_verify.py
```

From Windows PowerShell, the same commands are:
`wsl -d <your-distro> -- bash -lc 'cd <repo> && sudo bash scripts/setup_wsl.sh'` then
`wsl -d <your-distro> -- bash -lc 'cd <repo> && bash scripts/sync_to_wsl.sh "$(pwd)" "$HOME/AIFuzz" && cd ~/AIFuzz && python3 -m aifuzz doctor'`.

No install is needed: `python3 -m aifuzz ...` runs from the repo root (Python >= 3.10 +
PyYAML). `pip install -e .` provides the `aifuzz` console script.
Without a clang toolchain, `aifuzz list` and `aifuzz scope-check` already work; `scope`,
`check`, `fuzz`, `triage` and `verify` need clang/llvm-cov (and AFL++/honggfuzz for the
extra engines).

## One-repo workflow

```text
aifuzz doctor                    # is the toolchain ready? (clang/libFuzzer, AFL++, honggfuzz, llvm-cov)
aifuzz list                      # targets, engines, sanitizers, scope availability
aifuzz scope --target libpng_decode        # WHERE TO LOOK / WHERE NOT TO LOOK (needs clang + llvm-cov)
aifuzz scope --target libpng_decode --format prompt   # compact block for LLM prompts
aifuzz scope-check --target libpng_decode --frame "png_read_row pngread.c:42"  # pure YAML logic, no clang needed
aifuzz check [validator opts]    # gates: build/smoke/speed/stability/crash-hunt/lint/coverage
aifuzz fuzz --target T --duration 30      # multi-engine ensemble campaign (shared corpus, dedup)
aifuzz orchestrate --plan specs/campaigns.yaml
aifuzz triage --target T --artifacts DIR --json t.json --md t.md   # dedup_key grouping + collision candidates
aifuzz verify claim.json --json verdict.json --md verdict.md   # independent claim verification (crash / coverage / fix)
aifuzz bisect --target T --artifact A --good REV --bad REV   # first bad commit via git bisect run
aifuzz regression --target T --corpus DIR --md reg.md        # corpus regression gate (exit 1 on crashes)
aifuzz corpus --target T --corpus DIR --out OUT   # libFuzzer -merge=1 minimization
aifuzz report --input report.json --md report.md
aifuzz agent --spec specs/agent_demo.yaml --llm-command 'ollama run qwen2.5-coder'
aifuzz mcp                       # MCP stdio server: scope / verify / triage / validate tools for agents
```

Legacy scripts (`tools/harness_check.py`, `tools/campaign.py`, `tools/harness_agent.py`,
`tools/orchestrator.py`) remain as compatibility shims.

## Harness hardness (the agent layer)

**1. Scope maps — where to look / where not to look.** Each target can carry a
`scope.yaml` (in-scope/out-of-scope file & function rules with mandatory reasons,
entry points, oracles, known bugs, focus keywords, and a `static` section). `aifuzz
scope` joins those rules with per-function `llvm-cov` coverage **and static
reachability** (built-in comment/string-aware call-graph BFS from entry points, or an
imported external reachability file: Fuzz Introspector-style JSON / AFL++
`fuzz-reachability` output dir). It emits a ranked `look_here` list (unreached,
statically reachable in-scope functions, explainable focus score), an `unreachable`
bucket (deprioritized, never hard-rejected), `already_covered`, `do_not_look`
aggregated rules and `static` provenance. Explicit `out_of_scope` always wins; with a
`scope.yaml`, harness glue is not target code — a crash rooted in the harness is a
harness bug.

**2. Claim verification — are the agent's reports real?** An agent finding is an
`aifuzz.claim.v1` JSON (crash artifact + claimed class/hash/frames, a coverage delta
claim, or a `fix` claim with a patch). `aifuzz verify` ignores the claimant's
binary/command and: rebuilds from source → replays the artifact N times in fresh
processes with strict sanitizer evidence → compares claim descriptors → minimizes with
bounded delta debugging (same class/hash) → scope-checks frame roles → dedupes known
bugs on `dedup_key` (class + normalized top-8 source frames + fault location) and stack
hash → cross-checks on an independent AFL++ build with same-class requirement → attaches
provenance. `type: fix` adds a fix-differential check: the patch is applied to a copy of
the target, rebuilt, and the artifact must be clean 3/3 on the patched build (**L5
fix_verified**). Verdict: `verified | rejected | out_of_scope | duplicate | error` with
levels **L1 reproduced → L2 minimized → L3 cross_verified → L4 triaged → L5
fix_verified**. OOM/timeout/leak, non-deterministic, out-of-scope, duplicate and
fabricated claims are rejected. `scripts/e2e_verify.py` proves 18 positive/negative
cases.

**3. Semantic / target-fidelity gates.** `aifuzz check` now fails a target if declared
`fuzz.target_functions` are not reached, if the harness reaches none of the in-scope
library functions, or if `nm` shows a harness object locally defining an in-scope
library symbol. Coverage is crash-resilient (per-file fallback on crashy corpora,
`prof-%m.profraw` merging) and never silently empty (empty corpus replays an empty
input).

**4. Agent interfaces.** `aifuzz mcp` exposes scope, guidance, scope-check, verify,
triage, validate and report tools over MCP stdio; server instructions require agents to
report only `verified` claims. `aifuzz agent` injects scope guidance and required target
functions into harness generation, can carry seeds/seed-generator from the spec, records
an auditable transcript, and auto-submits expected-crash artifacts to the verifier.

**5. Daily driver.** Triage (replay, classify, minimize, dedup_key grouping with
stack-hash collision candidates, scope, severity, source line, raw artifact retention,
Markdown), `bisect` (first bad commit via `git bisect run` in a temp worktree),
`regression` (corpus replay CI gate), corpus minimization, Markdown reporting, CI-safe
exit codes, external target roots via `AIFUZZ_TARGETS_DIRS`, packaging, tests and
container.

## Layout

```text
aifuzz/                    Python package (CLI, validator, scope, verify, triage, agent, campaign, MCP)
  cli.py                   unified CLI (`aifuzz ...`)
  validator.py             gates: build / smoke / speed / stability / crash-hunt / lint / coverage
  scope.py                 scope.yaml validation, matching, coverage+static scope map, frame scope check
  static_reach.py          heuristic call-graph reachability + external reachability import
  verify.py                independent claim verification (crash/coverage/fix L5) + verdict rendering
  dedup.py                 crash_state + dedup_key grouping + stack-hash collision candidates
  triage.py                crash triage / minimization / dedup / reports
  bisect.py                git-bisect regression attribution (temporary worktree + build/replay helper)
  regression.py            corpus regression gate (replay corpus, fail on crashes)
  agent.py                 LLM harness-generation loop (scope-aware, transcript, verified)
  campaign.py              multi-engine ensemble campaigns
  orchestrator.py          campaign plans with a worker pool
  mcp_server.py            MCP stdio server (JSON-RPC 2.0)
harness/include/           header-only C helpers (fzdata.h)
harness/examples/          planted-bug + structure-aware self-test targets (+ scope.yaml)
targets/libpng_decode/     real target: instrumented libpng16 decode pipeline (+ scope.yaml)
specs/                     agent target spec + campaign plans
schemas/                   JSON Schemas: claim, scope, verification
scripts/                   setup_wsl.sh, sync_to_wsl.sh, e2e_verify.py
tools/                     legacy CLI shims + agent fixtures
tests/                     pytest suite (unit + integration verification tests)
docs/                      standard, agent harness, workflows, research, validation report, reviews
  validation/              raw Colab evidence: validator/e2e/scope/triage/agent/campaign reports
  reviews/                 full persona + adversarial reviews
.github/workflows/ci.yml   CI: toolchain, unit+integration tests, e2e verify, validator, agent loop
Dockerfile                 pinned environment
```

## Validation snapshot

- **Colab T4 high-RAM (8 vCPU / 51 GB / T4)**: `aifuzz doctor` READY (clang 18, AFL++,
  honggfuzz, llvm-cov, patch); `pytest` **111 passed** (100 unit + 11 integration);
  full validator **17/17 PASS, 0 SKIP** with coverage/target-fidelity gates ok; e2e
  verification **18/18** (incl. L5 fix-differential + bad-patch rejection); triage,
  regression gate, bisection integration test, campaigns and two real open-weight LLM
  agent loops — details and raw evidence in `docs/VALIDATION_REPORT.md` and
  `docs/validation/`.
- **libpng_decode**: 511 instrumented functions, 233 in scope; seeds alone reach 81
  in-scope functions (97/511 all functions = 19.0%). Static reachability: 397 defined
  functions, 211 reachable, 186 unreachable; unreached in-scope = 98 statically
  reachable-uncovered / 26 unreachable / 28 unknown. `look_here` ranks
  `png_read_filter_row_*`, `png_decompress_chunk`, `png_inflate_read`; write API,
  non-x86 SIMD, setters/getters are in `do_not_look`; unused public APIs (`png_read_png`,
  file/stdio readers, ...) are in the `unreachable` bucket.
- **Planting self-tests**: `kv_config` (heap overflow) and `chunked_format` (stack
  overflow) found and classified by libFuzzer, AFL++ and honggfuzz; `kv_config` claim
  verified at **L4** with minimization (16 -> 10 bytes in the final e2e run) and
  AFL++ same-class cross-check; a `fix` claim with a bounds-check patch reaches
  **L5 fix_verified**.
- **Real LLM:** Qwen2.5-Coder-3B-Instruct on the T4 generated a libpng simplified-API
  harness accepted on iteration 1 (23.8 s, 661 bytes) with both declared target
  functions reached (97/524 functions, 81/233 in-scope library functions, 0 symbol
  collisions).

## Roadmap

- Language adapters (Rust/cargo-fuzz, Python/Atheris, Java/Jazzer), Centipede.
- Binary-only Windows lane (WinAFL/Jackalope) and hardened worker sandboxing.
- Semantic/domain oracles for API misuse beyond target-function coverage.
- CASR-style crash clustering, SARIF export and distributed workers.
