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
aifuzz report --input report.json --md report.md --sarif out.sarif
aifuzz sandbox --probe           # optional process-sandbox (bwrap/unshare) availability
aifuzz coordinator --workdir ~/.aifuzz/coordinator --host 0.0.0.0 --port 8787  # distributed queue + corpus service
aifuzz worker --coordinator http://HOST:8787 --token TOKEN       # remote fuzzing worker (same checkout/targets/toolchain)
aifuzz enqueue --coordinator http://HOST:8787 --token TOKEN --target kv_config --duration-sec 60
aifuzz jobs --coordinator http://HOST:8787 --token TOKEN --status
aifuzz jobs --coordinator http://HOST:8787 --token TOKEN --metrics --prometheus
aifuzz fuzz --target T --duration 10 --scheduler adaptive --slice-sec 20
aifuzz benchmark --suite specs/benchmark_self_test.yaml --workdir ~/.aifuzz/bench
aifuzz agent --spec specs/agent_demo.yaml --llm-command 'ollama run qwen2.5-coder'
aifuzz fix-agent --target kv_config --artifact CRASH --llm-command 'python3 /path/llm.py'
aifuzz mcp                       # MCP stdio server: scope / verify / triage / validate tools for agents
```

`--sarif OUT` also works on `verify`, `triage`, `regression` and `bisect`;
`report --sarif` supports validator, campaign, triage, regression, verification and
bisect reports. `language: python` targets are validated through an Atheris adapter
(`sanitizers: [python]`, `engines: [libfuzzer]`); `harness/examples/python_semantic` is
a working demo. Python validation/verify/replay paths rely on POSIX `/bin/sh`-style
tooling and are tested on Linux/WSL/Colab, not native Windows.

Legacy scripts (`tools/harness_check.py`, `tools/campaign.py`, `tools/harness_agent.py`,
`tools/orchestrator.py`) remain as compatibility shims.

## Harness hardness (the agent layer)

**1. Scope maps — where to look / where not to look.** Each target can carry a
`scope.yaml` (in-scope/out-of-scope file & function rules with mandatory reasons,
entry points, oracles, known bugs, focus keywords, and a `static` section). `aifuzz
scope` joins those rules with per-function `llvm-cov` coverage **and static
reachability**: a clang-AST engine (`clang -ast-dump=json` per TU: direct calls,
function-pointer/callback references, file-scope dispatch tables, plus inline callers
and dispatch tables from project headers discovered via the depfile; cached by source
path, include dirs, file content, clang version, flags, cache version and transitive
project-header/dependency contents) with a heuristic call-graph fallback (also used
when any TU parse fails partially in `auto` mode), plus external reachability import
(Fuzz Introspector-style JSON / AFL++ `fuzz-reachability` `reached.txt`/`not_reached.txt`
or `reachability.json` v2; Itanium-mangled names are demangled with `c++filt` or a
built-in fallback). It
emits a ranked `look_here` list (unreached, statically reachable in-scope functions,
explainable focus score), an `unreachable` bucket (deprioritized, never hard-rejected),
`already_covered`, `do_not_look` aggregated rules and `static` provenance. Dynamic
coverage is ground truth: a dynamically reached function is never reported unreachable
(`dynamic_static_mismatches`). Explicit `out_of_scope` always wins; with a `scope.yaml`,
harness glue is not target code — a crash rooted in the harness is a harness bug.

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
fix_verified**). Patch scope checks both `---` old and `+++` new paths (and `diff --git`
headers), rejects `/dev/null` creations/deletions, renames/copies, binary patches,
absolute/`..` paths, manifest/scope edits and out-of-scope files, and compares the
actually changed files after `patch -p1` against the checked targets; relative
`fix_patch` paths resolve against the claim base directory. Verdict: `verified |
rejected | out_of_scope | duplicate | error` with levels **L1 reproduced → L2 minimized
→ L3 cross_verified → L4 triaged → L5 fix_verified**; L5 requires L2+ (L4 when AFL++ is
available) plus the fix differential. OOM/timeout/leak, non-deterministic, out-of-scope,
duplicate and fabricated claims are rejected. `scripts/e2e_verify.py` proves positive
and negative cases including L4/L5 and out-of-scope patch rejection.

**3. Semantic / target-fidelity gates.** `aifuzz check` fails a target if declared
`fuzz.target_functions` are not reached, if the harness reaches none of the in-scope
library functions, if `nm` shows a harness object locally defining an in-scope library
symbol, or if the clang-AST semantic audit (`require_checked_returns`,
`require_input_derived`) finds required target-function return values ignored or no
input-derived call. Declaring `target_functions` is fail-closed: skipped/missing
coverage or an unavailable/incomplete AST audit fails the target; `require_*` options
without `target_functions` are rejected by manifest validation. The semantic audit is a
documented heuristic (handles unbraced control bodies, `(void)` casts, comma LHS,
helper-call taint, `memcpy`/string copy, compound assignments, declaration-ID
shadowing and C++ methods; macros/out-params/indirect calls can still evade it).
Coverage is crash-resilient (per-file fallback on crashy corpora, `prof-%m.profraw`
merging) and never silently empty (empty corpus replays an empty input). Two
semantic-oracle demo targets (`semantic_oracle` in C, `python_semantic` in
Python/Atheris) show invariant failures turned into fuzzer-detectable crashes. Triage
keeps `python-exception` crash artifacts and clusters bugs with CASR-inspired
weighted-LCS alignment + complete-linkage similarity (`dedup_key` +
`collision_candidates` remain the exact-dedup layer).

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

**6. Beyond OSS-Fuzz/ClusterFuzz — distributed fabric + content-addressed store.**
`aifuzz coordinator` runs a stdlib HTTP/SQLite coordinator with token auth, worker
registration/heartbeats, leased jobs with expiry/retry/idempotent completion, and a
SHA-256 content-addressed corpus/artifact/PoC store (`aifuzz/corpus_store.py`,
`aifuzz/distributed.py`). `aifuzz worker` leases jobs, runs campaign slices, uploads new
corpus/crash artifacts and reports stats; `aifuzz enqueue`/`aifuzz jobs` manage the
queue; status and Prometheus metrics are exposed (`jobs --status`, `jobs --metrics
[--prometheus]`, or HTTP `/api/v1/metrics?format=prometheus`). The store dedups
identical inputs across workers/targets and can export corpora per target. Default
bind is `127.0.0.1`; use `--host 0.0.0.0` behind a firewall/TLS reverse proxy for remote
workers. A worker needs the same AIFuzz checkout, target sources and toolchain; tokens
are shared secrets (pass `--token`/`AIFUZZ_COORDINATOR_TOKEN`; auto-generated tokens are
printed once and must be reused/passed explicitly after coordinator restart).

**7. Adaptive engine portfolio + benchmark scoring.** `aifuzz fuzz --scheduler adaptive`
uses a deterministic discounted-UCB1 portfolio (`aifuzz/scheduler.py`) to allocate
time slices across libFuzzer/AFL++/honggfuzz from coverage gain, crash yield and
throughput instead of fixed equal allocations. `aifuzz benchmark` runs a YAML/JSON
ground-truth suite (`specs/benchmark_self_test.yaml`) and reports per-target and
aggregate precision/recall/F1, missed/unexpected crash classes, coverage, corpus size,
time-to-first-crash and scheduler allocations.

**8. L6 fix_remediated verification (beyond differential L5).** Targets can declare a
trusted `verify:` manifest section with `functional_tests` (script run from the patched
tree copy against the patched binary with `AIFUZZ_BINARY`/paths in env) and/or
`variant_pocs: true` (bounded deterministic mutations of the verified artifact must
crash the vulnerable build with the same class and be clean 3× on the patched build;
`variant_min` must be >= 1 when enabled). Patched builds must also pass lint and, when
`target_functions` are declared, the semantic target-fidelity audit (prevents stubbing
the harness). Passing the configured L6 checks promotes a verified fix claim to
**L6 fix_remediated**; failing any configured check rejects the fix. See
`harness/examples/l6_demo`.

**9. Rust/cargo-fuzz language adapter.** `language: rust` targets use cargo-fuzz +
libFuzzer/ASan (`aifuzz/rust_adapter.py`): strict manifest validation, lexical lint
(use-alias/wildcard-aware; macros/re-exports are not followed), deterministic temp Cargo
project generation, binary discovery, and validator/build/replay integration. Scope
frames skip Rust std/core/alloc and cargo-registry frames and map the cargo-fuzz copied
source path back to the manifest source, so `verify`/`triage` work for ASan crashes;
coverage and the AFL++ cross-check are skipped, so Rust verification caps at **L2**.
`examples/rust/rust_demo` + `scripts/setup_rust.sh` provide a working planted-bug demo
(set `AIFUZZ_TARGETS_DIRS=examples/rust` for non-`check` commands).

**10. AI fix-remediation loop.** `aifuzz fix-agent` first independently verifies the
crash, then prompts an LLM for a unified-diff patch, submits it to the verifier as a
fix claim, feeds rejection reasons/checks back into the next prompt, and accepts only
verified L5/L6 remediation. Every iteration, patch and verdict is recorded in
`transcript.jsonl` / `fix-result.json`; LLM output is size-capped, verifier `error`
statuses are non-retryable, and target-tree mutation is detected and rejects acceptance.

## Layout

```text
aifuzz/                    Python package (CLI, validator, scope, verify, triage, agent, campaign, MCP)
  cli.py                   unified CLI (`aifuzz ...`)
  validator.py             gates: build / smoke / speed / stability / crash-hunt / lint / coverage
  scope.py                 scope.yaml validation, matching, coverage+static scope map, frame scope check
  static_reach.py          reachability orchestrator (engine auto|clang-ast|heuristic) + external import
  static_ast.py            clang AST reachability engine (calls, callbacks, dispatch tables, cache)
  semantic.py              clang AST harness usage audit (input-derived args, return-value checks)
  rust_adapter.py          Rust/cargo-fuzz language adapter (manifest/lint/build)
  verify.py                independent claim verification (crash/coverage/fix L5/L6) + verdict rendering
  fix_agent.py             AI fix-remediation loop (LLM patch -> verifier L5/L6 -> repair feedback)
  scheduler.py             deterministic discounted-UCB1 adaptive engine portfolio scheduler
  benchmark.py             ground-truth benchmark suite runner + precision/recall scoring
  corpus_store.py          SHA-256 content-addressed corpus/artifact/PoC store
  distributed.py           HTTP/SQLite coordinator, leased job queue, worker + metrics
  dedup.py                 crash_state + dedup_key grouping + stack-hash collision candidates
  cluster.py               CASR-inspired weighted-LCS + complete-linkage stack clustering
  triage.py                crash triage / minimization / dedup / clustering / reports
  bisect.py                git-bisect regression attribution (temporary worktree + build/replay helper)
  regression.py            corpus regression gate (replay corpus, fail on crashes)
  sarif.py                 SARIF 2.1.0 export for triage/regression/verdict/bisect/validator/campaign reports
  sandbox.py               optional bwrap/unshare process-sandbox wrapper + probe (opt-in; host FS read-only caveat)
  agent.py                 LLM harness-generation loop (scope-aware, transcript, verified)
  campaign.py              multi-engine ensemble campaigns
  orchestrator.py          campaign plans with a worker pool
  mcp_server.py            MCP stdio server (JSON-RPC 2.0)
harness/include/           header-only C helpers (fzdata.h)
harness/examples/          planted-bug, structure-aware, semantic-oracle (C) + Python/Atheris targets (+ scope.yaml)
targets/libpng_decode/     real target: instrumented libpng16 decode pipeline (+ scope.yaml)
specs/                     agent target spec + campaign plans
schemas/                   JSON Schemas: claim, scope, verification
scripts/                   setup_wsl.sh, sync_to_wsl.sh, e2e_verify.py
tools/                     legacy CLI shims + agent fixtures
tests/                     pytest suite (unit + integration verification tests)
docs/                      standard, agent harness, workflows, research, validation report, reviews
  validation/              raw Colab evidence: validator/e2e/scope/triage/agent/campaign reports
  reviews/                 full persona + adversarial reviews
.github/workflows/ci.yml   CI: toolchain + Rust, unit/integration tests, e2e, validator, Rust + benchmark smoke, agent loop
Dockerfile                 pinned environment
```

## Validation snapshot

- **Pass 4 final + adversarial review remediation (two simultaneous Colab sessions:
  T4 high-RAM + CPU high-RAM)**: full pytest **372 passed, 0 skipped** on the T4 with
  Rust nightly + cargo-fuzz (local Windows: 356 passed, 16 skipped); full validator
  **20/20 PASS, 0 SKIP** (8 targets incl. `l6_demo`); e2e verification **20/20**
  (L4 + L5 + **L6 fix_remediated** with functional tests + 4 variant PoCs); benchmark
  self-test **score 88.67, precision 1.0, recall 1.0, 2/2 targets, 0 FP/FN**, avg
  time-to-first-crash 1.54 s; adaptive campaign 4 slices (libFuzzer 50.6% / AFL++
  49.4%, 0 slice errors, 1 unique bug); distributed coordinator+worker 2/2 jobs done
  with 147 crash artifacts and 173 corpus blobs; Rust/cargo-fuzz `rust_demo` validator
  **PASS** + verify **L2 in_scope**; AI fix-agent accepted **L6** on iteration 1. Two
  adversarial reviews' findings were remediated (`docs/reviews/pass4_expert_reviews.md`).
  Raw evidence in `docs/validation/p4_*` and `docs/VALIDATION_REPORT.md` §11.3.
- **Pass 3 (Colab T4 high-RAM)**: `aifuzz doctor` READY (clang 18, AFL++, honggfuzz,
  llvm-cov, patch; sandbox probe fails in the Colab container as documented);
  post-remediation `pytest` **183 passed** (0 skipped), full validator **19/19 PASS,
  0 SKIP**, e2e **19/19**, triage clustering + SARIF 2.1.0, regression clean, campaigns
  and three real open-weight LLM agent loops — details in `docs/VALIDATION_REPORT.md`.
- **libpng_decode**: 511 instrumented functions, 233 in scope; seeds alone reach 81
  in-scope functions (97/511 all functions = 19.0%). Clang-AST static reachability:
  11 active TUs parsed, 9 coverage-less TUs skipped with warning (unknown), 403 defined,
  **246 reachable / 157 unreachable**, **0 dynamic/static mismatches**, unreached
  in-scope = 116 reachable-uncovered / 36 unreachable / 0 unknown. `look_here` ranks
  `png_read_filter_row_*`, `png_decompress_chunk`, `png_inflate_read`; write API,
  non-x86 SIMD, setters/getters are in `do_not_look`; unused public APIs
  (`png_read_png`, file/stdio readers, ...) are in `unreachable`.
- **Planting self-tests**: `kv_config` (heap overflow) and `chunked_format` (stack
  overflow) found and classified by libFuzzer, AFL++ and honggfuzz; `kv_config` claim
  verified at **L4** with minimization (18 -> 10 bytes in the final Pass 4 e2e run) and
  AFL++ same-class cross-check; a `fix` claim with an in-scope bounds-check patch
  reaches **L5 fix_verified** (patched build clean 3/3 + seed corpus clean).
- **Real LLM:** Qwen2.5-Coder-3B-Instruct on the T4 generated a libpng simplified-API
  harness accepted on iteration 1 (795 bytes, both target functions reached, both
  return values checked; 97/524 functions, 81/233 in-scope library functions, 0 symbol
  collisions).

## Roadmap

- Language adapters beyond C/C++, Python/Atheris and Rust/cargo-fuzz: Java (Jazzer), Go.
- Binary-only Windows lane (WinAFL/Jackalope) and AFL++ QEMU/Frida mode.
- Cross-host worker deployment with TLS/auth integration and CI worker images with
  default sandboxing.
- Calibrated clustering thresholds on labelled corpora and broader benchmark suites
  (real CVEs/ARVO/MAGMA-style ground truth).
