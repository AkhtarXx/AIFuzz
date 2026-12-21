# Validation Report — AIFuzz v0.2 Agent Harness (Colab reality check)

> Date: 2026-12-20 (UTC). All heavy runs were executed on Google Colab Pro **T4
> high-RAM** runtimes (8 vCPU, 51.0 GB RAM, ~222 GB free disk, Tesla T4 15,360 MiB,
> Ubuntu 24.04.5, Python 3.13.18, clang 18.1.3, AFL++ 4.09c, honggfuzz built from
> source with clang 18.1.3, llvm-cov/llvm-profdata, GNU patch). Local Windows was used
> only for editing and light unit tests (168 passed, 15 integration tests skipped by
> design). No local fuzzing or heavy compilation was run on the user's PC.
>
> Four Colab passes were run: **Pass 1** validated the agent-harness hardening
> (scope/verify/triage/MCP/agent/campaigns); **Pass 2** validated the gap-closing
> features (static reachability, target-fidelity gates, `dedup_key`, L5
> fix-differential, bisection, regression gate, real-LLM libpng harness); **Pass 3**
> (multi-agent worktrees + fact-check + adversarial review) added the clang-AST
> reachability engine, CASR-inspired clustering, semantic usage audit + oracle demos,
> Python/Atheris adapter, SARIF 2.1.0 export, sandbox wrapper, and tightened L5;
> **Pass 4** added the distributed coordinator/worker + content-addressed store,
> adaptive UCB engine portfolio, benchmark scoring harness, L6 fix_remediated
> verification, Rust/cargo-fuzz adapter, and AI fix-remediation agent, validated
> across two simultaneous Colab sessions (`aifuzz-p4-main` CPU high-RAM and
> `aifuzz-p4-worker` T4 high-RAM). Evidence from all passes is committed under
> `docs/validation/`.

Toolchain was installed with the repo's own `scripts/setup_wsl.sh` (including the
instrumented libpng16 build; the script now also keeps the pristine libpng source at
`~/.aifuzz/src/libpng16` and exports `AIFUZZ_LIBPNG16_SRC` for static reachability, and
installs `patch` for fix-differential verification).

## 1. Test suite — 372 passed (Pass 4 final code + review remediation)

Command: `cd /content/aifuzz && python3 -m pytest tests -q`

Result: **372 passed in 71.48 s** on the Colab T4 final session with Rust nightly +
cargo-fuzz installed (**0 skipped**). Pass 3 post-remediation had 183 passed; Pass 4
adds unit/integration tests for distributed fabric, adaptive scheduler, benchmark,
L6 verification, Rust adapter, fix-agent, integration wiring and adversarial-review
regressions. Local Windows: **356 passed, 16 skipped** (clang/Atheris/Rust integration
tests skip by design). Integration tests build real targets with clang/ASan/Atheris/Rust
and exercise:

* planted `kv_config` crash hunting + positive/tampered claim verification (class/hash/
  SHA mismatch, non-crashing artifact, duplicate registry, out-of-scope frames);
* **fix-differential** `type: fix` claim → L5 verified + bad-patch rejection, including
  relative patch paths and C1 `---`/`+++` mismatch + `/dev/null` deletion rejection;
* **target-function gate**: vacuous harness fails, harness that reaches `target_fn`
  passes;
* **regression gate**: clean `kv_config` seeds pass, crashing input fails;
* **bisection**: temporary git repo with a bug introduced in commit 2 → `aifuzz
  bisect` returns exactly commit 2 as `first_bad` (endpoint checks + `git bisect run`);
* **clang-AST static reachability** (direct calls, callbacks, dispatch tables, project
  header dispatch/inline callers, partial-parse fallback, cache version/corrupt-line
  guards, cache reuse);
* **semantic usage gate** (unchecked return fails, checked return passes; fail-closed
  when coverage skipped/AST unavailable; bypass contexts, helper taint, C++ methods);
* **Python/Atheris target** (`python_semantic` validates + crash claim verified);
  triage keeps `python-exception`; Python lint resolves import aliases;
* **Rust/cargo-fuzz target** (`examples/rust/rust_demo`): cargo-fuzz nightly build,
  ASan heap-buffer-overflow crash, lint and manifest validation through the validator;
* **L6 remediation verification**: functional tests + variant PoCs promoted to L6,
  failure rejection, unchanged L5 path, manifest schema validation;
* **distributed fabric**: token auth, job lease/complete/expiry/retry, corpus/artifact
  dedup, concurrent workers, persistence, metrics, worker fake/real runners;
* **adaptive scheduler + benchmark**: deterministic UCB, reward updates, precision/
  recall/F1 scoring, JSON/Markdown reports;
* **AI fix-agent**: crash pre-verification, patch extraction, rejection feedback,
  L5/L6 acceptance, transcript/result files;
* SARIF export (including validator/campaign `report --sarif`), sandbox wrapper,
  CASR-inspired clustering, external reachability import/demangling, path-traversal
  manifest rejection.

Pass 1 had 94 passed; Pass 2 had 111; Pass 3 pre-remediation had 161; post-remediation
had 183; Pass 4 has **372 passed** (all unit + integration tests, including every
previously skipped clang/Atheris/Rust test on the Colab toolchain).

## 2. End-to-end verification self-test — 20/20 (Pass 4)

Command: `python3 scripts/e2e_verify.py --json /content/p4_e2e.json`

| Check | Result | Observed |
|---|---|---|
| positive_planted_crash | PASS | `status=verified level=L4 class=asan-heap-buffer-overflow` |
| positive_has_provenance | PASS | binary + artifact SHA-256 present |
| positive_minimized | PASS | delta-debugged **18 -> 10 bytes** |
| positive_cross_engine | PASS | AFL++ build 3/3 reproduced, same class |
| reject_wrong_class | PASS | rejected: claimed class != observed |
| reject_wrong_stack_hash | PASS | rejected: claimed hash != observed |
| reject_wrong_sha256 | PASS | rejected: artifact hash mismatch |
| reject_non_crashing_artifact | PASS | rejected: class=unknown, rc=0 |
| detect_duplicate_known_bug | PASS | status `duplicate` (registry KNOWN-E2E) |
| reject_missing_artifact | PASS | rejected: artifact not found |
| reject_out_of_scope_crash | PASS | status `out_of_scope` (harness-only scope fixture) |
| reject_non_deterministic | PASS | rejected: 6/10 replays crashed |
| reject_oom_as_crash | PASS | rejected: observed class=oom |
| **positive_fix_differential** | PASS | `status=verified level=L5` - patch applies, patched build clean 3/3 + seed corpus clean |
| **reject_bad_fix_patch** | PASS | rejected: patched build still crashes (3/3) |
| **reject_out_of_scope_fix_patch** | PASS | rejected: patch modifies out-of-scope/forbidden file README.md |
| **positive_fix_remediated_l6** | PASS | `status=verified level=L6 functional=True variants=True valid=4` - parser.c patch + functional test + 4 variant PoCs clean (3/3 fixed) |
| positive_coverage_claim | PASS | verified +1 newly reached in-scope function (1 -> 2, 100%) |
| reject_fabricated_coverage | PASS | rejected: claimed delta 5 != measured 1 |
| reject_no_coverage_gain | PASS | rejected: delta 0 |

## 3. Full validator — 20/20 PASS, 0 SKIP (Pass 4)

Command: `python3 -m aifuzz check --crash-timeout 30 --smoke-box 20 --json /content/p4_validator.json`
Result: exit 0, **PASS 20 FAIL 0 SKIP 0** across 8 targets; every coverage target's gate `ok: true`.

| Target | Lanes (engine/sanitizer) | Coverage (seeds, all functions) | Gate / notes |
|---|---|---|---|
| chunked_format | libfuzzer, aflplusplus, honggfuzz / address (3) | 63.2% (12/19) | planted stack-buffer-overflow found by all 3; gate ok |
| kv_config | libfuzzer, aflplusplus, honggfuzz / address (3) | 23.5% (4/17) | planted heap-buffer-overflow found by all 3; gate ok |
| **l6_demo** | libfuzzer / address (1) | 100.0% (2/2); `target_functions: parse_packet` reached | parser.c target bug + fuzz_target.c harness; semantic audit available; L6 remediation demo (functional test + variant PoCs); crash found; lint clean; gate ok |
| python_semantic | libfuzzer / python (1) | coverage skipped (Atheris) | semantic-oracle AssertionError -> `python-exception` crash found; lint clean; gate ok |
| semantic_oracle | libfuzzer / address (1) | 50.0% (9/18) | round-trip oracle failure -> `asan-SEGV` crash found; gate ok |
| semver | libfuzzer, aflplusplus, honggfuzz / address+undefined (6) | 18.8% (3/16) | clean; gate ok |
| structure_demo | libfuzzer / address+undefined (2) | 37.5% (6/16) | custom mutator invoked; gate ok |
| libpng_decode | libfuzzer, aflplusplus, honggfuzz / address (3) | 19.0% (97/511) | instrumented libpng16; in-scope library functions 81/233 reached; symbol collisions 0; gate ok |

Coverage JSON now carries `scope`, `target_functions`, `target_fidelity`
(`harness_objects`, `harness_defined_symbols`, `symbol_collisions`,
`symbol_check_available`) and `gate` for every target. A target-level gate failure is
counted as a validator failure (exit 1) even when all engine lanes pass.

## 4. Scope maps — dynamic + static reachability (final code)

Command: `python3 -m aifuzz scope --target libpng_decode --refresh --json /content/scope_libpng3.json`

* Coverage: 511 instrumented functions, **233 in scope** (81 reached, 152 unreached,
  34.8% in-scope coverage on seeds), 278 out of scope; 16 out-of-scope functions reached.
* **Static reachability — clang AST engine (post-remediation)**: 11 active
  libpng/harness translation units parsed; 9 TUs with no coverage functions (e.g.
  `pngpread.c`, intel/helper files not pulled into the linked binary or folded into
  other TUs) are skipped with an explicit warning and treated as unknown, **403 defined
  functions, 246 statically reachable, 157 statically unreachable**, confidence
  `high (clang AST)`, `dynamic_static_mismatches: []` (every dynamically reached
  function is statically reachable), 0 unknown, `partial: false`. Engine `auto` selects
  `clang-ast`; scope run 2 s with cache. Project headers discovered via `clang -MM` are
  folded into TU ASTs (header inline callers/dispatch tables contribute edges) and the
  cache key includes source path, include dirs, flags, clang version, cache version and
  transitive dependency contents.
* Unreached in-scope breakdown: **116 statically reachable-uncovered**, 36 statically
  unreachable, 0 unknown. (Pass 2 heuristic had 98/26/28 and 9 dynamic/static
  mismatches; Pass 3 AST removes the mismatches and unknown bucket; pre-remediation
  Pass 3 reported 20 TUs/422 defined/176 unreachable before coverage-less TUs were
  skipped explicitly.)
* Top `look_here`: `png_read_filter_row_paeth_1byte_pixel` (65.0),
  `png_read_filter_row_paeth_multibyte_pixel` (65.0), `png_read_filter_row` (62.2),
  `png_read_filter_row_avg` (61.6), `png_read_filter_row_sub` (60.8),
  `png_read_filter_row_up` (60.2), `png_decompress_chunk` (57.0),
  `png_inflate_read` (57.0) - all `static_reachable: true`,
  `status: reachable_uncovered` (+5 static bonus in the explainable score).
* `unreachable` bucket (deprioritized, not in `look_here`): `png_read_rows`,
  `png_image_begin_read_from_file`, `png_read_end`, `png_read_image`, `png_read_png`,
  `png_image_begin_read_from_stdio`, `png_start_read_image`, ... (public APIs not
  exercised by the simplified in-memory decode harness).
* `do_not_look`: write API (108 functions), `png_set_*` (84, 14 reached), `png_get_*`
  (85, 1 reached), non-x86 SIMD (0 in this build), tests/contrib (0), harness entry (1).
* External reachability import is supported (`static.reachability_file`: JSON
  `{reachable, unreachable}` or AFL++ `fuzz-reachability` dir with
  `reached.txt`/`not_reached.txt`) and covered by unit tests.
* Crashy-corpus coverage fallback still verified: `aifuzz scope --target chunked_format
  --corpus <minimized campaign corpus>` → 19 functions, 6 in scope, **6 reached (100%)**.

## 5. Crash triage with `dedup_key`

Command: `aifuzz triage --target kv_config --artifacts ~/.aifuzz/work/targets/kv_config/artifacts-libfuzzer-address --json ... --md ...`

* 1 artifact → 1 unique bug, `asan-heap-buffer-overflow`, stack `a8a67a2ce788a00d`,
  **dedup key `490aa3d22bd184ca`**, severity **high**, scope **IN** (root frame
  `fill_buffer`, `fuzz_target.c:42`, source `buf[i] = (char)(i & 0xff);`), minimized
  22 -> 10 bytes (`eaefa751c0d7ed53`), raw artifact retained under
  `raw/0000-e47904bf80796bbd.bin`.
* Dedup report: `1 dedup-key groups vs 1 stack-hash groups | collision candidates: 0`;
  grouping method = class + normalized top-8 source frames + fault location. Unit
  tests cover path/address/BuildId normalization, deeper-frame differences and
  synthetic stack-hash collision candidates.
* Stack-similarity clustering (Pass 3): `1 stack-similarity cluster(s) (threshold 0.7)`,
  cluster id `C-211b9de43abf`; method = CASR-inspired weighted-LCS + complete linkage
  (same-class-family gate).
* SARIF 2.1.0 export from the same triage: `version 2.1.0`, 1 result, rule
  `asan-heap-buffer-overflow`, region `startLine 42 / endLine 42 / startColumn 1 /
  endColumn 2`, partialFingerprints `aifuzzStackHash/v1` + `aifuzzDedupKey/v1`;
  regression SARIF export validated too (`reg_clean.sarif`, 0 results clean). Post-
  remediation `aifuzz report --input validator_report.json --sarif` also works:
  `validator_report.sarif` is SARIF 2.1.0 with 19 `aifuzz-validator` results and
  normalized URIs (`aifuzz://unknown` where validator targets have no artifact path).

## 6. Regression gate (`aifuzz regression`)

* Clean corpus (`harness/examples/kv_config/seeds`, 2 files): exit 0,
  `PASS (clean)`, 2 clean, 0 crashes.
* Crashing input (`repeat=1000\n`): exit 1, `FAIL (regressions found)`, 1 unique crash
  `asan-heap-buffer-overflow`, stack `a8a67a2ce788a00d`, dedup key `490aa3d22bd184ca`.

## 7. Real LLM harness-agent loops (T4 GPU, Qwen2.5-Coder-3B-Instruct)

Model: `Qwen/Qwen2.5-Coder-3B-Instruct` fp16 on the Colab T4 (`transformers`,
temperature 0.2, max 1200 tokens, stdin->stdout wrapper).

**Pass 2 — real target with target-fidelity gate (`specs/libpng_harness.yaml`)**:

Command: `python3 -m aifuzz agent --spec specs/libpng_harness.yaml --llm-command 'python3 /content/llm_local.py' --workdir /content/agent-libpng --crash-timeout 20 --max-iterations 3 --scope-target libpng_decode`

Result (Pass 3, with `require_checked_returns` for both target functions): **accepted on
iteration 1**, candidate 795 bytes, generation 20.1 s. Post-remediation re-validation of
the same generated harness (`aifuzz check --targets /content/agent-libpng/agent-targets
--target libpng_llm`) also **PASS**: semantic audit `available: true`, both target
functions called once with `return_checked_calls: 1` / `return_ignored_calls: 0`,
coverage 97/524 (18.5%), gate ok (report refreshed as
`docs/validation/agent-libpng/hcheck-report.json`). The generated harness calls
`png_image_begin_read_from_memory` and `png_image_finish_read` and checks both return
values (semantic audit: `call_count 1`, `return_checked_calls 1`,
`return_ignored_calls 0` for each; `no_input_derived_call` for `png_image_finish_read`
recorded as a non-fatal diagnostic because `require_input_derived` is false — the
expected heuristic false positive since the output buffer comes from
`malloc(PNG_IMAGE_SIZE(image))`). Validator gates: build/smoke/speed/stability/lint
PASS; coverage 97/524 all functions (18.5%), target_functions both reached, scope
library in-scope 81/233 reached, symbol collisions 0, gate ok. (Pass 2's first run with
the same spec produced 661 bytes / 23.79 s before the return-check requirement.)

**Pass 1 — spec-mode demo (`specs/agent_demo.yaml`)**: accepted on iteration 1 in
21.37 s, 668 bytes, 135,621 exec/s, stability delta 0; honest caveat at the time:
the harness was semantically loose and coverage was skipped for empty corpus. Pass 2
changed empty-corpus coverage to replay an empty input, so coverage/target gates are
never silently skipped.

## 8. Ensemble campaigns + orchestrator (Pass 1; code unchanged for campaigns)

First 14-minute orchestrated run (`specs/colab_campaigns.yaml`, parallel 2, all three
engines, shared corpus, crash dedup across engines):

| target | duration | corpus (minimized) | coverage (all fns) | unique bugs |
|---|---|---|---|---|
| libpng_decode | 10 min | 313 | 26.6% (136 fns) - up from 19.0% / 97 fns on seeds | 0 |
| structure_demo | 4 min | 31 | 37.5% (6 fns) | 0 |
| chunked_format | 4 min | 70 | 0.0%* | 4 (incl. `asan-memcpy-param-overlap` found by AFL++) |
| kv_config | 4 min | 141 | 23.5% (4 fns) | 1 (790 libFuzzer + 15 AFL++ + 1300 honggfuzz raw crash files -> 1 unique) |

\* Exposed the crashy-corpus coverage bug; fixed (`_coverage_export` per-file fallback
+ `prof-%m.profraw` merging). Final short plan (`specs/final_campaigns.yaml`): exit 0;
chunked_format 5 -> 4809 -> 66 minimized corpus, 4 unique bugs; kv_config 1 unique bug
(184 + 16 + 257 raw crash files -> 1); structure_demo 37.5%, 0 bugs; scope rerun on
the minimized chunked corpus reported 6/6 in-scope functions reached.

## 9. Reviews and remediation

Four fresh-context reviewers wrote independent reviews under `docs/reviews/` (NEW,
MID, VETERAN personas + adversarial verification reviewer). All Critical/High findings
and the Medium/Low soundness issues were fixed and covered by tests; mapping in
`docs/PERSONA_REVIEWS.md` (including the gap-closing pass table). Highlights:

* verification policy is server-side (claimants cannot disable minimization/cross-check
  or lower replays below 3); `verified` requires L2+; `fix` claims reach L5;
* strict crash evidence (nonzero exit + structured sanitizer output; fake ASan text
  with exit 0 and ASan OOM rejected);
* strict frame-sequence matching, runtime frame roles, harness sources out of scope by
  default, canonicalized paths, scope cache fingerprint includes corpus + sources +
  static inputs;
* source/manifest/scope hashes + stability check, fixed-bug regressions, fail-closed
  registry, coverage claims require in-scope newly reached functions;
* MCP malformed-message hardening, triage artifact retention/truncation/budget, target
  discovery via `AIFUZZ_TARGETS_DIRS`, manifest name==directory, BOM/missing-file
  verdicts, CLI fail-closed report/verify handling, generic quickstart;
* gap-closing pass: static reachability (heuristic + external import), `dedup_key`
  collision candidates, L5 fix-differential, `bisect`, `regression`, target-function/
  symbol-collision fidelity gates, empty-corpus coverage measurement.

## 10. Reproduce

```bash
# on Colab/Linux with toolchain installed (scripts/setup_wsl.sh):
cd /content/aifuzz
python3 -m aifuzz doctor
python3 -m pytest tests -q
python3 scripts/e2e_verify.py
python3 -m aifuzz check --crash-timeout 30 --smoke-box 20
python3 -m aifuzz scope --target libpng_decode --refresh
python3 -m aifuzz triage --target kv_config --artifacts ~/.aifuzz/work/targets/kv_config/artifacts-libfuzzer-address --md triage.md
python3 -m aifuzz regression --target kv_config --corpus harness/examples/kv_config/seeds
python3 -m aifuzz agent --spec specs/libpng_harness.yaml --llm-command 'python3 /content/llm_local.py' --scope-target libpng_decode
python3 -m aifuzz orchestrate --plan specs/final_campaigns.yaml --workdir /tmp/campaigns --cov-sample 1
```

Raw evidence in `docs/validation/`: Pass 4 files `p4_validator_report.json`,
`p4_e2e_report.json`, `p4_adaptive_campaign.json`, `p4_benchmark.json`/`.md`,
`p4_fix_agent_result.json`/transcript/patch, `p4_rust_validator.json`,
`p4_rust_verify_result.json`, `p4_pytest_colab.log`, `p4_distributed_summary.json`/
jobs/worker log/enqueue/metrics.prom; Pass 3 files
`validator_report.json`, `validator_report.sarif`, `e2e_report.json`,
`scope_libpng.json`, `triage_kv.md`/`triage_kv.json`/`triage_kv.sarif`,
`reg_clean.json`/`reg_clean.sarif`/`reg_bad.json`, `agent-libpng/` (agent result,
transcript, generated harness, validator report), `agent-real/` (Pass 1 agent_demo),
`campaigns_final/aggregate_report.json`, `final_campaign.log`.

## 11. Pass 3 — multi-agent worktrees, fact-check, sandbox reality check

* Four parallel worktree agents implemented isolated modules (branches `gap/ast`,
  `gap/cluster`, `gap/report`, `gap/semantic`), merged into main; a fifth research
  agent fact-checked the designs against primary sources
  (`docs/research/04_gap_closing_factcheck.md`) and corrections were applied
  (weighted-LCS + complete-linkage clustering instead of Levenshtein/greedy; external
  fuzz-reachability `fun:`/`src:` + `reachability.json` v2 parsing; AST JSON
  instability/location-elision/header-hash caching documented; L5 all-patched-files
  in-scope + seed guard; SARIF 4-coordinate regions; sandbox bwrap-vs-unshare limits).
* Python/Atheris adapter validated on Colab: `python_semantic` target PASS + crash
  claim verified L2+; Atheris 0.1.x installed on Python 3.13; `python-exception` crash
  class with reversed traceback frames; lint/speed/coverage-skip behavior verified.
* Sandbox probe on Colab: `unshare` and `bwrap` both failed with
  `Operation not permitted` (container blocks user namespaces) — wrapper is therefore
  unit-tested and opt-in, and production isolation relies on Docker/VM hardening as
  documented; no overclaim of sandboxing on Colab.
* Adversarial expert review of the final code: see `docs/reviews/final_expert_review.md`.
  Its findings (C1, H1–H5, M1–M4, L1) and doc corrections were all remediated with
  regression tests; finding-by-finding trace in
  `docs/reviews/final_expert_review_remediation.md`. Post-remediation Colab reality
  check: `pytest` **183 passed** (0 skipped), e2e **19/19**, full validator **19/19
  PASS, 0 SKIP**, libpng clang-AST scope refreshed (11 active TUs, 9 coverage-less TUs
  skipped with warning, 403 defined / 246 reachable / 157 unreachable, 0 unknown,
  0 dynamic/static mismatches), triage clustering + SARIF 2.1.0 (valid 1-char regions,
  normalized URIs), regression clean, and `report --sarif` on the validator report
  (19 `aifuzz-validator` results). Sandbox CLI reality check on the Colab container
  (which blocks user namespaces): `aifuzz sandbox --probe` exits **1** with
  `bwrap: Creating new namespace failed: Operation not permitted`, and
  `AIFUZZ_SANDBOX=require aifuzz doctor` exits **1** with
  `NOT READY (AIFUZZ_SANDBOX=require but sandbox unusable)` (default `doctor` treats
  the sandbox as optional).

## 11.3 Pass 4 — beyond OSS-Fuzz/ClusterFuzz (multi-worktree + multi-Colab)

Five parallel worktree agents implemented isolated modules on branches from
`f36fec1`; all were reviewed/merged into `main` and integrated with CLI/tests/docs:

| Branch | Module(s) | Verification |
|---|---|---|
| `p4-distributed` | `corpus_store.py`, `distributed.py` (HTTP/SQLite coordinator, leased jobs, worker, metrics) | 14 unit tests + review regressions; Colab coordinator+worker run: 2/2 jobs done, 0 failed, 173 corpus blobs (8,929 B), 147 crash artifacts (10,457 B), 1 unique bug per target (kv_config coverage 23.5%, chunked_format 63.2%), 40 s each; `jobs --status`/`--metrics`/`--prometheus` verified |
| `p4-scheduler` | `scheduler.py`, `benchmark.py`, `campaign.py --scheduler adaptive` | 57 unit tests + review regressions; Colab adaptive campaign (kv_config, 1 min, slice 15 s): 4 slices, libFuzzer 30.37 s / 50.6% (mean reward 0.4254) vs AFL++ 29.63 s / 49.4% (mean reward 0.4218), 0 slice errors, 11 synced inputs, 1 unique asan-heap-buffer-overflow; benchmark self-test: **score 88.67, precision 1.0, recall 1.0, 2/2 targets, 0 FP/FN**, avg time-to-first-crash 1.536 s, 100.5 s wall, schema `aifuzz.benchmark.v1` |
| `p4-verify-l6` | `verify.py` L6 fix_remediated + `validator.py` `verify:` schema + verification schema | 45+ unit tests; Colab e2e `positive_fix_remediated_l6` PASS: parser.c fix, functional test rc 0, 4 variant PoCs crash vulnerable build with same class/stack hash and clean 3/3 on patched build; patched lint/semantic gates active |
| `p4-rust` | `rust_adapter.py`, `examples/rust/rust_demo`, `scripts/setup_rust.sh` | 66 unit tests; Colab T4 with Rust 1.103 nightly + cargo-fuzz 0.13.2: validator `rust_demo` **PASS** (build 20.0 s, ASan heap-buffer-overflow found in 0.2 s, lint clean, coverage skipped); verify claim **verified L2** with scope `in_scope` (root `process_input`, `/rustc/` and cargo-registry frames skipped; AFL++ cross-check skipped) |
| `p4-fix-agent` | `fix_agent.py` (AI patch loop + verifier gate) | 20 unit tests + review regressions; Colab end-to-end with committed scripted LLM fixture: accepted on iteration 1, `L6 fix_remediated`, patch sha256 `0c130f02...`, functional tests + 4 variant PoCs passed, transcript + result JSON written |

Two simultaneous Colab sessions were used for the final post-review revalidation:
`aifuzz-p4-final` (T4 high-RAM: full pytest **372 passed**, benchmark, Rust validator +
L2 verify) and `aifuzz-p4-aux` (CPU high-RAM: validator **20/20**, e2e **20/20**,
adaptive campaign, distributed coordinator+worker, fix-agent L6). The earlier Pass 4
run used `aifuzz-p4-worker` + `aifuzz-p4-main`; all evidence under `docs/validation/p4_*`
was refreshed by the final run. Two fresh-context adversarial reviews of the first
Pass 4 commit found 3 High/8 Medium/5 Low (security) plus integration gaps; all were
remediated with regression tests and documented in `docs/reviews/pass4_expert_reviews.md`.

## 12. Honest remaining gaps (after Pass 3 + remediation + Pass 4)

* **Languages**: C/C++ (clang/AFL++/honggfuzz), Python/Atheris, and Rust/cargo-fuzz
  are implemented and validated; Java (Jazzer), Go and other adapters are not. Rust
  coverage measurement and AFL++ cross-check are skipped (maximum verified level L2;
  Rust scope frames skip std/core/alloc/cargo-registry and map copied source paths).
* **Binary-only / Windows lane**: WinAFL/Jackalope PE targets and AFL++ QEMU/Frida
  binary-only mode are not implemented/tested here (Linux/Colab environment).
* **Distributed fabric**: HTTP/SQLite coordinator + worker pool + content-addressed
  store are implemented and validated on one host (coordinator + one worker in the same
  Colab session); cross-host deployment requires a reachable coordinator/TLS reverse
  proxy, and there is no RBAC/multi-tenant auth or remote build farm yet. Shared token
  auth is not persisted across coordinator restarts unless the token is passed again;
  workers need the same checkout/targets/toolchain. `worker --once` leases one job and
  exits; `jobs --metrics --prometheus` exposes metrics.
* **Adaptive scheduler / benchmark**: UCB1 and the self-test benchmark are validated on
  short planted-bug suites; hyperparameters and scoring weights are not calibrated on
  large labelled corpora or real-world CVE suites yet.
* **L6 / fix-agent**: L6 adds functional tests + bounded variant PoCs on top of L5 and
  is validated on the `l6_demo` fixture; it is still evidence-based remediation, not a
  formal proof, and variant mutation is bounded (not secondary fuzzing). The fix-agent
  loop was validated with a scripted LLM on Colab; real-model remediation quality is
  not benchmarked at scale.
* **Static reachability**: clang AST engine is high-confidence but not a sound
  over-approximation (indirect/computed calls, unparsed/partial TUs, skipped TUs with no
  coverage functions, missing sources → unknown; project headers are included via
  `clang -MM` depfiles, system headers excluded). External `reachability_file` remains
  the strongest option; "unreachable" is never proof.
* **Semantic audit** is heuristic and fail-closed when declared gates cannot run
  (`target_functions`, `require_checked_returns`, `require_input_derived`); domain
  oracles/assertions remain ground truth (see the two semantic-oracle demo targets).
  `no_input_derived_call` false-positives on derived buffers (observed in the LLM
  libpng harness) and is diagnostic unless requested; macros/out-params/indirect calls
  can still evade the heuristic.
* **Clustering** is CASR-inspired (function-name frames, class gate, threshold 0.7 not
  calibrated on labelled corpora), not bit-for-bit CASR.
* **Fix-differential L5** checks both patch sides, rejects `/dev/null`/rename/copy/
  binary/unsafe paths, requires the actual changed file set to match in-scope targets,
  artifact clean 3/3 and >=1 seed clean, but has no functional-test suite or variant-PoC
  remediation (AIxCC/ARVO practice); `bisect` requires target files to live in git.
* **Sandbox wrapper** requires user namespaces; the Colab container blocks them
  (`bwrap`/`unshare` probes `Operation not permitted`). Wrapper is opt-in for read-only
  replay; bwrap's read-only root bind still exposes host `$HOME`/environment, so it is
  not a secret-isolation boundary; production isolation relies on Docker/VM hardening.
* **Persona reviews are synthetic AI role-plays** grounded in public sources, not live
  human interviews; the adversarial reviewer is also a fresh-context AI subagent.
* Colab connection was intermittently flaky; all final numbers above are from clean
  post-fix runs (evidence files committed).
