# Persona & Adversarial Reviews — Synthesis and Remediation

> Date: 2026-12-20. Four fresh-context AI reviewers read the actual repo and CLI and
> wrote independent reviews (full text under `docs/reviews/`): three role-played
> practitioner personas (NEW / MID / VETERAN, grounded in the public practitioner
> research in `docs/research/02_practitioner_workflows.md`) and one adversarial
> verification reviewer. **Honest disclosure:** these are synthetic role-play reviews
> by AI subagents, not live interviews with human professionals. They are paired with
> desk research (90+ primary sources) and empirical validation
> (`docs/VALIDATION_REPORT.md`).

## Reviews

| Reviewer | File | Verdict before fixes |
|---|---|---|
| NEW fuzzer (0–2 yrs, Windows+WSL) | `docs/reviews/persona_new.md` | Pitch understood; setup hardcoded to one machine; dead doc links; no no-clang path; `report` accepted `{}`/claim JSON |
| MID fuzzer (3–7 yrs) | `docs/reviews/persona_mid.md` | Right daily loop; `AIFUZZ_TARGETS_DIRS` ignored by `check`/`fuzz`; stale scope cache with `--corpus`; verifier holes (dead flag, L3 class match, top-frame-only, fixed-bug duplicates, BOM); triage retention/budget gaps |
| VETERAN fuzzer (15+ yrs) | `docs/reviews/persona_veteran.md` | Solid architecture, refused to sign off on "verified": claimant could weaken policy (`replays:1,minimize:false,cross_check:false`); source/scope not pinned; harness code in default scope; top-frame scope false negatives; hash-only dedup; coverage claims not scope-checked |
| Adversarial verification reviewer | `docs/reviews/adversarial_review.md` | Found 1 Critical + 2 High + 9 Medium/Low issues: fake sanitizer text with exit 0 accepted as crash; ASan OOM classified crash-like; malformed JSON-RPC killed MCP server; empty `claimed_frames` substring bypass; stale/poisoned scope cache; triage nondeterministic minimized artifact; vacuous coverage claims; malformed registry fail-open; validation type crashes; path traversal/name-dir mismatch; non-dict claim root crash; L3 ignored class match/rc; CLI fail-open gaps; docs overclaims |

## What was fixed in response

| Finding (source) | Fix | Verification |
|---|---|---|
| Claimant weakens verification (VET, ADV-12) | Policy server-side: replays clamped to >= 3; minimization + cross-check always run; `--no-minimize/--no-cross-check/--allow-unknown-scope` removed from CLI/MCP; `verified` requires L2+; L3 requires same class | unit tests, e2e |
| Fake sanitizer text + rc=0 accepted (ADV-1) | `_crash_evidence`: nonzero exit + structured output required (`SUMMARY: AddressSanitizer`, UBSan runtime+SUMMARY, libFuzzer deadly signal); validator `replay_once` requires rc != 0 + crash class | unit tests, e2e, integration |
| ASan OOM classified crash-like (ADV-2, MID) | OOM markers checked before ASan (`allocator is out of memory`, `AddressSanitizer: out of memory`, etc.) | unit test, e2e |
| MCP dies on malformed JSON-RPC (ADV-3) | params/arguments/method type validation (-32602/-32600), per-message try/except (-32603), serve loop hardened | unit + stdio tests |
| `claimed_frames: [""]` bypass; top-frame-only (ADV-4, VET) | schema rejects empty frames; every claimed source frame compared index-wise (function, file basename, line), runtime frames filtered from both sides | unit tests, integration, e2e |
| Fixed bugs reported as duplicates (MID, VET) | fixed/resolved/closed statuses → `regression_of`, verified as new finding; short prefixes (<12 chars) not fuzzy-matched | unit test |
| Malformed/missing registry fails open (ADV-8) | `RegistryError` → verdict `error`; per-entry validation | unit test |
| Vacuous/invalid coverage claims (ADV-7, VET) | schema requires quantitative descriptor; finite pct in [0,100]; non-negative reached; newly reached functions must be in scope or verdict `out_of_scope` | unit tests, e2e |
| Target/source not pinned (VET) | provenance records manifest/scope/source SHA-256s + sanitizer + policy; source hashes re-checked after verification (change → rejected); dirty tree flagged | unit/integration/e2e |
| Scope: default scope / harness crashes (VET, ADV-9) | default scope has zero in-scope rules (fail-closed); unlisted manifest sources = harness/entry (out of scope); planted examples list `fuzz_target.c` explicitly; agent spec-mode writes explicit scope.yaml | unit tests, e2e |
| Scope false negatives / roles (VET, ADV-9) | frames classified `root/in_scope/harness/out_of_scope/runtime/unparsed`; runtime/sanitizer frames skipped; general frame parser for C++/paths; paths canonicalised (`..` collapsed) | unit tests |
| Scope cache stale/poisoned (ADV-5, MID) | fingerprint includes manifest, scope, source hashes, env.sh, corpus fingerprint, version; failed/empty coverage never cached; cached schema/target validated | unit test |
| Triage: retention/truncation/budget/nondet minimize (MID, ADV-6) | all artifacts retained under `raw/` with SHA-256 and listed; cap sets `truncated_by_cap`; budget checked before each minimize; minimized replay must be deterministic with same class/hash | code + unit/integration |
| Target discovery ignores env roots (MID) | validator + campaign use `common.target_roots()` (`AIFUZZ_TARGETS_DIRS`); safe `find_target_dir` rejects traversal/absolute names | unit tests |
| Manifest/scope validation crashes (ADV-9) | explicit per-element type checks; manifest `name` must equal directory name | unit tests |
| Non-dict claim root / write failures (ADV-11) | non-dict claims rejected with verdict; markdown/text renderers robust; OSError on `--json/--md` → exit 2 | unit + CLI tests |
| BOM / missing claim file (MID) | `utf-8-sig`; missing file returns `error` verdict (exit 2) and still writes JSON | unit + CLI tests |
| Coverage replay on crashy corpus (found in Colab campaign) | batch replay falls back to per-file replay when batch exits nonzero | Colab campaign/scope rerun |
| UX: hardcoded paths, dead links, `report` fallback, list truncation, doctor next step (NEW, ADV-14) | generic quickstart + `sync_to_wsl.sh` derives repo path; docs added (this file, validation report); `report` rejects empty/claim/unknown JSON with exit 2; ellipsis; doctor prints next command + no-clang note | CLI tests + manual |
| libpng scope: SIMD/write API (MID, VET) | `*/intel/*` moved in-scope (compiled x86_64 paths processing attacker data); write API marked out-of-scope for decode harness | scope tests + Colab scope map |
| Docs overclaims (ADV-14) | lint wording softened; default scope/harness, policy, levels, strict frames, manifest name==dir, sanitizer claim documented | doc review |

## Gap-closing pass (after the reviews above)

The gaps named in the first validation report were then closed:

| Gap | What shipped | Verification |
|---|---|---|
| Static reachability missing | `aifuzz/static_reach.py`: heuristic call-graph reachability (direct calls + function-pointer/callback identifiers + file-scope dispatch tables) over manifest sources + `scope.static.source_dirs`; optional external truth via `scope.static.reachability_file` (JSON or AFL++ `fuzz-reachability` `reached.txt`/`not_reached.txt`). Scope map adds `static` provenance, per-function `static_reachable`/`status`, `unreachable` bucket excluded from `look_here`, cache fingerprint includes static inputs. `setup_wsl.sh` keeps libpng source and exports `AIFUZZ_LIBPNG16_SRC`. | unit tests; Colab libpng scope: 397 defined, 211 reachable, 186 unreachable; 98 statically-reachable uncovered vs 26 unreachable in scope; top `look_here` = `png_read_filter_row_*`, `png_decompress_chunk`, `png_inflate_read` |
| Dedup stack-hash only | `aifuzz/dedup.py`: `crash_state` + `dedup_key = sha1(class | normalized top-8 source frames | fault location)`; triage groups by `dedup_key`, reports `dedup.collision_candidates` when one stack hash maps to multiple keys, retains every raw artifact; verifier/known-bug registry match on `dedup_key` and/or stack hash. | unit tests; Colab triage reports |
| No fix-differential / bisect / regression gate | Verifier claim `type: fix` applies `fix_patch` (`patch -p1`) to a target copy, rebuilds, replays artifact 3× clean on patched build → **L5 fix_verified**; `aifuzz bisect` uses `git bisect run` in a temp worktree with endpoint checks and skip-on-build-failure; `aifuzz regression` replays a corpus (exit 1 on crashes). | e2e 18/18 (L5 + bad-patch rejection); pytest integration tests (bisect finds first bad commit in a temp git repo; regression clean vs crash) |
| Vacuous harness / target fidelity | Validator coverage gate: declared `fuzz.target_functions` must be reached; if scope puts library functions in scope at least one must be reached; `nm --defined-only` on harness objects rejects local definitions colliding with in-scope library functions; empty corpus replays an empty input so coverage is never silently skipped; target-level gate failures count as validator failures. Agent prompt/spec supports `target_functions`, `seeds_from`, `seed_gen_from`; `specs/libpng_harness.yaml` added. | pytest integration test (vacuous target fails, good target passes); Colab validator 17/17 + gates; real-LLM libpng spec run (see validation report) |

## Final gap-closing pass (4 parallel worktree agents + fact-check + adversarial review)

| Gap | What shipped (branch/commit) | Verification |
|---|---|---|
| Heuristic static reachability | `aifuzz/static_ast.py` clang-AST engine (per-TU `-ast-dump=json`, direct calls + function-pointer/method refs + file-scope dispatch tables, project headers via `clang -MM` folded into TUs including header inline callers/dispatch tables, cache keyed by source path/include dirs/content/clang-version/flags/cache-version/transitive project-header contents, partial TU failures fall back in `auto` and stay conservative in explicit `clang-ast`), `engine: auto|clang-ast|heuristic`, external `fuzz-reachability` `fun:`/`src:` + `reachability.json` v2 import with demangling, file-aware lookup, dynamic-vs-static consistency override (`dynamic_static_mismatches`, effective unreachable count recomputed) | AST unit tests incl. header dispatch/inline, partial fallback, cache version/corrupt-line guards, fingerprint/lookup/demangle tests; Colab libpng scope refreshed post-remediation (see validation report) |
| No similarity clustering | `aifuzz/cluster.py`: CASR-inspired weighted-LCS alignment (a=0.04, r=0.13) + complete-linkage at threshold 0.7 + same-class-family gate; finite [0,1] threshold validation; runtime-frame bare-name filtering; integrated into triage (`cluster_id`, `clustering` report) | unit tests + triage unit test; corrected per fact-check (`docs/research/04_gap_closing_factcheck.md`) from initial Levenshtein/greedy design |
| Semantic API misuse | `aifuzz/semantic.py` clang-AST harness usage audit (fail-closed when required gate cannot run; unbraced control/void-cast/comma-LHS return-used handling; interprocedural helper taint, copy calls, compound assignments, declaration-ID shadowing, C++ methods); manifest `require_checked_returns` / `require_input_derived` require `target_functions`; semantic-oracle examples `semantic_oracle` (C) and `python_semantic` (Python/Atheris) | unit tests for bypass contexts/taint/C++ methods + fail-closed gate tests; pytest integration (unchecked fails, checked passes); Colab validator both examples PASS; real-LLM libpng spec with required return checks |
| Python/Atheris language adapter | `language: python` in validator: Atheris launcher, strict schema (libfuzzer+python sanitizer only), AST-based Python lint with import-alias resolution, `python-exception` crash class + reversed traceback frames treated as crash-like by triage, `stat::number_of_executed_units` speed parsing, verify/triage/regression support, coverage reported skipped; POSIX `/bin/sh` requirement documented | pytest integration on Colab: `python_semantic` validator lane PASS + crash claim verified L2+; triage unit test; lint alias tests; Python unit tests |
| L5 fix verification too weak | Patch scope checks both `---`/`+++` and `diff --git` paths; rejects `/dev/null` create/delete, rename/copy, binary, absolute/`..` paths, manifest/scope/out-of-scope edits; actual changed files after `patch -p1` must equal checked targets; relative `fix_patch`/artifact/corpus paths resolve against base dir; patched build artifact clean 3/3 **and** >=1 seed replays clean (no-seed fixes rejected); L5 requires L2+ (L4 with AFL++) | unit + integration tests incl. `---`/`+++` mismatch and deletion rejection, relative patch path; e2e 19/19 incl. out-of-scope patch rejection |
| No SARIF export | `aifuzz/sarif.py` SARIF 2.1.0 for triage/regression/verdict/bisect/validator/campaign, valid 4-coordinate regions (`startColumn:1/endColumn:2`), normalized non-empty URIs, partialFingerprints; `--sarif` on verify/triage/regression/bisect/report | SARIF unit tests + CLI tests incl. `report --sarif` on validator report |
| No process sandboxing | `aifuzz/sandbox.py` (bwrap preferred, unshare weaker fallback, probe cache keyed by backend+workdir, fail-closed `AIFUZZ_SANDBOX=require`), `aifuzz sandbox --probe` exits nonzero on failed probe, `doctor` fails under `require` if unusable, replay paths wrapped when `AIFUZZ_SANDBOX=1`, Docker hardening docs, bwrap read-only host-FS/`$HOME`/env caveat documented | unit tests incl. workdir cache and CLI exit codes; Colab probe reality check: bwrap + unshare both `Operation not permitted` in the Colab container (documented; Docker/VM isolation required there) |

Fact-check corrections applied: cluster algorithm changed to weighted-LCS + complete
linkage; external reachability parsers handle real fuzz-reachability formats; AST JSON
instability/incompleteness/location elision/pointer-ID caveats and header-hash cache
keys documented; sandbox claims distinguish bwrap vs unshare and record the Colab
userns failure; semantic audit documented as heuristic/opt-in strict; L5 tightened;
SARIF regions completed.

**Final expert review remediation (2026-12-20):** the fresh-context adversarial review
(`docs/reviews/final_expert_review.md`) found C1 + H1–H5 + M1–M4 + L1; all were fixed
in `main` with regression tests and are traced finding-by-finding in
`docs/reviews/final_expert_review_remediation.md`. Docs were corrected to match the
implemented fail-closed/scope/cache/fingerprint/SARIF/sandbox behavior.

## Pass 4 — beyond OSS-Fuzz/ClusterFuzz (5 parallel worktree agents + 2 Colab sessions)

| Capability | What shipped (branch) | Verification |
|---|---|---|
| Distributed fabric + corpus service | `aifuzz/corpus_store.py` (SHA-256 CAS corpus/artifact/PoC store), `aifuzz/distributed.py` (HTTP/SQLite coordinator, token auth, leased/retried jobs, worker heartbeats, metrics/Prometheus), CLI `coordinator`/`worker`/`enqueue`/`jobs` (`p4-distributed`) | 14 unit tests + review regressions; Colab coordinator + worker: 2/2 jobs done, 147 crash artifacts, 173 corpus blobs, unique bug per target, status/metrics JSON + Prometheus |
| Adaptive engine portfolio + benchmark | `aifuzz/scheduler.py` (deterministic discounted-UCB1), `campaign.py --scheduler adaptive --slice-sec`, `aifuzz/benchmark.py` + `specs/benchmark_self_test.yaml` (`p4-scheduler`) | 57 unit tests; Colab adaptive 1-min kv_config: libFuzzer 66.8% vs AFL++ 33.2% with rewards; benchmark score 88.67, precision/recall 1.0, 2/2 targets |
| L6 fix_remediated verification | `verify.py` + manifest `verify:` (`functional_tests`, `variant_pocs`, counts/timeouts), verification schema L6 (`p4-verify-l6`) | 45 unit tests; Colab e2e 20/20 incl. L6 (functional rc 0, 4 variant PoCs same class/hash clean 3/3 on patched build) |
| Rust/cargo-fuzz adapter | `rust_adapter.py` (manifest/lint/temp Cargo build), `examples/rust/rust_demo`, `scripts/setup_rust.sh`, validator/build/scope wiring (`p4-rust`) | 66 unit tests; Colab T4 with Rust nightly + cargo-fuzz 0.13.2: `rust_demo` validator PASS, ASan heap-buffer-overflow found in 0.2 s, lint clean; scope/verify/triage frame handling fixed after review (max L2) |
| AI fix-remediation agent | `fix_agent.py` (verify crash -> LLM patch -> verifier L5/L6 -> rejection feedback -> transcript/result) (`p4-fix-agent`) | 20 unit tests; Colab end-to-end scripted LLM: accepted L6 iteration 1, patch sha256 recorded, transcript + result JSON |

Pass 4 final verification totals (after two adversarial reviews and remediation, see
`docs/reviews/pass4_expert_reviews.md`): Colab T4 final **372 passed, 0 skipped**;
validator **20/20 PASS, 0 SKIP**; e2e **20/20** (L6 valid variants=4); benchmark
precision/recall 1.0; adaptive 4 slices / 0 errors; distributed 2/2 jobs (147 crash
artifacts, 173 corpus blobs); Rust validator PASS + verify L2 in_scope; fix-agent L6
accepted iteration 1. Evidence: `docs/validation/p4_*`, narrative in
`docs/VALIDATION_REPORT.md` §11.3.

## Remaining open items (accepted, documented)

- **Languages**: C/C++, Python/Atheris and Rust/cargo-fuzz are implemented and tested;
  Java (Jazzer), Go and other language adapters are not implemented. Rust skips
  coverage and AFL++ cross-check (maximum verified level L2).
- **Binary-only / Windows lane**: WinAFL/Jackalope Windows PE adapter and AFL++
  QEMU/Frida binary-only mode are not implemented/tested in this environment.
- **Distributed workers**: HTTP/SQLite coordinator + worker + CAS corpus store are
  implemented and validated on one host (coordinator+worker in one Colab session);
  cross-host deployment needs a reachable coordinator/TLS proxy, and RBAC/remote build
  farm are not implemented. Shared token is not persisted across restarts unless passed.
- **Adaptive scheduler / benchmark**: UCB1 hyperparameters and benchmark weights are
  validated only on short planted-bug self-test suites, not large labelled corpora.
- **L6 / fix-agent**: L6 functional tests are trusted target config and variant PoCs are
  bounded deterministic mutations (not secondary fuzzing); fix-agent was validated with
  a scripted LLM, real-model remediation quality is not benchmarked at scale.
- **Clustering** is CASR-inspired (function-name frames, class gate, threshold 0.7 not
  calibrated on a labelled corpus); not bit-for-bit CASR.
- **Semantic audit** is heuristic; domain oracles/assertions remain ground truth.
  L6 remediation verification (functional tests + bounded variant PoCs) is implemented
  and validated on `l6_demo`; it is evidence-based remediation, not a formal proof.
- **Sandbox wrapper** cannot work where user namespaces are blocked (Colab container
  probe failed); production isolation depends on Docker/VM hardening. Wrapper covers
  read-only replay paths, not builds/campaigns.
- **Assertions / signal-only crashes** still accepted as crash evidence (severity
  medium) when they carry libFuzzer deadly-signal output.
- **Persona reviews are synthetic**; no live human interviews or usage telemetry.

## Sign-off status after all remediation (Pass 3 final)

- **VETERAN:** P0/P1 trust-boundary items are implemented and tested: server-side
  verification policy, source pinning, scope attribution, clang-AST static
  reachability with dynamic-consistency override, L5 fix-differential (in-scope patch
  only + seed regression guard), CASR-inspired clustering, target-fidelity/symbol
  collision/semantic usage gates. "Verified" remains scoped to *reproduced + minimized
  + in-scope + not duplicate* evidence (L2+), never a vulnerability confirmation.
  Remaining non-goals are documented (Java/Go adapters, Windows binary-only lane,
  cross-host TLS/RBAC worker deployment, calibrated clustering/benchmark suites,
  formal semantic fix proofs).
- **MID:** daily loop is usable end-to-end on Colab; Python/Atheris targets, SARIF
  2.1.0 export, clustering, regression gate, bisect and sandbox probe are available.
- **NEW:** setup is distro/path agnostic, no-clang commands documented, dead links
  resolved, first "it is real" demo is `scripts/e2e_verify.py`; Python targets use the
  documented Atheris adapter (`harness/examples/python_semantic`).
- **ADVERSARIAL:** all Critical/High/Medium/Low findings from both adversarial reviews
  fixed and covered by regression tests (final expert review remediation tracked in
  `docs/reviews/final_expert_review_remediation.md`); post-remediation Colab verification
  numbers and raw evidence are recorded in `docs/VALIDATION_REPORT.md` and
  `docs/validation/`. Clang-AST libpng scope was refreshed after the header/cache/
  fingerprint fixes; real-LLM libpng harness acceptance and two campaign coverage-replay
  fixes remain as previously validated.
