# 03 — Scope, Harness Quality, and Verifiable Claims

AIFuzz already gates harnesses on build, smoke, speed, stability, crash-hunt, lint, and coverage. The next layer is **harness hardness**: telling an LLM agent where to look and where not to look, and making every bug claim machine-checkable. The governing rule is simple: static reachability says what is *possible*, runtime coverage says what *happened*, and an oracle says whether a bug is *observable*. None of the three is ground truth alone.

## 1. Reachability and scoping

Fuzz Introspector combines a static call graph with runtime coverage. For every function it reports the number of fuzzers that reach it, its complexity, reachable complexity, and "total unreached complexity"; for a harness it separates functions that are reachable from those that are not, and its optimal-target analysis focuses on "code that is currently not hit by any fuzzers" while selecting reachable functions with "minimum overlap" [S1][S2]. Its call trees are explicitly approximate: "calltress are not perfect and often approximations" and indirect calls are mostly unresolved [S3]. AFL++ supports the same idea at instrumentation time: partial instrumentation "helps to focus the fuzzer on the important parts of the program, avoiding undesired noise and disturbance by uninteresting code being exercised" through `AFL_LLVM_ALLOWLIST` / `AFL_LLVM_DENYLIST` [S4]. Its `fuzz-reachability` tool computes `reached.txt` / `not_reached.txt` from the fuzz entry point and is deliberately an over-approximation: "Over-reporting is expected; under-reporting is a bug" [S5].

Google's fuzzing guidance explains why narrow scope matters: "Usually, the narrower the target the better", large APIs should be split into multiple targets, and "Avoid linking unreachable code into your fuzz target" [S6]. For multi-part inputs, split into independent sub-inputs and prefer one target per processing mode [S7]. OSS-Fuzz measures coverage by replaying the corpus aggregated by OSS-Fuzz through an instrumented build, supports `-ignore-filename-regex=...` to exclude irrelevant paths, and recommends a seed corpus that is "a minimal set of inputs that provides maximal code coverage" [S8][S9]. `llvm-cov export` provides the machine-readable truth: JSON exports "regions, functions, branches, expansions, and summaries"; each function object carries `name`, `count`, `filenames`, and `regions` [S10][S11]. A local clang 21.1.8 check confirmed `type: llvm.coverage.json.export`, `version: 3.0.1`, and function keys `branches/count/filenames/mcdc_records/name/regions`; a `static` function appeared as `t.c:helper`, so normalize names (demangle, strip `file:` prefixes) when joining with source symbols.

LLM harness pipelines already consume this signal. OSS-Fuzz's target-generation workflow says Fuzz Introspector "identifies an under-fuzzed, high-potential, portion of the target project's code", notes that many fuzz blockers come from "deficiencies in existing targets", and checks that a generated target actually contains "a call to the requested function to test" [S12]. OSS-Fuzz-Gen evaluates targets on compilability, runtime crashes, runtime coverage, and coverage diff, where coverage is "based on the code linked against the fuzz target, not the whole project", and retries build fixes up to five times [S13][S14]. Fuzz4All is LLM-driven *input* generation rather than call-graph target selection, but it reports higher coverage than language-specific fuzzers and 98 bugs (64 confirmed); a study of LLM fuzz drivers warns that LLMs struggle with "APIs with intricate specifics" and calls for "integrating semantic oracles to facilitate logical bug detection" [S18].

**Where to look:** in-scope code that is statically reachable from an entry point, not yet covered (or has low region coverage), and has high undiscovered complexity or focus-keyword hits. **Where not to look:** test/fuzz scaffolding, third-party/vendor code, generated/build artifacts, platform code not compiled into this target, statically unreachable/dead code, trivial getters/setters/wrappers, and already-saturated covered code. Reachability tools over-approximate, so "unreachable" justifies deprioritizing but is not proof of dead code; missed indirect calls make it a possible false negative.

## 2. Harness quality beyond coverage

Coverage alone does not tell whether a harness can *detect* a bug. A hardened harness is judged on:

- **Oracle strength.** Sanitizers (ASan/UBSan/MSan), assertions, differential testing, and semantic invariants. AFL++ lists non-crash oracles that call `abort()` on divergent outputs, unstable repeated decoding, failed round-trips, or inconsistent decompression [S15]. Magma instruments real bugs with oracles that record bugs "reached (buggy code executed) and triggered (fault condition satisfied by input)"; its build mode 3 excludes bugs and includes fixes "to test if a discovered crash is true or a false positive" [S17]. Magma also notes "A bug may not always manifest as a crash" [S17]. libFuzzer recommends running with "all sanitizers to detect most bugs on the spot" [S16].
- **Sensitivity / non-vacuity.** A harness must do something with the bytes "using the API under test" [S6]. OSS-Fuzz's LLM workflow explicitly rejects targets that do not call the requested function [S12]. In AIFuzz, require the target function's `llvm-cov` count >0 on seeds and input-dependent branches exercised; a harness that parses nothing and returns 0 fails sensitivity even if it compiles and is fast.
- **Determinism and stability.** A good target "must be as deterministic as possible"; non-determinism makes fuzzing inefficient [S6][S16]. Two identical-seed runs must produce the same coverage/features, and AFL++ stability should stay high; flaky crashes must not be promoted.
- **Speed and resource limits.** Google cites ~1,000 exec/s per core as typical (10,000+ lightweight; <10 exec/s is "probably doing something wrong") and <1.5 GB RAM as a 2019 guideline [S6]. libFuzzer enforces `-rss_limit_mb`, `-malloc_limit_mb`, and `-timeout`; AFL++ recommends `-m` and `-t` [S16][S15]. FuzzBench expects a libFuzzer-compatible `LLVMFuzzerTestOneInput` and a self-contained `$OUT` with no dependencies outside it [S25].
- **Corpus, dictionary, and dead seeds.** OSS-Fuzz calls the ideal corpus "a minimal set of inputs that provides maximal code coverage" [S8]. `afl-cmin` removes inputs that "do not produce a new path/coverage"; libFuzzer's `-merge=1` minimizes while preserving coverage [S15][S16]. A dead seed is one whose removal changes no coverage/feature set; measure leave-one-out deltas and flag dictionary tokens that never appear in accepted paths.
- **Fault injection / known-bug detection.** Score whether a harness triggers a known oracle: reinserted bugs with canaries (Magma), reproducible vulnerable/fixed pairs (ARVO), or AIFuzz planted bugs. Magma front-ports real bugs and adds ground-truth instrumentation [S17]; ARVO provides 6,100+ real-world vulnerabilities with vulnerable/fixed environments [S19].

Crash rate alone is a poor metric. FalseCrashReducer found that across 1,555 OSS-Fuzz-Gen benchmarks, 4,835 crashes were produced and "70% of which were marked false positives"; context-based validation of whether a crash is feasible from program entry points "cut reported crashes by more than half" [S20]. OSS-Fuzz likewise warns that crashes happening immediately in a generated target often indicate a miscalled API [S12].

## 3. Static-analysis options and pragmatic design

| Option | Pros | Cons / cost |
|---|---|---|
| `clang -Xclang -ast-dump=json -fsyntax-only` | Semantic definitions, `loc`/`range`, nested calls; uses installed clang + project flags | Format has "no implied stability" across clang majors [S21]; includes all headers (4-line C file → 556 KB locally); per-TU, no cross-TU resolution; indirect calls unresolved; slow on large TUs |
| `llvm-cov export` | Authoritative runtime counts, function names, regions, branches, summaries [S10][S11]; easy JSON | Needs instrumented build + corpus + `.profdata`; only sees instrumented/linked code; static names/mangled names need normalization; no static unreachable info |
| `nm` / `objdump` | Very fast; symbol table proves defined/undefined symbols; objdump can inspect calls [S22] | No source locations or types; stripped binaries lose local names; disassembly parsing is architecture-specific and slow |
| Universal Ctags (`--output-format=json`) | Fast, no build needed; tags with `name`, `path`, `line`, `kind`, `scope`, `signature`; JSON Lines [S23] | Heuristic parser; macro-heavy C++ can confuse it; no call graph; misses some templates/conditionals |
| Source regex | Zero dependency, instant; good for path exclusions/focus keywords | Brittle to comments/macros/formatting; never use alone for boundaries or reachability |

**Recommended design for the Python tool:** build a function-level `scope_map.json` in five stages. (1) Load `scope.yaml` and enumerate TUs from `compile_commands.json`, excluding out-of-scope paths. (2) Inventory functions with ctags JSON Lines, cross-checked against `nm --defined-only` symbols; use regex only for path/filter rules. (3) For candidate TUs only, run clang AST JSON with the recorded compile args, cache by `(clang version, flags, file sha256)`, and recursively extract `FunctionDecl` ranges plus `CallExpr` callee names/ids. (4) Run `llvm-cov export` on the target built with `-fprofile-instr-generate -fcoverage-mapping` [S26] and its corpus, then join by normalized name plus file/line overlap; record `count` and per-region hits. (5) Compute static reachability via BFS from entry points over the AST call graph (optionally import AFL++ `fuzz-reachability` JSON in WSL for bitcode-accurate edges [S5]); assign confidence `high` (direct resolved call), `medium` (virtual/indirect by name/type), or `unknown`. Rank in-scope candidates by `undiscovered_complexity + α·function_size + β·focus_keyword_hits + γ·call_depth − penalty_covered − penalty_trivial`, where `undiscovered_complexity` counts reachable-but-uncovered regions/lines, and emit statuses `in_scope_hot`, `in_scope_cold`, `covered`, `out_of_scope`, `unreachable`, `unknown`. Optionally export allow/deny lists for AFL++/sancov [S4][S5].

## 4. Verifying bug claims

Every claim needs provenance: project commit, binary sha256, sanitizer, engine, flags, OS, input sha256/size, exact command, and timestamp. libFuzzer writes artifacts "typically as `crash-<sha1>`, `leak-<sha1>`, or `timeout-<sha1>`" [S16]; still hash the bytes with SHA-256 and store the artifact. ARVO shows the gold standard: rebuild the vulnerable version, trigger with the PoC, rebuild the patched version, and verify "that the PoC input no longer triggers"; it reproduces 81% of vulnerabilities with 89.4% patch-location accuracy [S19].

**Replay.** ClusterFuzz defines reliable reproduction as consistently crashing "with the same crash state for the given input" [S24]. Require N/N clean-process replays (e.g., 5/5) with the recorded build, not a reused persistent process. Watch for ASLR/MSan effects: ARVO notes "MSAN has a bug that makes some bugs not reproducible while ASLR is on" [S19]. Cross-engine (libFuzzer + AFL++/honggfuzz) and cross-sanitizer (ASan + UBSan) checks strengthen confidence, but absence in another sanitizer is not disproof because sanitizers detect different bug classes [S16].

**Minimization.** Use libFuzzer `-minimize_crash=1` with `-runs=N` or `-max_total_time=N`, or AFL++ `afl-tmin`; then re-verify that the minimized input still triggers the *same* crash type and top in-scope frame [S16][S15]. Minimization can change the manifestation (for example, a use-after-free becoming a plain SEGV), so compare crash state, not just "nonzero exit".

**Dedup caveats.** ClusterFuzz's crash state is "a signature that we generate from the crash stacktrace for deduplication purposes" [S24], and its heuristic uses the top 3 stack frames. That merges distinct bugs when infrastructure frames dominate: OSS-Fuzz issue #8389 documents two different Rust bugs grouped together because "the first ~10 stack frames are similar" [S24]. Conversely, the same bug can produce different stacks across allocators/engines. Therefore: dedup key = `(sanitizer, crash_type, normalized top frames, root in-scope frame, fault file:line)`, keep the full stack and all frames, and treat hash equality as a grouping hint only. Scope-check every frame: classify as `root`, `path`, `harness`, `runtime`, or `out_of_scope`; require the root and at least one path frame to be in-scope, and reject crashes whose root is harness/runtime code. Check `known_bugs` by CVE/issue ID, oracle ID, stack signature, and PoC sha256 before claiming novelty; FalseCrashReducer's false-positive rate shows why context validation from entry points matters [S20].

**Verified levels:** `L0 proposed` (agent JSON only, schema-valid); `L1 reproduced` (N/N deterministic replay, complete provenance, not OOM/timeout/leak); `L2 minimized+classified` (minimized reproducer, sanitizer/crash type, stack hash, same crash state); `L3 scope-validated` (root frame in-scope and statically reachable, not known/duplicate, cross-engine or cross-sanitizer confirmed); `L4 confirmed` (fix-differential on patched build, planted-bug oracle triggered, or maintainer confirmed). Only the validator sets `L1+`.

## 5. Recommended schema

`scope.yaml`:

```yaml
version: 1
project: libpng
source_root: src
build:
  compile_commands: build/compile_commands.json
  binary: build/png_fuzzer
  sanitizers: [address, undefined]
entry_points:
  - {name: LLVMFuzzerTestOneInput, file: fuzz/png_fuzzer.cc, kind: harness}
in_scope:
  - id: core-codec
    paths: ["png*.c", "png*.h", "src/**"]
    reason: "Parser/decoder is the campaign target"
    weight: 1.0
out_of_scope:
  - id: tests-fuzz
    paths: ["test/**", "tests/**", "fuzz/**", "examples/**", "benchmarks/**"]
    reason: "Test/harness scaffolding; harness bugs tracked separately"
  - id: third-party
    paths: ["third_party/**", "vendor/**", "contrib/**"]
    reason: "External code not maintained by project"
  - id: generated-build
    paths: ["build/**", "generated/**", "*.pb.*"]
    reason: "Generated/build artifacts"
  - id: platform
    paths: ["arch/**", "platform/**", "win32/**", "os/**"]
    reason: "Platform code not compiled into this target config"
  - id: trivial
    function_regex: "^(get_|set_|is_|has_|_get_|_set_)"
    max_lines: 12
    action: deprioritize
    reason: "Accessors/trivial wrappers unlikely to hold memory-safety bugs"
oracles:
  sanitizers: [address, undefined]
  assertions: ["assert(", "png_error("]
  differential: []
  semantic_invariants: ["row_bytes >= width * bpp"]
known_bugs:
  - id: CVE-2018-13785
    status: fixed
    location: pngrutil.c:png_check_chunk_length
    oracle: {type: stack_signature, value: "..."}
    reproducer_sha256: "..."
focus_keywords:
  boost: [parse, decode, read, chunk, alloc, copy, memcpy, index, length, bounds, unfilter]
  suppress: [log, print, debug, trace, usage, help, version]
limits: {min_exec_per_sec: 500, max_rss_mb: 2560, timeout_sec: 10, max_len: 4096, stability_min_pct: 90}
ranking:
  weights: {undiscovered_complexity: 0.4, focus_keyword: 0.25, function_size: 0.15, call_depth: 0.1, low_coverage: 0.1}
  exclude_status: [out_of_scope, unreachable]
```

Agent claim contract (`claim.json`, validator-owned `verification`):

```json
{
  "schema_version": "1.0",
  "claim_id": "uuid",
  "agent": {"name": "harness-agent", "run_id": "..."},
  "target": {"name": "libpng_decode", "commit": "sha", "binary_sha256": "...",
             "engine": "libfuzzer", "sanitizer": "address", "flags": ["-max_len=4096"],
             "os": "Ubuntu 26.04"},
  "claim_type": "crash",
  "status": "proposed",
  "scope": {
    "in_scope": true, "matched_rules": ["core-codec"], "out_of_scope_rules": [],
    "root_function": {"name": "png_check_chunk_length", "file": "pngrutil.c", "line": 123,
                      "status": "in_scope_cold", "reachable_from_entry": true, "coverage_count": 0},
    "stack_frames": [{"index": 0, "function": "...", "file": "...", "line": 123,
                      "in_scope": true, "role": "root"}]
  },
  "artifact": {"path": "crashes/crash-...", "sha256": "...", "size": 42,
               "minimized": true, "minimized_sha256": "..."},
  "reproduction": {
    "command": "./png_fuzzer crashes/crash-...", "runs": 5, "reproduced": 5,
    "exit_code": 1, "signal": "SIGABRT", "crash_type": "Heap-buffer-overflow",
    "crash_state": ["frame1", "frame2", "frame3"], "stack_hash": "sha256:...",
    "deterministic": true,
    "cross_engine": [{"engine": "aflplusplus", "reproduced": true}],
    "cross_sanitizer": [{"sanitizer": "undefined", "reproduced": false}],
    "fix_differential": {"fixed_ref": "sha", "reproduced_on_fixed": false}
  },
  "oracle": {"type": "asan", "detail": "heap-buffer-overflow"},
  "dedup": {"known_bug_matches": [], "duplicate_of": null, "confidence": "high"},
  "verification": {"level": "L0", "verified_by": null, "checks": [], "timestamp": null, "limitations": []},
  "evidence_paths": ["scope_map.json", "logs/replay.txt"]
}
```

**Pitfalls:** the validator, not the agent, must re-execute and recompute hashes before assigning `L1+`. Static reachability is not proof; unreachability is not proof of dead code. Never dedup on stack hash or top frame alone. Reject OOM/timeout/leak artifacts as memory-safety bugs. Reject harnesses that never call the target or reach parsed data. Never compare coverage across commits/binaries/instrumentation. Do not let `out_of_scope` silently swallow the project: require reasons, warn if `in_scope` matches zero functions or excludes most code, quote YAML globs starting with `*`, and pin `version`. Do not parse clang AST JSON as a stable cross-version API [S21].

## Sources

All URLs accessed 2026-12-20.

| ID | URL | Quoted fact |
|---|---|---|
| S1 | https://raw.githubusercontent.com/ossf/fuzz-introspector/main/doc/Features.md | "number of fuzzers ... that reach this function"; "total unreached complexity" |
| S2 | https://fuzz-introspector.readthedocs.io/en/latest/development/analyses.html | "code that is currently not hit by any fuzzers"; "top reachable functions with minimum overlap" |
| S3 | https://raw.githubusercontent.com/ossf/fuzz-introspector/main/doc/Calltree.md | "calltress are not perfect and often approximations"; "does not do much work to resolve indirect calls" |
| S4 | https://raw.githubusercontent.com/AFLplusplus/AFLplusplus/stable/instrumentation/README.instrument_list.md | "only instrument the necessary parts ... avoiding undesired noise and disturbance by uninteresting code" |
| S5 | https://raw.githubusercontent.com/AFLplusplus/fuzz-reachability/main/README.md | "designed as an over-approximation"; emits `reached.txt` / `not_reached.txt` |
| S6 | https://raw.githubusercontent.com/google/fuzzing/master/docs/good-fuzz-target.md | "narrower the target the better"; "Avoid linking unreachable code"; "1000 executions per second"; "less than 1.5Gb" |
| S7 | https://raw.githubusercontent.com/google/fuzzing/master/docs/split-inputs.md | "Splitting a fuzzer-generated input into several independent parts (sub-inputs) is required very often" |
| S8 | https://google.github.io/oss-fuzz/advanced-topics/ideal-integration/ | "The ideal corpus is a minimal set of inputs that provides maximal code coverage"; ASan/UBSan/MSan testing |
| S9 | https://google.github.io/oss-fuzz/advanced-topics/code-coverage/ | Coverage from "corpus aggregated by OSS-Fuzz"; `-ignore-filename-regex=...` |
| S10 | https://llvm.org/docs/CommandGuide/llvm-cov.html | JSON exports "regions, functions, branches, expansions, and summaries" |
| S11 | https://raw.githubusercontent.com/llvm/llvm-project/main/llvm/tools/llvm-cov/CoverageExporterJson.cpp | Function fields `count`, `filenames`, `name`, `regions`; type `llvm.coverage.json.export` |
| S12 | https://google.github.io/oss-fuzz/research/llms/target_generation/ | Introspector "identifies an under-fuzzed, high-potential, portion"; checks target "includes a call to the requested function" |
| S13 | https://raw.githubusercontent.com/google/oss-fuzz-gen/main/USAGE.md | Metrics `build-rate`, `crash-rate`, `max-coverage`, `max-coverage-diff`; "five attempts to fix it" |
| S14 | https://raw.githubusercontent.com/google/oss-fuzz-gen/main/README.md | "four metrics": compilability, runtime crashes, runtime coverage, coverage diff; "30 new bugs" |
| S15 | https://raw.githubusercontent.com/AFLplusplus/AFLplusplus/stable/docs/fuzzing_in_depth.md | "Going beyond crashes" differential/sanity checks; `afl-cmin` removes inputs with no new path/coverage |
| S16 | https://raw.githubusercontent.com/llvm/llvm-project/main/llvm/docs/LibFuzzer.md | `-minimize_crash`; artifacts `crash-<sha1>`; "run ... with all sanitizers" |
| S17 | https://hexhive.epfl.ch/magma/ and https://hexhive.epfl.ch/magma/docs/config.html | Bugs "reached ... and triggered"; mode 3 tests "if a discovered crash is true or a false positive" |
| S18 | https://arxiv.org/abs/2308.04748 and https://arxiv.org/abs/2307.12469 | Fuzz4All: "98 bugs ... 64 bugs already confirmed"; LLM drivers need "semantic oracles" |
| S19 | https://github.com/n132/ARVO and https://github.com/n132/ARVO-Meta | "81% of vulnerabilities", 89.4% patch accuracy; PoC "no longer triggers" on patched build; MSAN/ASLR caveat |
| S20 | https://arxiv.org/abs/2510.02185 | 4,835 crashes across 1,555 benchmarks, "70% ... marked false positives"; context validation cuts reports by more than half |
| S21 | https://clang.llvm.org/doxygen/JSONNodeDumper_8h_source.html | "no implied stability for the content or format of the dump between major releases of Clang" |
| S22 | https://llvm.org/docs/CommandGuide/llvm-nm.html and https://llvm.org/docs/CommandGuide/llvm-objdump.html | `llvm-nm` lists "symbol table"; `llvm-objdump -d` "Disassemble all executable sections" |
| S23 | https://docs.ctags.io/en/latest/man/ctags-json-output.5.html | "strictly speaking JSON Lines"; "Each JSON line represents a tag" |
| S24 | https://google.github.io/clusterfuzz/reference/glossary/ and https://github.com/google/oss-fuzz/issues/8389 | Crash state is "A signature ... from the crash stacktrace"; "heuristic based on the top 3 stack frame entries" |
| S25 | https://google.github.io/fuzzbench/developing-fuzzbench/adding-a-new-benchmark | "libFuzzer compatible entrypoint"; "should not have any dependencies outside of `$OUT`" |
| S26 | https://clang.llvm.org/docs/SourceBasedCodeCoverage.html | "pass `-fprofile-instr-generate -fcoverage-mapping`" |
