# AIFuzz Harness Standard (v1.1)

This document defines the contract every AIFuzz fuzz target must follow. It is based on the
research in `RESEARCH_REPORT.md` and `docs/research/` (libFuzzer/AFL++/OSS-Fuzz conventions,
Google's good-fuzz-target rules, and 2026 verification research) so that one harness runs
under every engine we orchestrate and every AI/human claim about it can be independently
verified. The agent-facing scope + verification layer is specified in
`docs/AGENT_HARNESS.md` and summarized in §10–§12 below.

## 1. The ABI (cross-engine standard)

Every fuzz target exports exactly one entry point:

```c
#include <stdint.h>
#include <stddef.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);
```

This is the libFuzzer ABI and it is driven by:

| Engine | How it drives the harness |
|---|---|
| libFuzzer | `-fsanitize=fuzzer` links its own `main` |
| AFL++ | `afl-clang-fast` build + `libAFLDriver.a` (or raw `afl-fuzz` persistent mode) |
| honggfuzz | `hfuzz-clang` build, in-process persistent mode, native support for this ABI |
| Centipede (future) | same ABI |
| WinAFL/Jackalope (Windows, future) | different model: target function loops; handled by a separate adapter |

## 2. Harness rules (hard requirements)

1. Accept any input: empty, huge, malformed. Never reject by exiting.
2. Never call `exit()`, `abort()` (except the bug itself), `system()`, or longjmp out.
3. Deterministic: no `time()`, `srand()`, `rand()`, `getenv()` affecting control flow.
   If the target library needs a seeded PRNG, seed it from the input or a constant.
   Use `FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION` to disable fuzzing-hostile features
   (CRC checks, timestamps, randomness).
4. Fast: no disk writes, no logging, no network, no O(n^3) loops. Target >1k execs/sec.
5. Narrow: one target per format/API. Split big parsers into several targets.
6. No global state leaks between iterations (or accept that only fork modes work).
7. Threads must be joined before returning.
8. No unbounded allocations; declare memory ceiling via manifest.

A subset of violations of 1–3 is caught by the comment-aware regex lint in the validator
(and the smoke/stability/UB checks); lint is a fast heuristic, not a proof of rule
compliance. Rule 4 is caught by the exec/s gate.

## 3. Target layout

```
harness/examples/<target_name>/
├── fuzz_target.c        # the harness (or several .c/.cc files listed in manifest)
├── manifest.yaml        # target metadata + engine matrix
├── dictionary.txt       # optional, libFuzzer/AFL dictionary format
├── seeds/               # optional, initial corpus (one file per input)
└── make_seeds.py        # optional, generates seeds/ when missing (binary formats)
```

## 4. manifest.yaml schema

```yaml
name: chunked_format            # required, unique, no path separators; must equal the directory name
description: one-liner          # required
language: c                     # c | cpp | python (Atheris) | rust (cargo-fuzz)
sources: [fuzz_target.c]        # required, relative to target dir
build:
  cflags: [-I$AIFUZZ_LIBPNG16_INC]   # extra compile flags; $VARs expanded from env + ~/.aifuzz/env.sh
  ldflags: [$AIFUZZ_LIBPNG16_LIB, -lz]  # extra link flags/libraries (real targets)
  cargo_deps: []                # rust only: cargo dependency specs (single-line, validated)
fuzz:
  max_len: 512                  # default 4096, 1..10000000
  timeout_sec: 10               # default 25, 1..3600
  dict: dictionary.txt          # optional; file MUST exist or validation fails loudly
  seeds: seeds                  # optional COMMITTED seed dir; MUST exist if declared
  seed_gen: make_seeds.py       # optional; alternative to committed seeds (runs if no seeds); output goes to the workdir, never the tree
  expected_crash: true          # boolean (strict); requires the address sanitizer — the crash-hunt gate is inescapable
  rss_limit_mb: 2560            # default 2560; passed to libFuzzer -rss_limit_mb / AFL -m (non-ASan builds)
  malloc_limit_mb: 2560         # default = rss_limit_mb; passed to libFuzzer -malloc_limit_mb + ASAN_OPTIONS max_allocation_size_mb
  custom_mutator: false         # true = target defines LLVMFuzzerCustomMutator; validator gates on actual invocation
  allocator_may_return_null: true  # true = ASAN_OPTIONS allocator_may_return_null=1 (libraries that gracefully handle failed huge allocations, e.g. image decoders)
  target_functions: [png_image_begin_read_from_memory, png_image_finish_read]  # optional; coverage must reach each or the target-fidelity gate fails
  require_checked_returns: [png_image_finish_read]  # optional (subset of target_functions); AST audit fails if return is ignored at a call site
  require_input_derived: false   # optional bool; requires target_functions; fail-closed gate when true (heuristic taint)
engines: [libfuzzer, aflplusplus, honggfuzz]   # which engines to validate against
sanitizers: [address, undefined]
tags: [example, binary-format]
verify:                         # optional L6 fix-remediation verification
  functional_tests: tests/check_fix.py   # trusted script run against patched binary (AIFUZZ_BINARY env)
  variant_pocs: true            # bounded deterministic artifact mutants must crash vulnerable & be clean on fixed
  variant_count: 8              # 1..32 default 8
  variant_min: 1                # minimum valid variants (must be >=1 when variant_pocs true)
  timeout_sec: 120              # 1..600 default 120
```

**Python targets (`language: python`, Atheris adapter).** Python harnesses use
`atheris` (`import atheris`, a target function decorated with
`@atheris.instrument_func`, `atheris.Setup(sys.argv, TestOneInput)`, `atheris.Fuzz()`).
Schema rules are strict and fail closed: `sources` must be exactly one `.py` file,
`engines: [libfuzzer]` only (Atheris runs on the libFuzzer runtime), `sanitizers:
[python]` (Python-exception oracle; no C sanitizer flags), no `build.cflags/ldflags`, no
`custom_mutator`, no C-AST `target_functions` gates. Lint uses Python's `ast` module
(resolves `import ... as` and `from ... import ... as` aliases; forbids
`sys.exit`/`os._exit`/`_exit`/`exit`/`quit`/`os.abort`, `time.time/sleep/monotonic/
perf_counter`, `random.*`, `os.urandom`, `subprocess`, `socket`; warns on
`open`/`print`/`threading`; requires `atheris.Setup`, `atheris.Fuzz` and a target
function, accepting `from atheris import Setup, Fuzz`). Crash artifacts from
Atheris (`=== Uncaught Python exception: ===` + `ERROR: libFuzzer: fuzz target exited`)
are classified as `python-exception` with reversed Python traceback frames, are treated
as crash-like by triage, and are deduped/clustered like C crashes; speed is measured
from `stat::number_of_executed_units`; coverage measurement is reported as skipped
(clang/llvm-cov does not apply). Verification supports `sanitizer: python` and skips
the AFL++ cross-check (verified at L2+). The Python lane is tested on Linux/WSL/Colab
and depends on POSIX `/bin/sh`-style tooling; native Windows is not supported.
`harness/examples/python_semantic` is a working semantic-oracle demo.

Manifests are **strictly validated**: unknown keys, wrong types (e.g. `expected_crash: truu`),
missing declared files (sources/dict/seed_gen), or a `name` that does not equal the target
directory name are hard target-level failures — a typo can never silently disable a gate. Note: with ASan builds, AFL campaigns run with `-m none`
(ASan reserves huge virtual address space); libFuzzer enforces rss/malloc limits in-process.

## 5. Input consumption helpers

For C targets use `harness/include/aifuzz/fzdata.h` (header-only, deterministic):

```c
#include "aifuzz/fzdata.h"

FzData d = fz_init(data, size);
if (fz_remaining(&d) < 5) return 0;
uint8_t  t = fz_u8(&d);        // scalars consume from the front, 0 when exhausted
uint16_t l = fz_u16le(&d);
size_t   n = fz_range(&d, 63); // uniform-ish value in [0, 63]
size_t got = 0;
const uint8_t *payload = fz_bytes(&d, l, &got);  // bulk consume, no copy
```

For C++ targets LLVM's `<FuzzedDataProvider.h>` (shipped with clang) is also acceptable.
Rules: never read `data[i]` past `size`; derive every decision from the input.

## 6. Validation gates (tools/harness_check.py)

A harness is ACCEPTED only if it passes all gates for every available engine:

| Gate | Meaning | Rule |
|---|---|---|
| build | compiles + links with each engine's compiler wrapper | errors block |
| smoke | seed corpus replays cleanly + time-boxed light fuzzing (no dictionary, manifest max_len, rss/malloc limits enforced) | no crash/leak/OOM/timeout/UB |
| speed | measured exec/s (libFuzzer, dedicated run) | hard fail < 50/s, warn < 500/s |
| stability | two identical-seed runs reach identical cov/ft | delta must be 0; AFL campaigns additionally gate on measured stability% ≥ 90 |
| crash-hunt | only for `expected_crash: true` under ASan: fuzz with dict for `crash_timeout` seconds | at least one artifact must replay-deterministically as a real crash (3× replay), classified (ASan type / UBSan / signal), deduped by top-frames stack hash; OOM/timeout/leak artifacts do NOT count |
| lint | comment-aware regex checks for rule violations (§2) | errors block, warnings listed |
| target-fidelity | coverage-backed semantic gate (after lanes): declared `fuzz.target_functions` must all be reached; if `scope.yaml` puts library functions in scope, at least one must be reached; `nm` on harness objects must not show a local definition colliding with an in-scope library function; clang-AST semantic audit (`fuzz.target_functions` not-called checks, `fuzz.require_checked_returns`, `fuzz.require_input_derived`) checks target-function call arguments are input-derived and return values are used at call sites. **Fail-closed:** if `target_functions` is declared and coverage is skipped/missing, or the semantic audit is unavailable/incomplete, the target fails rather than passing. `require_checked_returns`/`require_input_derived` require `target_functions` (manifest validation rejects them otherwise). | target fails with reason `target-fidelity/coverage gate failed: ...` |

The semantic usage audit is a heuristic (QuartetFuzz P2.4-style return handling, Rust
Fuzz Book "validate references"): return-used classification handles bare statements,
unbraced `if`/loop bodies, `(void)` casts and comma-expression LHS as ignored; taint
propagates through local initializers, assignments/compound assignments, `memcpy`/
`memmove`/string-copy calls and harness helper calls, and resolves declarations by
clang AST IDs to avoid parameter-shadowing confusion; C++ method/member calls are
included. It can still false-positive/negative on macros, out-params, indirect calls,
computed pointers or unusual control flow, and it is not a semantic proof. Results are
always recorded under `coverage.semantic`; `not_called` issues fail whenever
`target_functions` is declared, and `require_checked_returns`/`require_input_derived`
add their respective failures.

The coverage build replays the seed corpus (or a single empty input when no seeds exist)
through a `-fprofile-instr-generate -fcoverage-mapping` build, exports per-function
counts with `llvm-cov export`, and reports harness/all-function coverage plus a `scope`
summary, `target_functions` results, `target_fidelity` symbol check and `gate` verdict.
A vacuous harness that compiles but never calls the target API now fails validation.

The validator is **hermetic**: `seed_gen` output goes to the workdir, the target tree and
seeds dir are never written to. The validator is **crash-proof**: per-gate wall-clock guards,
per-target error capture, and report.json is written incrementally — one bad target can never
destroy the run's results.

Exit codes: `0` = all executed gates passed · `1` = gate failures · `2` = zero gates executed
(fail-closed; override with `--allow-skip`). A run that validates nothing can never exit green.

**Coverage metric (per target):** after engine gates, the validator builds a
`-fprofile-instr-generate -fcoverage-mapping` variant, replays the seed corpus through it,
merges with `llvm-profdata` and exports with `llvm-cov`. The report carries two numbers:
`coverage.harness` (functions of the harness source reached) and `coverage.all_functions`
(every instrumented function in the binary — for instrumented-library targets like
`targets/libpng_decode` this is the real reached-functions metric in the Fuzz Introspector
spirit). This is the number the future Harness Agent optimizes.

Report: machine-readable JSON at `<workdir>/report.json` (default `~/.aifuzz/work/report.json`),
schema versioned (`schema_version: 2`) with full provenance (run id, git SHA, tool versions,
CLI options), per-gate details, crash classifications with top stack frames, stack hashes,
and one-line reproducers.

## 7. Seeds & dictionaries

- Seeds: small, valid, varied. Regenerable via `seed_gen` for binary formats (checked in).
  The validator generates `seed_gen` output **into its workdir** — the target tree is never touched.
- Dictionaries: libFuzzer format (`kw="\x41\x49"`, `# comments`). Magic bytes, keywords,
  protocol tokens. A declared dictionary file that does not exist is a hard validation failure.
- The corpus belongs to the engine runtime, not the target dir. Never mutate seeds/.
- libFuzzer takes a writable corpus dir as the first argv and read-only source dirs after
  that; the validator always passes a fresh scratch dir first so runs are reproducible.
- The lint gate is comment/string-aware (a commented-out `exit()` is not a violation) and
  knows `_exit`, `_Exit`, `longjmp`, `rand_r`, `clock_gettime` etc. ABI presence
  (`LLVMFuzzerTestOneInput`) is checked on comment-stripped source, so a comment alone
  does not satisfy it.

### 7.1 Planted-bug targets (self-test corpus)

Targets with `expected_crash: true` encode a known bug to prove the pipeline end-to-end.

- Planted memory bugs must be ASan-detectable; restrict `sanitizers: [address]` for these
  targets. A heap/stack overwrite under a non-ASan build corrupts memory nondeterministically
  and will (correctly) fail the stability gate.
- At `-O1`, LLVM eliminates `malloc` + dead stores + `free` patterns entirely: a planted
  overflow can be optimized away before Asan instruments it. Prevent escape analysis from
  proving the buffer is dead — write through a `__attribute__((noinline))` helper (see
  `kv_config/fuzz_target.c`) or use library calls like `memcpy` that Asan intercepts
  (see `chunked_format/fuzz_target.c`).
- `noinline` is NOT sufficient (verified by disassembly): LLVM's intraprocedural DSE
  removes the allocation *inside* the helper, and ASan's "malloc never returns NULL"
  knowledge (`allocator_may_return_null=0` default) folds the `if (p)` guard to true.
  Two rules keep resource bugs alive at any `-O` level: (1) derive sizes from the input,
  (2) access the allocation through a volatile pointer (`*(volatile char *)p = 1;`) so the
  allocation is observable. See the oomtest negative fixture used by the validator checks.
- Resource-abuse planted bugs (giant single allocations) are caught by the validator via
  the `ASAN_OPTIONS=max_allocation_size_mb` allocator cap it sets for ASan builds —
  plus libFuzzer's `-malloc_limit_mb` hook. Under AFL++ the cap is
  `abort_on_error=1:symbolize=0:detect_leaks=0:...` (AFL++ aborts on incompatible ASAN_OPTIONS).
- Keep the crash-relevant condition input-derived and seeded close to (but not at) the
  boundary so engines reach it in seconds, not minutes.

## 8. Engine build matrix

| Engine | Compiler | Sanitizer flags | Fuzz-time driver |
|---|---|---|---|
| libfuzzer | `clang` | ASan: `-fsanitize=address`; UBSan: `-fsanitize=undefined -fno-sanitize-recover=all` (UB aborts, it never "recovers" silently) | binary itself |
| aflplusplus | `afl-clang-fast` | same as above | binary for smoke, `afl-fuzz` for campaigns (`-m none` under ASan, manifest rss limit otherwise) |
| honggfuzz | `hfuzz-clang` | same as above | `honggfuzz -P` persistent campaigns (auto-detected), crashes to `--crashdir`, `-S` sanitizer mode |

Custom mutators (`LLVMFuzzerCustomMutator`) are a libFuzzer feature; declare
`custom_mutator: true` and the validator gates on the mutator actually being invoked
(libFuzzer logs `MS: ... Custom-`). See `harness/examples/structure_demo`.

Real targets live under `targets/` (examples under `harness/examples/`); the validator
scans both roots and `--targets` is repeatable. System libraries can be replaced by
instrumented builds via `build.cflags`/`build.ldflags` with `$VARS` sourced from
`~/.aifuzz/env.sh` (see `scripts/setup_wsl.sh` which builds an ASan+SanCov+profraw
libpng16 and exports the paths).

Environment quirks (WSL2): `AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1`,
`AFL_SKIP_CPUFREQ=1`, `AFL_NO_AFFINITY=1` are set by the validator automatically.

## 9. Windows / Linux unification

Source of truth is this repo (Windows side). Builds and fuzzing run inside WSL Ubuntu on
the Linux filesystem (fast I/O) after `scripts/sync_to_wsl.sh`. Closed-source Windows PE
targets later go through a separate adapter (WinAFL/Jackalope worker), but every
source-available target uses this single standard.

Targets may also live outside this repo: set `AIFUZZ_TARGETS_DIRS` to an
`os.pathsep`-separated list of directories containing target subdirectories with
`manifest.yaml`. Every command (`list`, `scope`, `check`, `fuzz`, `triage`, `verify`,
`mcp`) discovers them.

## 10. Scope contract (where to look / where not to look)

Every target may declare a `scope.yaml` (schema `aifuzz.scope.v1`) next to
`manifest.yaml` with: `in_scope` / `out_of_scope` rules (file globs and/or function
globs, each with a mandatory `reason`; in-scope rules carry `priority: high|medium|low`),
`entry_points`, `oracles`, `known_bugs` (`stack_hash` and/or `dedup_key`), `focus`
keywords, `limits` and a `static` section. Strict validation rejects unknown keys and
missing reasons.

`static` enables static reachability in scope maps:

```yaml
static:
  engine: auto                            # auto | clang-ast | heuristic
  source_dirs: ["$AIFUZZ_LIBPNG16_SRC"]   # env vars expanded; relative to target dir
  extra_sources: []
  reachability_file: reachability.json    # optional external truth (JSON {reachable, unreachable,
                                          # unreachable_defined} or AFL++ fuzz-reachability dir with
                                          # reached.txt/not_reached.txt or reachability.json v2)
  max_files: 400
  max_file_bytes: 2000000
```

`engine: auto` (default) runs the **clang AST engine** when `clang` is available and
falls back to the heuristic analyzer with a warning if AST parsing fails or only parses
partially (any failed/timed-out TU marks the AST result `partial` and triggers fallback
in `auto`; explicit `engine: clang-ast` keeps partial results with `partial: true`,
`failed_files`, and treats non-reached functions as unknown rather than unreachable).
The AST engine runs `clang -Xclang -ast-dump=json -fsyntax-only` per `.c/.cc/.cpp`
translation unit. Headers are not parsed standalone; project headers (including those
discovered through `clang -MM` dependencies) are folded into TU ASTs so header inline
callers and header dispatch tables contribute edges, while system-header declarations
are ignored. When coverage data is available, TUs that contribute no coverage functions
and are not manifest sources (e.g. helper/intel files not linked into the binary) are
skipped with an explicit warning and their functions remain unknown. Edges: direct
`CallExpr` callees, `DeclRefExpr`/method references and
function-pointer/callback references inside bodies, and file-scope dispatch-table
references. Per-file graphs are cached under `~/.aifuzz/static-cache` keyed by source
path + include dirs + file content hash + clang version + expanded cflags + cache
version + content hashes of resolved header files and transitive project dependencies
from `clang -MM`; cache entries carry and must match the current `CACHE_VERSION`, and
malformed line/field values are coerced safely. Clang AST JSON has no stability
guarantee across clang majors and may elide repeated locations / use spelling+expansion
locations; the walker handles both. Heuristic fallback: comment/string-aware call graph
with conservative identifier/pointer/file-scope edges. External `reachability_file`
overrides both (formats: custom JSON lists, AFL++ `fuzz-reachability` `fun:`/`src:`
text lists or `reachability.json` v2 `reachable`/`unreachable_defined`; Itanium-mangled
names are demangled via `c++filt` or a built-in basic demangler, and `lookup` respects
the file argument when `defined_files` is available).

**Consistency check:** dynamic coverage is ground truth. If a function is dynamically
reached but static analysis says unreachable, the scope map overrides it to reachable,
records it under `static.dynamic_static_mismatches`, emits a warning, and excludes it
from `static.unreachable_functions` (raw count kept in `raw_unreachable_functions`).
Functions defined but unreachable are placed in the `unreachable` bucket (excluded from
`look_here`; never hard-rejected by the verifier). Functions absent from the analyzed
sources have `static_reachable: null` (unknown). Static source fingerprints hash source
file contents (capped 500 files), `extra_sources` contents, and all reachability files
(`reached.txt`, `not_reached.txt`, `reachability.json`); scope-map cache fingerprints
hash recursive corpus/seed file contents (not just names/mtimes).

Rules:
1. Explicit `out_of_scope` always wins over `in_scope`.
2. Manifest sources that are not listed in `in_scope` are classified as harness/entry
   glue and are **out of scope for bug claims** — a crash rooted in harness code is a
   harness bug, not a target finding. Planted-bug self-test targets list
   `fuzz_target.c` in `in_scope` explicitly.
3. Without `scope.yaml` a fail-closed default scope applies: **no function is in
   scope** until `scope.yaml` declares `in_scope` rules.
4. Unmatched functions/frames are out of scope (`not listed in scope (fail-closed)`).
5. Frame scope checks classify every frame (`root`/`in_scope`/`harness`/
   `out_of_scope`/`runtime`/`unparsed`), skip runtime/sanitizer interceptor frames,
   and let the topmost non-runtime frame decide. Paths are canonicalised before glob
   matching; scope-map cache keys include manifest, scope, source hashes, env.sh and
   corpus contents; failed/empty coverage collection is never cached.

`aifuzz scope --target <name>` produces a coverage-backed scope map: ranked unreached
in-scope functions (`look_here`), reached functions (`already_covered`), and aggregated
out-of-scope rules with counts and examples (`do_not_look`). Coverage comes from a
`-fprofile-instr-generate -fcoverage-mapping` build replayed on seeds/corpus and exported
with `llvm-cov export` (function names normalised; `file.c:func` prefixes stripped).
The same rules classify crash stack frames (`aifuzz scope-check`, verifier scope check,
triage scope check).

## 11. Verification contract (claims and verdicts)

An AI agent or human finding is a claim (`aifuzz.claim.v1`), never a fact. Claim types:
`crash` (artifact path, optional SHA-256, claimed class / stack hash / frame sequence,
sanitizer `address|undefined`), `coverage` (baseline + candidate corpora, plus at
least one quantitative descriptor: claimed reached / pct / delta / new functions) and
`fix` (a crash claim plus `fix_patch`, a unified diff applied with `patch -p1` to a
copy of the target).
Claims are strictly validated (unknown keys, bad types, non-finite numbers and empty
frame strings rejected; BOM-tolerant JSON; non-object roots rejected without crashing).

`aifuzz verify claim.json` independently rebuilds the target from source and produces a
verdict (`aifuzz.verification.v1`) with status `verified | rejected | out_of_scope |
duplicate | error` (exit 0/1/1/1/2) and verification level:

* **L1 reproduced** — artifact integrity + clean rebuild + N/N deterministic replay
  (one class, one stack hash, nonzero exit + structured sanitizer evidence) + every
  provided claim descriptor matches;
* **L2 minimized** — L1 + minimized artifact reproduces the same class/stack hash;
* **L3 cross_verified** — L2 + independent AFL++ driver build reproduces the same class;
* **L4 triaged** — L3 + in-scope root frame + not a known duplicate + severity/root-cause
  evidence;
* **L5 fix_verified** — L2+ (L4 when AFL++ cross-check is available) + fix-differential
  (`type: fix`): every path in the patch (both `---` old and `+++` new sides and
  `diff --git` headers) must be an in-scope target source (manifest.yaml/scope.yaml and
  out-of-scope files are forbidden); `/dev/null` creations/deletions, rename/copy
  headers, binary patches and absolute/`..` paths are rejected; the patch must apply
  cleanly (`patch -p1`) to a copy of the target and the actual changed file set must
  equal the checked new paths (so GNU patch's fallback to an existing `---` file cannot
  smuggle edits). Relative `fix_patch`/artifact/corpus paths resolve against the claim
  base directory, not the patched target cwd. The patched target builds, the verified
  artifact replays 3× cleanly (rc 0, no crash) on the patched build, and at least one
  seed from the target's seed corpus replays cleanly (no-seed fixes are rejected).
* **L6 fix_remediated** — L5 + manifest `verify:` remediation checks: configured
  `functional_tests` script passes against the patched binary (run from the patched
  tree copy; trusted target config; receives `AIFUZZ_BINARY`, `AIFUZZ_TARGET_DIR`,
  `AIFUZZ_FIXED_TARGET_DIR`, `AIFUZZ_ARTIFACT`, `AIFUZZ_WORKDIR`), and/or
  `variant_pocs: true` where deterministic bounded mutations of the verified artifact
  must reproduce the same crash class on the vulnerable binary (at least `variant_min`,
  which must be >= 1 when `variant_pocs` is true) and replay cleanly (3×, rc 0) on the
  patched build. Patched builds must also pass lint and, when `target_functions` are
  declared, the semantic target-fidelity audit. Failure of any configured check rejects
  the fix claim; absence of `verify` preserves L5.

Verification policy is server-side: `--replays` is clamped to >= 3, minimization and
cross-engine checks always run when available, and `verified` requires L2 or higher.
Dedup uses a richer `dedup_key` (class + normalized top-8 source frames + fault
location) in addition to the stack hash; known bugs match on either. Triage additionally
runs CASR-inspired weighted-LCS alignment + complete-linkage stack clustering
(`threshold 0.7`, same-class-family gate; documented differences from CASR: frames
matched by normalized function name, not file/line/module tuples, no ptrace/ASLR).
OOM (including ASan out-of-memory/allocator reports), timeout, leak, wall-timeout,
unknown exits, fake sanitizer text with exit 0 and non-deterministic crashes are
rejected, never counted as bugs. Fixed known bugs matched by stack hash are reported
as regressions, not duplicates. Coverage gains must include newly reached in-scope
functions. Verdicts carry per-check evidence, observed frames, artifact/binary
SHA-256s, target manifest/scope/source hashes (and source stability check), tool
versions, git state and a one-line repro command. The verifier never executes the
claimant's command and never trusts the claimant's binary.

## 11.1 Rust/cargo-fuzz adapter (`language: rust`)

Rust targets are validated through `aifuzz/rust_adapter.py`: exactly one `.rs` source,
`engines: [libfuzzer]`, `sanitizers: [address]`, no C `cflags`/`ldflags`, optional
`build.cargo_deps` (single-line specs; `path`/`git`/`registry`/branch/tag/rev dependency
sources are rejected), and no C coverage/semantic `target_functions` gates. Builds
happen in a deterministic temp Cargo/cargo-fuzz project inside the workdir (target tree
never modified), producing a libFuzzer-compatible binary that reuses validator/replay
logic. Scope handling skips Rust std/core/alloc and cargo-registry frames and maps the
cargo-fuzz copied source path back to the manifest source, so verify/triage scope checks
work for ASan crashes. Lint is lexical (comment/string-aware; resolves simple item and
module aliases and wildcard imports on a best-effort basis; macros/re-exports are not
followed) and requires `fuzz_target!` or `LLVMFuzzerTestOneInput`. Coverage is reported
skipped and the AFL++ cross-check is skipped (maximum verified level L2).
`scripts/setup_rust.sh` installs rustup nightly + cargo-fuzz; `examples/rust/rust_demo`
is a planted-bug ASan demo (kept outside default validator roots; validate with
`--targets examples/rust`; set `AIFUZZ_TARGETS_DIRS=examples/rust` for other commands).

## 11.2 Distributed fabric, adaptive portfolio, benchmark, fix-agent

* **Distributed coordinator/worker** (`aifuzz/distributed.py`,
  `aifuzz/corpus_store.py`): `aifuzz coordinator` serves a token-authenticated HTTP API
  backed by SQLite and a SHA-256 content-addressed store (corpus/artifact/poc dedup,
  per-target export). Workers register, heartbeat, lease jobs with expiry/retry and
  idempotent completion; `aifuzz enqueue`/`aifuzz jobs` manage/query jobs; `jobs --status`
  and `jobs --metrics [--prometheus]` (HTTP `/api/v1/status`, `/api/v1/metrics?format=
  prometheus`) expose counters. Default worker runner executes a campaign slice and
  uploads new corpus/crash artifacts; coordinator credentials are scrubbed from the
  campaign subprocess environment. Transport is plain HTTP: deploy behind TLS/reverse
  proxy for untrusted networks; tokens are shared secrets (auto-generated tokens are
  printed once; pass `--token` explicitly to reuse across restarts). Workers need the
  same checkout/targets/toolchain. `worker --once` leases at most one job and exits.
* **Adaptive engine portfolio** (`aifuzz/scheduler.py` + `campaign.py --scheduler
  adaptive --slice-sec N`): deterministic discounted-UCB1 chooses engines per time slice
  using bounded rewards from coverage gain/sec, crash yield/min and throughput; report
  records `campaign.scheduler` allocations/rewards/slices; slice errors are reported
  in top-level `errors` and all-error campaigns exit non-zero. Rewards count unique
  reproduced crash records (not raw crash-file volume); expected-crash nonzero engine
  exits are recorded as `expected_crash_exit` rather than errors. Default `parallel`
  behavior is unchanged.
* **Benchmark harness** (`aifuzz/benchmark.py`, `aifuzz benchmark`): runs a YAML/JSON
  suite with ground-truth crash classes and scores TP/FN/FP, precision/recall/F1,
  coverage, corpus, time-to-first-crash and scheduler allocations; JSON + Markdown
  reports (`schema: aifuzz.benchmark.v1`, rendered by `aifuzz report`). `expected_bugs:
  0` requires zero bugs; suites with no ground truth report precision/recall as N/A and
  a coverage-only score. `specs/benchmark_self_test.yaml` is the built-in short suite.
* **AI fix-remediation agent** (`aifuzz/fix_agent.py`, `aifuzz fix-agent`): verifies the
  crash first, prompts an LLM for a unified diff, verifies the fix claim (L5/L6), feeds
  rejection reasons back into the next iteration, and accepts only verified remediation.
  It never executes LLM output as code and rejects workdirs inside the target tree;
  transcripts and `fix-result.json` are auditable.

## 12. Agent harness contract (MCP + CLI + harness agent)

* **MCP server** (`aifuzz mcp`, stdio JSON-RPC): `aifuzz_scope`, `aifuzz_agent_guidance`,
  `aifuzz_scope_check`, `aifuzz_verify_claim`, `aifuzz_triage`, `aifuzz_validate`,
  `aifuzz_list_targets`, `aifuzz_last_report`. Server instructions require agents to
  report only verdicts with status `verified`.
* **Harness agent** (`aifuzz agent`): prompt includes the standard, full `fzdata.h` API,
  optional scope guidance (`--scope-target`), and structured validator diagnostics for
  repair; every iteration is transcribed (`transcript.jsonl`); acceptance writes
  `agent-result.json`; expected-crash artifacts are auto-submitted to the verifier and
  must return `verified`.
* **One-repo CLI**: `aifuzz doctor|list|scope|scope-check|check|fuzz|orchestrate|triage|
  verify|bisect|regression|corpus|report|agent|mcp`. Legacy `tools/*.py` scripts are
  compatibility shims.
* **Bisection**: `aifuzz bisect --target T --artifact A --good REV --bad REV [--repo R]`
  verifies the endpoints, then runs `git bisect run` in a temporary worktree with a
  build+replay helper (build failures/inconclusive results are skipped, not blamed).
* **Regression gate**: `aifuzz regression --target T --corpus DIR` replays every corpus
  input against a fresh build (strict crash evidence, dedup_key grouping); exit 0 clean,
  1 regressions found, 2 error.
* **SARIF 2.1.0**: `--sarif OUT` on `verify`, `triage`, `regression`, `bisect`, and
  `report` exports OASIS SARIF 2.1.0 (tool driver, rules, results with message,
  locations + 4-coordinate regions when a line is known, `partialFingerprints`
  `aifuzzStackHash/v1` + `aifuzzDedupKey/v1`). `report --sarif` supports validator and
  campaign reports as well as triage/regression/verification/bisect reports. Regions
  use `startColumn: 1`, `endColumn: 2` (valid same-line region; crash frames carry line
  numbers only). URIs are normalized (backslashes → `/`, Windows drive paths →
  `file:///C:/...`, missing artifacts → `aifuzz://unknown`, spaces percent-encoded);
  POSIX absolute paths remain absolute and often lie outside the repo, so map them to
  repo-relative paths before GitHub upload.
* **Optional process sandbox**: `aifuzz/sandbox.py` wraps read-only replay commands
  with bubblewrap (preferred: read-only root, private /tmp, PID/net namespaces,
  no-new-privs via bwrap) or unshare (weaker: namespaces only, no read-only rootfs/cap
  drop/seccomp). Enable with `AIFUZZ_SANDBOX=1` (fallback if unavailable) or
  `AIFUZZ_SANDBOX=require` (fail closed); `aifuzz sandbox --probe` exits nonzero when
  the probe fails, and `aifuzz doctor` fails when `AIFUZZ_SANDBOX=require` and the
  sandbox is unusable (probe cache is keyed by backend + workdir). Caveat: bwrap's
  `--ro-bind / /` still exposes the host filesystem read-only, including `$HOME` and
  environment variables; it is not a secret-isolation boundary. Containers that block
  user namespaces (e.g. the Colab container tested here: `bwrap`/`unshare` probes both
  failed with `Operation not permitted`) must rely on Docker hardening instead
  (`--cap-drop=ALL --network none --read-only --tmpfs /tmp --security-opt
  no-new-privileges --pids-limit ... --memory ...`; never `--privileged`).
* **Report evidence**: validator crash entries now include artifact `sha256` and `size`
  in addition to class, top frames, stack hash, determinism and repro command.
