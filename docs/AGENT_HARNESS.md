# The AIFuzz Agent Harness (v1.0)

> Scope maps tell an AI agent **where to look and where not to look**.
> The claim verifier decides **whether its reports are real**.
> Everything else (validator gates, campaigns, triage, MCP server) feeds those two
> guarantees. Research basis: `docs/research/` (three fact-checked notes, 2026-12-20).

## 1. The problem this layer solves

An LLM agent (or a human in a hurry) can produce four kinds of false progress:

| Failure | Example | Harness answer |
|---|---|---|
| **Wrong place** | "Found a bug in `contrib/` or a test driver" | `scope.yaml` + scope map; frame-level scope check |
| **Unverifiable report** | "The harness crashes on input X" with no reproducible artifact | `aifuzz verify`: clean rebuild, N replays, classification, minimization |
| **Misread evidence** | OOM/timeout/leak counted as a security crash; one bug reported 20 times | Resource classes rejected; stack-hash dedup + known-bug registry |
| **Vacuous harness** | Harness compiles, is fast, but never calls the target | Validator gates + coverage-backed scope map (reached vs unreached target functions) |

The design principle is **fail-closed**: if the harness cannot prove a claim, the
claim is rejected, not accepted with a warning. The agent is never the verifier;
the verifier rebuilds everything from source and ignores the claimant's commands.

## 2. Pipeline at a glance

```
             scope.yaml + coverage (llvm-cov)
                         │
                  ┌──────▼──────┐   "where to look / not to look"
                  │  aifuzz     │──────────────┐
                  │  scope      │              │
                  └──────┬──────┘              ▼
                         │              ┌──────────────┐
                         │              │ Human / AI   │  writes harness or
                         │              │ agent        │  submits claim JSON
                         │              └──────┬───────┘
                         │                     │
                  ┌──────▼──────┐       ┌──────▼───────┐
                  │ aifuzz check│◄──────│ harness      │  gates: build/smoke/
                  │ (validator) │       │ candidate    │  speed/stability/lint/
                  └──────┬──────┘       └──────────────┘  crash-hunt/coverage
                         │
                  ┌──────▼──────┐       ┌──────────────┐
                  │ aifuzz      │──────►│ aifuzz verify│──► verdict:
                  │ fuzz        │       │ (independent │    verified L1-L4
                  │ campaign    │       │  rebuild +   │    rejected / out_of_scope
                  └──────┬──────┘       │  replay +    │    duplicate / error
                         │              │  minimize +  │
                  ┌──────▼──────┐       │  cross-engine│
                  │ aifuzz      │       │  + scope +   │
                  │ triage      │       │  dedup)      │
                  └─────────────┘       └──────────────┘
```

Every layer is available three ways: **CLI** (`aifuzz ...`), **Python API**
(`aifuzz.scope`, `aifuzz.verify`, `aifuzz.triage`, `aifuzz.validator`), and
**MCP** (`aifuzz mcp`) for any MCP-capable coding agent.

## 3. Scope maps: where to look / where not to look

### 3.1 `scope.yaml` (schema `aifuzz.scope.v1`)

Each target may carry a `scope.yaml` next to `manifest.yaml`. Unknown keys, missing
reasons and bad types are hard errors (a typo can never silently widen scope).

```yaml
schema: aifuzz.scope.v1
target: libpng_decode
description: libpng16 decode pipeline scope
in_scope:
  - pattern: pngrutil.c          # file glob: full path, basename, or path suffix
    priority: high               # high | medium | low (ranking weight)
    reason: chunk readers and row/filter helpers - primary attacker-controlled parsing code
  - function_pattern: "png_read_*"
    reason: read API
out_of_scope:
  - pattern: pngtest.c
    reason: test driver - not shipped in the library
  - pattern: "*/arm/*"
    reason: ARM NEON SIMD fast paths - architecture-specific, not built on x86_64
  - pattern: contrib/*
    reason: contributed tools/examples - not part of libpng16 core
  - function_pattern: "png_set_*"
    reason: setter API - configures decoder state from the host application, not parsing
entry_points:
  - function: LLVMFuzzerTestOneInput
    file: targets/libpng_decode/fuzz_target.c
    description: decode pipeline entry
oracles:
  - kind: sanitizer
    name: address
  - kind: assertion
    description: libpng error handler must not leak or longjmp past the harness
known_bugs:
  - stack_hash: a8a67a2ce788a00d     # and/or dedup_key: <class+top8+fault-location hash>
    id: BUG-001
    status: fixed
focus:
  name_keywords: [read, parse, chunk, handle, transform, expand, unpack]
  exclude_keywords: [set_, get_, write, version, warn, error]
  min_regions: 2
  max_look_here: 25
limits:
  max_frames: 5
static:
  engine: auto                             # auto | clang-ast | heuristic
  source_dirs: ["$AIFUZZ_LIBPNG16_SRC"]   # env-expanded; enables static reachability
  reachability_file: null                  # custom JSON {reachable, unreachable, unreachable_defined}
                                           # or fuzz-reachability dir (reached.txt/not_reached.txt or reachability.json)
  max_files: 400
```

**Classification precedence** (deterministic, evaluated per function or stack frame):

1. `out_of_scope` rules (explicit deny always wins) — matched by `pattern` on the
   source filename and/or `function_pattern` on the function name.
2. `in_scope` rules — carry a priority (`high` = 30, `medium` = 20, `low` = 10).
3. Manifest `sources` fallback: an unlisted manifest source is classified as
   *harness/entry source* and is **out of scope for bug claims**. A crash rooted in
   harness glue is a harness bug, not a target finding. To include the harness
   source itself (as planted-bug self-test targets do), list it in `in_scope`
   explicitly. Without `scope.yaml` the default scope has **no** in-scope rules
   (fail-closed: nothing can be claimed until the scope is declared).
4. Everything else is out of scope with reason `not listed in scope (fail-closed)`.

Filename globs are canonicalised (`..`/`.` collapsed) and match the full path, the
basename, and every path suffix, so `png*.c`, `contrib/*` and `*/arm/*` all behave as
expected for out-of-tree builds.

### 3.2 Coverage-backed scope map (`aifuzz.scope.v1` output)

`aifuzz scope --target <name>` builds the coverage-instrumented binary, replays the
seed corpus (or `--corpus DIR`), exports per-function counts with `llvm-cov export`,
joins them with the scope rules, and caches the result under
`~/.aifuzz/scope/<target>.json` (keyed by manifest, scope, source hashes, env.sh,
static inputs/fingerprints, version and recursive corpus/seed content hashes).

Output sections:

* `summary` — functions total, in scope, out of scope, reached/unreached, in-scope %.
* `look_here` — **unreached in-scope functions ranked by focus score**:
  priority weight + focus-keyword hits + function size (region count) −
  exclude-keyword penalties − tiny-function penalty, **excluding statically
  unreachable functions** and giving +5 to functions proven statically reachable.
  Each item carries `focus_reasons` (e.g. `keyword:handle`, `static:reachable`),
  `static_reachable` (`true|false|null`) and `status`
  (`covered|reachable_uncovered|uncovered_unknown|unreachable|out_of_scope`).
* `unreachable` — in-scope functions defined in the analyzed sources but not
  reachable from entry points (deprioritized, never hard-rejected by the verifier).
* `already_covered` — reached in-scope functions (top by score, with hit counts).
* `do_not_look` — out-of-scope rules aggregated with function counts, reached
  counts and example function names. This is the "where NOT to look" list.
* `static` — reachability provenance: `available`, `method` (`clang-ast`,
  `heuristic-callgraph`, `external:json`, `external:fuzz-reachability`,
  `external:fuzz-reachability-json`), source/defined/reachable/unreachable counts,
  unresolved calls, `unreachable_in_scope`, `dynamic_static_mismatches`, warnings and
  confidence. `engine: auto` tries clang AST first (`clang -ast-dump=json` per TU;
  direct calls + function-pointer/callback/method references + file-scope dispatch
  tables; project headers discovered via `clang -MM` are folded into TU ASTs so header
  inline callers/dispatch tables contribute edges; cached by source path + include
  dirs + file content + clang version + flags + cache version + resolved/transitive
  project-header contents; system headers ignored) and falls back to the heuristic
  call-graph analyzer when AST parsing fails or is partial (explicit `clang-ast` marks
  partial results with `partial`/`failed_files` and treats non-reached names as
  unknown; TUs with no coverage functions and not manifest sources are skipped with a
  warning and remain unknown). Clang AST JSON is explicitly unstable across clang majors and may be
  incomplete/elide locations — cache entries carry and validate `CACHE_VERSION`, and
  the walker handles spelling/expansion locations. External reachability files override
  both: custom JSON lists, AFL++ `fuzz-reachability` `fun:`/`src:` text lists, or
  `reachability.json` v2 (`reachable` / `unreachable_defined`); mangled C++ names are
  demangled with `c++filt` or a built-in basic demangler.
  **Dynamic coverage is ground truth:** any dynamically reached function that static
  analysis calls unreachable is overridden to reachable, listed in
  `dynamic_static_mismatches` with a warning, and excluded from the effective
  `unreachable_functions` count (raw count kept separately). "Unreachable" is a
  deprioritization hint, never a verifier rejection.
* `entry_points`, `oracles`, `known_bugs`, `warnings`.

Coverage replay is crash-resilient and never silently empty: if a batch replay hits
a crashing input, it falls back to per-file replay; if the corpus is empty, the
harness is replayed once on an empty input so coverage (and target-function
reachability) is still measurable. Profiles merge per binary (`prof-%m.profraw`).

```bash
aifuzz scope --target libpng_decode --refresh          # human-readable
aifuzz scope --target libpng_decode --format json      # full JSON
aifuzz scope --target libpng_decode --format prompt    # compact LLM prompt block
aifuzz scope --target libpng_decode --json scope.json  # write JSON to file
aifuzz scope-check --target libpng_decode --frame "png_read_row pngread.c:42"
aifuzz scope-check --target libpng_decode --frame "png_set_foo pngset.c:9"   # exit 1
```

Example (libpng_decode, seeds only): 511 instrumented functions, 438 in scope,
128 reached / 310 unreached; top `look_here` entries are `png_handle_*` chunk
readers and `png_do_*` read transforms; `png_set_*` (101 functions) and `png_get_*`
(85) are excluded as out of scope; the harness entry point is labelled
`not listed in scope (fail-closed)` because it is not target code.

**Frame-level scope check** (`check_frames_scope`) parses stack frames like
`fill_buffer fuzz_target.c:42` or `signed-integer-overflow at pngread.c:9`, classifies
the topmost parseable frame, and returns `in_scope`, `out_of_scope` or `unknown`
(no parseable frame → fail-closed). The verifier uses the same rules.

### 3.3 Target-fidelity / semantic gates (validator)

The validator's coverage step now enforces non-vacuity (`aifuzz check`):

* `fuzz.target_functions: [fn1, fn2]` in the manifest (or agent spec) — every listed
  function must have a coverage hit on the seed corpus; missing functions fail the
  target with `target-fidelity/coverage gate failed: declared target_functions not
  reached: ...`.
* If `scope.yaml` puts library functions in scope (in-scope functions whose file is not
  a manifest source), at least one must be reached; a stub that never calls the library
  fails.
* `nm --defined-only` on the harness object files must not show a local definition
  colliding with an in-scope library function (catches "fabricated/redefined target
  symbol" harnesses).
* Coverage JSON includes `scope`, `target_functions`, `target_fidelity` and `gate`;
  target-level gate failures count as validator failures (exit 1) even when every
  engine lane passed.
* **Semantic usage audit (clang AST, opt-in strictness):** `aifuzz/semantic.py` audits
  call sites of declared `target_functions` in the harness: is the function called at
  all, do any arguments derive from the fuzz input (`data`/`size` taint fixed point),
  and are return values used or ignored (bare statement vs expression context).
  `fuzz.require_checked_returns: [fn, ...]` (subset of `target_functions`) fails the
  gate when a required return is ignored; `fuzz.require_input_derived: true` fails on
  `no_input_derived_call`. Otherwise issues are recorded under `coverage.semantic` as
  diagnostics only. This is a heuristic (QuartetFuzz P2.4-style return handling / Rust
  Fuzz Book "validate references"): void or intentionally ignored returns, out-params,
  macros and helpers can false-positive; assigned-but-unchecked returns and wrong
  error branches can false-negative. Results are always in the report, never hidden.
* **Python/Atheris adapter:** `language: python` targets are validated with Atheris on
  the libFuzzer runtime (`sanitizers: [python]`, `engines: [libfuzzer]`, one `.py`
  source, strict schema rules, Python-specific lint, `python-exception` crash class
  with reversed traceback frames, `stat::number_of_executed_units` speed parsing,
  coverage skipped). Verification supports `sanitizer: python`, skips AFL++ cross-check
  (verified at L2+) and replays Python traceback frames through scope rules.
  `harness/examples/python_semantic` is a working semantic-oracle demo.
* **Fix-differential hardening (L5/L6):** every patched file must be an in-scope target
  source (`manifest.yaml`/`scope.yaml` and out-of-scope files forbidden), the patched
  build must replay the verified artifact 3× clean AND replay at least one seed from
  the target's seed corpus cleanly (no-seed fixes are rejected). **L6 fix_remediated**
  adds manifest-configured functional tests and/or bounded variant PoCs plus
  patched-build lint/semantic checks; see `docs/HARNESS_STANDARD.md` and
  `harness/examples/l6_demo`.

Agent specs can also carry seed material into the generated target:
`fuzz.seeds_from: ../path/to/seeds` (copied to `seeds/`) and `fuzz.seed_gen_from:
../path/to/make_seeds.py` (copied as `make_seeds.py`), so coverage-backed gates have
valid inputs. `specs/libpng_harness.yaml` demonstrates a real-target spec with
`target_functions`, seeds and scope.

## 4. Claim verification protocol

### 4.1 Claim JSON (`aifuzz.claim.v1`)

Strict schema: unknown keys are rejected. `artifact`/corpus paths are resolved
relative to the claim file's directory (or the current directory for MCP calls).

Crash claim:

```json
{
  "schema": "aifuzz.claim.v1",
  "type": "crash",
  "target": "kv_config",
  "claimed_by": "agent:harness-agent",
  "artifact": "crashes/crash-3a43448c33f11d074ac4af3656e09327dfac7830",
  "artifact_sha256": "5d1e1cd1ad76a...",
  "claimed_class": "asan-heap-buffer-overflow",
  "claimed_stack_hash": "a8a67a2ce788a00d",
  "claimed_frames": ["fill_buffer fuzz_target.c:42", "apply_setting fuzz_target.c:65"],
  "sanitizer": "address",
  "notes": "optional"
}
```

`claimed_class`, `claimed_stack_hash`, `claimed_frames`, `sanitizer` (default
`address`; `undefined` is supported for UBSan targets that declare it) and
`artifact_sha256` (64 hex) are optional, but every descriptor that is present must
match the observed evidence: classes are normalised (`asan-heap-buffer-overflow` ==
`heap-buffer-overflow`), and **every claimed frame** must match the observed frame at
the same index (function, file basename and line; unparseable frames compare
literally). Empty/blank frame strings are rejected. Target names must be plain names
(no path separators or `..`).

Coverage claim:

```json
{
  "schema": "aifuzz.claim.v1",
  "type": "coverage",
  "target": "libpng_decode",
  "baseline_corpus": "corpus_before",
  "candidate_corpus": "corpus_after",
  "claimed_reached": 140,
  "claimed_pct": 27.4,
  "claimed_delta": 12,
  "claimed_functions": ["png_read_row"]
}
```

Fix claim (`type: fix`, L5): same fields as a crash claim plus `fix_patch`, a path to a
unified diff applied with `patch -p1` inside a copy of the target directory:

```json
{
  "schema": "aifuzz.claim.v1",
  "type": "fix",
  "target": "kv_config",
  "artifact": "crashes/crash-...",
  "claimed_class": "asan-heap-buffer-overflow",
  "fix_patch": "fixes/bounds-check.patch"
}
```

### 4.2 What the verifier does (`aifuzz verify claim.json`)

The verifier **never executes the claimant's command** and never reuses the
claimant's binary. **Verification policy is fixed server-side**: callers may request
more replays, but cannot disable minimization, cross-checking, scope checks or dedup
(`--replays` below the policy minimum of 3 is clamped up; the old
`--no-minimize/--no-cross-check/--allow-unknown-scope` switches were removed).
It performs, in order:

1. **Claim schema check** — strict keys/types (BOM-tolerant JSON; a missing claim file
   still yields an `error` verdict; non-object roots are rejected, never crash).
2. **Artifact integrity** — exists, regular file, size within `[1, max(max_len*8, 1 MiB)]`,
   SHA-256 computed and compared if the claim supplied one.
3. **Clean rebuild** — builds the target from source with clang `-O1`, the claim's
   sanitizer (default ASan), `-fsanitize=fuzzer` (uses the manifest's build
   flags/env from `~/.aifuzz/env.sh`). Source/manifest/scope hashes are recorded
   before and after verification; files changing mid-run reject the verdict.
4. **Deterministic replay** — runs the artifact in a fresh process N times
   (default 5, minimum 3) with libFuzzer timeout/RSS/malloc limits. A run counts as
   crashed only when it exits **nonzero** AND emits structured sanitizer/libFuzzer
   evidence (`SUMMARY: AddressSanitizer:` for ASan; `runtime error:` + `SUMMARY:
   UndefinedBehaviorSanitizer` for UBSan; `ERROR: libFuzzer: deadly signal` for
   signals). Requires N/N crashed runs with one class and one stack hash. OOM
   (including ASan `out-of-memory`/`allocator is out of memory`), timeout, leak,
   wall-timeout, unknown exits, printed fake sanitizer text with exit 0, and
   non-deterministic crashes are rejected (observed class recorded).
5. **Descriptor match** — claimed class / stack hash / frame sequence must equal observed.
6. **Minimization (always)** — bounded delta-debugging byte minimizer (greedy chunk
   removal, max 150 replay attempts, predicate = same class AND same stack hash). The
   minimized artifact must reproduce the same class and stack hash deterministically
   3× to be adopted; if no byte can be removed the original artifact is kept (still
   L2) as long as it reproduces deterministically. If the minimized artifact does not
   reproduce, the verdict is rejected at L1 (a verified finding requires L2+).
   (`libFuzzer -minimize_crash=1` is not used by the verifier because its internal
   budget is 600 s and can stall verification; the triage command uses the same
   bounded minimizer with the triage time budget.)
7. **Scope check** — stack frames are classified into roles (`root`, `in_scope`,
   `harness`, `out_of_scope`, `runtime`, `unparsed`); runtime/sanitizer interceptor
   frames are skipped, the topmost non-runtime frame decides. Harness-rooted crashes
   are out of scope. Out-of-scope → status `out_of_scope`.
8. **Duplicate check** — against `scope.yaml known_bugs` and an optional
   `--registry file.json` (`[{"stack_hash": "...", "dedup_key": "...", "id": "BUG-1",
   "status": "open"}]`). Matching uses the richer **`dedup_key`** (class + normalized
   top-8 source frames + fault location; addresses/BuildIds/build paths/runtime frames
   removed) and/or the stack hash. Matches with status `fixed/resolved/closed` are
   treated as **regressions** (`regression_of`, verified as a new finding); open
   matches → status `duplicate`. Fuzzy prefix matching only applies to hashes >= 12
   chars; malformed/missing registry files fail closed as `error`.
9. **Independent cross-check (always when AFL++ is installed)** — builds the same
   target with the AFL++ driver (`afl-clang-fast` + `libAFLDriver.a`) and replays
   the verified artifact 3×; all 3 must pass the same strict crash-evidence test.
   L3 promotion requires the **same normalised class** (`class_match=true`).
10. **Fix-differential (for `type: fix` → L5)** — after L4, the verifier copies the
    target, applies `fix_patch` with `patch -p1 --batch --forward`, rebuilds the patched
    target with the same sanitizer, and replays the verified artifact 3×. All three
    runs must be clean (rc 0, no crash); a patch that fails to apply, fails to build,
    or still crashes yields `rejected` (reason `patched build still crashes (n/3)`).
11. **Severity guess + root cause** — heuristic severity from sanitizer class and
    READ/WRITE evidence; root frame with source line when the source file is local.
12. **Provenance** — verifier version, timestamp, host, clang/AFL/honggfuzz versions,
    git SHA/dirty, workdir, binary SHA-256s, artifact hashes, claim file SHA-256,
    target manifest/scope/source SHA-256s, sanitizer, policy and repro command.

### 4.3 Verdict JSON (`aifuzz.verification.v1`)

```json
{
  "schema": "aifuzz.verification.v1",
  "aifuzz_version": "0.2.0",
  "verdict_id": "...",
  "generated": "2026-12-20T04:43:00+00:00",
  "claim": {"path": "...", "sha256": "...", "data": {}},
  "status": "verified",
  "verified": true,
  "verification_level": "L4",
  "level_name": "triaged",
  "summary": "verified asan-heap-buffer-overflow crash a8a67a2ce788a00d in kv_config ...",
  "checks": [{"id": "replay_deterministic", "ok": true, "detail": "3/3 crash-like ..."}],
  "observed": {
    "class": "asan-heap-buffer-overflow",
    "stack_hash": "a8a67a2ce788a00d",
    "frames": ["fill_buffer fuzz_target.c:42", "..."],
    "deterministic": true,
    "replays_requested": 5,
    "replays_crashed": 5,
    "minimized": {"attempted": true, "ok": true, "size": 10, "original_size": 32},
    "scope": {"ok": true, "verdict": "in_scope", "reason": "..."},
    "duplicate_of": null,
    "cross_check": {"attempted": true, "ok": true, "engine": "aflplusplus", "class_match": true},
    "severity_guess": {"severity": "high", "rationale": "memory write corruption (...)"},
    "root_cause": {"function": "fill_buffer", "file": "fuzz_target.c", "line": 42,
                   "source_line": {"file": "...", "line": 42, "text": "buf[i] = (char)(i & 0xff);"}}
  },
  "artifacts": {
    "original": {"path": "...", "sha256": "...", "size": 32},
    "verified": {"path": ".../minimized", "sha256": "...", "size": 10},
    "repro_cmd": "<binary> <verified artifact>"
  },
  "provenance": {"verifier": "aifuzz.verify", "tools": {}, "git": {}, "binary_sha256": {}},
  "reasons": [],
  "next_actions": []
}
```

**Statuses** (exit code): `verified` (0) · `rejected` (1) · `out_of_scope` (1) ·
`duplicate` (1) · `error` (2). `verified` is true only for `verified`.

**Verification levels** (ladder; the highest satisfied rung is reported):

| Level | Name | Requirements |
|---|---|---|
| L0 | unverified | schema valid only, or any check failed |
| L1 | reproduced | artifact integrity + clean rebuild + N/N deterministic replay + descriptor match |
| L2 | minimized | L1 + minimized artifact reproduces the same class and stack hash |
| L3 | cross_verified | L2 + independent AFL++ build reproduces the crash with the **same class** |
| L4 | triaged | L3 + in-scope + not a known duplicate + severity/root-cause evidence |
| L5 | fix_verified | L4 + `type: fix`: patch applies, patched target builds, artifact is clean 3/3 on the patched build |

**`verified` requires L2 or higher** (minimized + in-scope + not a duplicate); `fix`
claims reach L5 only when the differential check passes. If
minimization cannot preserve the crash, the verdict is `rejected` at L1. If AFL++ is
unavailable, verification can succeed at L2 (recorded in `cross_check.detail`); if
AFL++ reproduces a different class, the verdict stays at L2 (not L3). `out_of_scope`
and `duplicate` verdicts report the highest level reached before that decision so
the evidence (real crash, real minimization) is not lost.

**Rejected by construction** (each covered by `scripts/e2e_verify.py` and tests):
wrong class, wrong stack hash, wrong SHA-256, missing artifact, non-crashing /
swapped artifact, duplicate known bug, out-of-scope crash (including harness-only
crash on a scoped target), non-deterministic crash, OOM/timeout/leak claimed as a
crash, fabricated coverage delta, coverage claim with no gain, hallucinated
functions. A verdict is always written, even for malformed JSON (`rejected`) or
internal failures (`error`) — the verifier never crashes on bad input.

### 4.4 Coverage claim verification

Builds the coverage binary once per corpus, replays each corpus, measures
`all_functions.reached` / `pct` with `llvm-cov`, and requires:

* at least one quantitative descriptor (`claimed_reached`, `claimed_pct`,
  `claimed_delta` or `claimed_functions`) — vacuous "coverage improved" claims are
  rejected at schema level; `claimed_pct` must be finite and in `[0, 100]`;
* candidate reached > baseline reached (a gain must exist);
* `claimed_reached` / `claimed_delta` exact, `claimed_pct` within ±0.15;
* every name in `claimed_functions` reached in candidate, not in baseline, and in scope;
* **at least one newly reached function is in scope** (gain only in harness/out-of-scope
  code → status `out_of_scope`).

Coverage replay is crash-resilient: if a batch replay hits a crashing input (common
for `expected_crash` targets), the batch falls back to per-file replay so non-crashing
inputs still contribute coverage.

## 5. Crash triage (`aifuzz triage`)

`aifuzz triage --target <name> --artifacts DIR_OR_FILE [--report JSON]` builds the
ASan libFuzzer binary, scans artifacts (skipping README/log/json noise), replays each
3×, classifies, rejects resource/non-deterministic artifacts, groups by **`dedup_key`**,
minimizes each unique crash (bounded delta debugging, same-class/hash verification),
scope-checks frames, guesses severity, finds known duplicates/regressions, and writes
JSON + Markdown:

```bash
aifuzz triage --target kv_config \
  --artifacts ~/.aifuzz/work/targets/kv_config/artifacts-libfuzzer-address \
  --json triage.json --md triage.md
```

Dedup with uncertainty: stack hashes (class + top-3 frames) are kept for compatibility,
but grouping uses `dedup_key = sha1(class | normalized top-8 source frames | fault
location)` with addresses, BuildIds, build paths and runtime frames normalised away.
When several distinct `dedup_key`s share one `stack_hash`, the report lists them under
`dedup.collision_candidates` instead of silently collapsing them. Every artifact in a
group is retained under `raw/` with its SHA-256 and listed in `artifacts`.

**Stack-similarity clustering (CASR-inspired):** triage additionally clusters bugs with
weighted-LCS alignment similarity (position decay 0.04, distance penalty 0.13, matching
CASR `stacktrace.rs` constants) and **complete-linkage** merging at threshold 0.7
(CASR merges at distance < 0.3). Each bug gets `cluster_id`; `report.clustering` lists
clusters with members/artifacts/similarity_min. Differences from CASR are explicit:
frames are matched by normalized function name (not file/line/module/offset tuples),
the score is normalised by the maximum self-score, crashes of different class families
are never merged (AIFuzz safety gate), and there is no ptrace/ASLR or exploitability
severity class. Raw stacks are always retained.

## 6. Agent integration

### 6.1 MCP server (`aifuzz mcp`)

Newline-delimited JSON-RPC 2.0 on stdio; logs go to stderr only. Tools:

| Tool | Purpose |
|---|---|
| `aifuzz_list_targets` | targets, engines, sanitizers, `expected_crash`, has scope? |
| `aifuzz_scope` | full scope map (`target`, optional `refresh`, `limit`) |
| `aifuzz_agent_guidance` | compact prompt block: where to look/not look + claim contract |
| `aifuzz_scope_check` | classify crash frames (`target`, `frames`) |
| `aifuzz_verify_claim` | verify a claim object or claim file (`replays` >= 3, `workdir`); policy is server-side |
| `aifuzz_triage` | triage an artifacts directory (`minimize`, `max_artifacts`, `sanitizer`) |
| `aifuzz_validate` | run the full validator on one target (may take minutes) |
| `aifuzz_last_report` | summary of `~/.aifuzz/work/report.json` |

Example session (client → server):

```json
{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}
{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"aifuzz_agent_guidance","arguments":{"target":"libpng_decode"}}}
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"aifuzz_verify_claim","arguments":{"claim_path":"claim.json"}}}
```

The server instructions tell the agent: *only findings whose verdict status is
`verified` may be reported; self-reported evidence is not a finding.*

### 6.2 Harness agent loop (`aifuzz agent`)

```bash
aifuzz agent --spec specs/agent_demo.yaml \
  --llm-command 'ollama run qwen2.5-coder' \
  --scope-target libpng_decode \
  --workdir ~/.aifuzz/agent
```

* The prompt includes the harness standard, the full `fzdata.h` API, optional scope
  guidance (`--scope-target` injects the target's `look_here`/`do_not_look` block),
  and structured validator failures for repair.
* LLM output is sanitized (markdown fences stripped), saved as `iter-N.c`, hashed,
  and recorded in `transcript.jsonl` (prompt hash, candidate hash, gate result,
  coverage, failures, timing).
* On acceptance the agent writes `agent-result.json` (schema `aifuzz.agent_result.v1`)
  with validator report hash, coverage, provenance. If the validator's crash-hunt
  found a crash, the agent auto-submits an `aifuzz.claim.v1` to the independent
  verifier (`agent-claim.json` → `agent-verification.json`); a rejected verdict fails
  the run (`--no-verify` skips this check).

## 7. Using your own targets (outside this repo)

Set `AIFUZZ_TARGETS_DIRS` to an `os.pathsep`-separated list of directories, each
containing target subdirectories with `manifest.yaml`:

```bash
export AIFUZZ_TARGETS_DIRS=/path/to/my-fuzz-targets
aifuzz list
aifuzz scope --target my_parser
aifuzz check --target my_parser
```

The target directory layout is unchanged (`manifest.yaml`, `scope.yaml`, sources,
seeds, dictionary, optional `seed_gen`). Targets from extra roots appear in `list`,
`scope`, `check`, `fuzz`, `triage`, `verify` and MCP.

## 8. CLI summary

```text
aifuzz doctor                 toolchain/engine/target readiness (exit 1 if not ready)
aifuzz list [--json]          targets and metadata
aifuzz scope --target T       scope map: look_here / already_covered / do_not_look
aifuzz scope-check --target T --frame "fn file:line"
aifuzz check [validator opts]  gates: build/smoke/speed/stability/crash-hunt/lint/coverage
aifuzz fuzz --target T --duration MIN   multi-engine ensemble campaign
aifuzz orchestrate --plan FILE           campaign plan across targets
aifuzz triage --target T --artifacts P   replay/minimize/dedupe(dedup_key)/scope/severity report
aifuzz verify CLAIM.json [--json OUT] [--md OUT] [--registry FILE] [--replays N]
aifuzz bisect --target T --artifact A --good REV --bad REV [--repo R] [--json OUT]
aifuzz regression --target T --corpus DIR [--md OUT] [--json OUT]  # exit 0 clean / 1 regression
aifuzz corpus --target T --corpus D --out OUT   libFuzzer -merge=1 minimization
aifuzz report --input REPORT.json [--md OUT] [--sarif OUT]   Markdown / SARIF 2.1.0 export
aifuzz sandbox --probe                          bwrap/unshare availability + probe
aifuzz coordinator --workdir DIR [--port P]     distributed SQLite queue + corpus service
aifuzz worker --coordinator URL --token TOKEN   remote worker (campaign slices + uploads)
aifuzz enqueue --coordinator URL --token TOKEN --target T --duration-sec N
aifuzz jobs --coordinator URL --token TOKEN [--status]
aifuzz fuzz --target T --duration MIN --scheduler adaptive [--slice-sec N]
aifuzz benchmark --suite SUITE.yaml [--json OUT] [--md OUT]
aifuzz agent --spec S --llm-command C           LLM harness loop + verification
aifuzz fix-agent --target T --artifact A --llm-command C   LLM patch -> verifier L5/L6 loop
aifuzz mcp                                      MCP stdio server
```

`--sarif OUT` is available on `verify`, `triage`, `regression`, `bisect` and `report`
(SARIF 2.1.0 with rules, message, normalized URIs, valid line regions
`startColumn:1/endColumn:2`, and `partialFingerprints`). `report --sarif` supports
triage, regression, verification, bisect, validator and campaign reports. Process
sandboxing: `AIFUZZ_SANDBOX=1` wraps read-only replay commands with bubblewrap
(preferred) or unshare (weaker); `AIFUZZ_SANDBOX=require` fails closed. `aifuzz sandbox
--probe` exits nonzero when unusable, and `aifuzz doctor` fails when
`AIFUZZ_SANDBOX=require` but the sandbox is unusable (probe cache keyed by backend +
workdir). Caveat: bwrap `--ro-bind / /` still exposes host files read-only (including
`$HOME`/environment), so it is not a secret-isolation boundary. Containers that block
user namespaces (e.g. the Colab container: bwrap/unshare probes failed with `Operation
not permitted`) must rely on Docker hardening (`--cap-drop=ALL --network none
--read-only --tmpfs /tmp --security-opt no-new-privileges --pids-limit/--memory`, never
`--privileged`).

Legacy scripts (`tools/harness_check.py`, `tools/campaign.py`, `tools/harness_agent.py`,
`tools/orchestrator.py`) are compatibility shims over the package and keep working.

## 9. Production practices and guarantees

* **Hermetic**: workdirs under `~/.aifuzz/...`; validator never writes to target
  trees; verifier writes only under its workdir; `seed_gen` output goes to workdir.
* **Crash-proof**: per-gate timeouts, per-target exception capture, incremental
  report writes; verifier catches every exception into an `error` verdict.
* **Exit codes**: validator 0/1/2 (pass/fail-closed-no-gates/fail); verify 0/1/2;
  doctor 0/1; MCP returns JSON-RPC errors without dying.
* **No hidden trust**: every verdict lists each check and its detail; provenance
  includes tool versions, hashes and git state; the verifier ignores claimant
  commands and binaries. The validator's target-fidelity gate rejects vacuous
  harnesses and locally redefined target symbols; `aifuzz regression` replays a
  corpus as a CI regression suite; `aifuzz bisect` attributes regressions to the
  first bad commit in a temporary worktree.
* **Security**: fuzzed targets execute untrusted inputs. Run workers in containers
  with dropped capabilities, no egress and memory limits (see `Dockerfile`, roadmap);
  never run `aifuzz` on untrusted targets on a machine holding secrets.
* **Packaging**: `pyproject.toml` exposes the `aifuzz` console script; `python3 -m
  aifuzz` works without installation from the repo root; dependencies: Python >=3.10,
  PyYAML; engines: clang/libFuzzer, AFL++, honggfuzz, LLVM tools.

## 10. Known limitations / roadmap

* **Static reachability**: clang AST engine is the default when clang is available
  (project headers discovered via `clang -MM` are folded into TUs; partial/failed TU
  parses fall back to the heuristic in `auto`, while explicit `clang-ast` marks partial
  results and returns unknown for non-reached names); heuristic fallback remains for
  environments without clang. Clang AST JSON is not a stable format across clang majors
  and may be incomplete; cache keys include source path, include dirs, clang version,
  file content, flags, cache version, and resolved/transitive dependency contents.
  "Unreachable" is a deprioritization hint, never proof; dynamic coverage overrides it.
  External `reachability_file` (Fuzz Introspector-style JSON / AFL++ `fuzz-reachability`
  v2) remains the highest-confidence path.
* **Clustering**: CASR-inspired weighted-LCS + complete linkage differs from CASR in
  frame identity (function name vs file/line/module tuples), normalisation, class
  gating and severity classes; threshold 0.7 is not calibrated on labelled corpora.
* **Fix-differential** (`type: fix`, L5): requires both `---`/`+++`/`diff --git` patch
  paths in-scope, rejects `/dev/null`, rename/copy, binary and absolute/`..` paths,
  compares the actual changed files after `patch -p1` with the checked targets, and
  requires the patched build to build, artifact clean 3/3 and at least one seed clean;
  relative paths resolve against the claim base directory. **L6 fix_remediated** adds
  manifest-configured `verify.functional_tests` and/or `verify.variant_pocs` (bounded
  artifact mutants that crash the vulnerable build and are clean on the patched build).
  Even L6 is evidence-based remediation, not a formal semantic proof of root-cause
  repair; functional tests are trusted target configuration, not claimant commands.
* **Semantic usage audit** is heuristic (return-used/input-derived taint; fail-closed
  when `target_functions`/`require_*` gates are declared and coverage/AST cannot run);
  unbraced control bodies, `(void)` casts, comma LHS, helper taint, copy calls,
  compound assignments, declaration-ID shadowing and C++ methods are handled, but
  macros, out-params, indirect calls and unusual control flow can still false-positive/
  false-negative. Domain oracles/assertions remain the ground truth (`semantic_oracle`
  / `python_semantic` examples show the pattern).
* **Languages**: C/C++, Python/Atheris and Rust/cargo-fuzz adapters are implemented
  and tested (Rust via `examples/rust/rust_demo` + `scripts/setup_rust.sh`); Java
  (Jazzer), Go and binary-only targets (WinAFL/Jackalope on Windows, AFL++ QEMU/Frida)
  are not implemented in this environment.
* **Scope coverage is seed/corpus-dependent**: pass `--corpus` with the latest
  campaign corpus for the most accurate look_here ranking.
* **Severity is a heuristic**, not exploitability proof; LLM triage summaries must
  cite raw evidence and never replace the verifier verdict.
* **Sandboxing**: wrapper exists (`bwrap` preferred, `unshare` weaker) but requires
  user-namespace support; the Colab container blocks it (probe failed), so production
  workers must use Docker hardening/VM isolation. Wrapper is opt-in (`AIFUZZ_SANDBOX`)
  and applied to read-only replay paths, not to builds/campaigns. bwrap's read-only
  root bind still exposes host files (including `$HOME`) and environment variables, so
  it is not a secret-isolation boundary.
* **Distributed workers** are implemented as an HTTP/SQLite coordinator + worker pool
  with a content-addressed corpus/artifact store and Prometheus metrics, validated on
  Colab with a coordinator + one worker (local host); the transport is plain HTTP with
  a shared token, so untrusted networks need a TLS reverse proxy, and there is no
  multi-tenant RBAC or remote build farm yet.
* **Adaptive scheduler / benchmark** are implemented (`--scheduler adaptive`, `aifuzz
  benchmark`), but scheduler hyperparameters and benchmark suites are still small-scale
  self-test evidence, not calibrated against large real-world corpora.
* **Rust adapter** requires nightly Rust + cargo-fuzz installed on the worker; coverage
  measurement and AFL++ cross-check are skipped for Rust (maximum verified level L2).
  Scope frames skip Rust std/core/alloc/cargo-registry frames and map the cargo-fuzz
  copied source path to the manifest source; lint is lexical (macros/re-exports not
  followed) and `build.cargo_deps` rejects path/git/registry dependency sources.
* **AI fix-agent** validates against the verifier and uses a single configurable LLM
  command; real-model remediation quality is not benchmarked at scale and the agent
  has no tool-permission sandbox beyond the verifier's patch scope rules.
