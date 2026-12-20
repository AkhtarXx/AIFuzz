# Final Expert Review — Remediation Trace

**Source review:** `docs/reviews/final_expert_review.md` (2026-12-20, fresh-context
adversarial review of the Pass 3 gap-closing code). **Status:** every finding (C1,
H1–H5, M1–M4, L1) and every doc correction was addressed in `main` with regression
tests; post-remediation Colab validation is recorded in `docs/VALIDATION_REPORT.md`.

## Finding-by-finding

### C1 (Critical) — L5 patch scope trusted only `+++`
- `aifuzz/verify.py`: `_patch_paths()` now parses `---`, `+++` and `diff --git` headers,
  strips `a/`/`b/` prefixes, rejects `/dev/null` creation/deletion, rename/copy headers,
  binary patches, absolute paths and `..` components. `_verify_fix()` checks every old
  and new path against scope + forbidden manifest/scope names, snapshots the copied
  target tree before/after `patch -p1`, and requires the actual changed file set to
  equal the checked target-side paths.
- Tests: `tests/test_verify_unit.py::test_patch_paths_checks_both_sides_and_forbidden_forms`;
  `tests/test_integration_verify.py::test_verify_fix_differential_l5` (now also rejects
  a `--- a/manifest.yaml / +++ b/fuzz_target.c` mismatch and a `/dev/null` deletion);
  e2e `positive_fix_differential`, `reject_out_of_scope_fix_patch` pass on Colab.

### H1 (High) — semantic gate failed open
- `aifuzz/validator.py`: declaring `fuzz.target_functions` makes the semantic audit
  mandatory. Coverage skipped/missing or a `coverage.gate` that did not run fails the
  target; semantic `available: False` or an incomplete harness parse (any source failed)
  fails the gate. `require_input_derived` without `target_functions` (and
  `require_checked_returns` without it) is rejected in manifest validation. Gate failure
  now forces target status `fail` even when engine lanes were skipped.
- `aifuzz/semantic.py`: any harness source that is missing/unreadable/unparseable marks
  the audit `available: False` (no partial pass); `SEM_CACHE_SCHEMA` bumped.
- `aifuzz/validator.py::coverage_measure_full`: missing `target_functions` reasons are
  appended even if the scope/function block is empty.
- Tests: `tests/test_harness_check.py::test_semantic_gate_fails_closed_when_coverage_skipped`,
  `::test_semantic_gate_fails_closed_when_ast_unavailable`,
  `::test_manifest_rejects_source_path_traversal`; Colab `pytest` + validator
  `semantic_oracle`/`python_semantic`/libpng lanes.

### H2 (High) — `require_checked_returns` bypasses; taint misses/false positives
- `aifuzz/semantic.py`: return-used classification now treats unbraced `if`/loop bodies,
  `(void)` casts, comma-expression LHS and statement contexts as ignored (conditions are
  used); taint uses declaration IDs (shadowing-safe), propagates through local
  initializers, assignments/compound assignments, `memcpy`/`memmove`/string-copy calls
  and interprocedural harness helper calls; `CXXMethodDecl`/member calls are recognized.
- Tests: `tests/test_semantic.py::test_semantic_return_used_bypass_contexts`,
  `::test_semantic_interprocedural_taint_memcpy_compound_and_shadowing`,
  `::test_semantic_cpp_methods_and_member_calls`; existing Colab clang integration test.
- Residual limitation documented: macros, out-params, indirect calls and unusual control
  flow can still evade the heuristic; domain oracles remain ground truth.

### H3 (High) — static AST false unreachable; unsafe cache
- `aifuzz/static_ast.py`: project headers discovered via `clang -MM` (plus resolved
  project files) are included in AST parsing so header inline callers and header
  dispatch tables contribute edges; system headers stay excluded. `_aggregate` records
  `partial`/`failed_files`; `static_reach.analyze()` falls back to the heuristic in
  `auto` when any TU fails, and `lookup()` returns unknown for non-reached functions in
  partial results. Cache key now includes source path, target/include dirs, clang
  version, flags, resolved header hashes, transitive dependency hashes and
  `CACHE_VERSION` (bumped to 3); `_load_cache` validates version and safely coerces bad
  line/file values; `_read_loc`/`parse_ast_json` guard non-numeric lines.
- Tests: `tests/test_static_ast.py::test_ast_includes_project_header_dispatch_and_inline_callers`,
  `::test_ast_partial_failure_is_conservative_and_auto_falls_back`,
  `::test_ast_cache_version_and_corrupt_line_guards`,
  `::test_clang_ast_integration_and_cache` (Colab).

### H4 (High) — triage dropped `python-exception`
- `aifuzz/verify.py`: added `is_crash_like()` shared by `_replay`, AFL++ cross-check and
  triage. `aifuzz/triage.py` uses it instead of a stale predicate.
- Tests: `tests/test_triage_unit.py::test_python_exception_is_crash_like_in_triage`
  (functional mocked triage run yielding `unique_bugs == 1`, class `python-exception`).

### H5 (High) — relative `fix_patch` resolved against patched cwd
- `aifuzz/verify.py`: `fix_patch`, crash artifact, coverage corpus paths and helper
  `resolve()` now `.resolve()` relative to the claim base directory before `cwd` changes.
- Tests: `tests/test_integration_verify.py::test_verify_fix_differential_l5` uses
  relative `fix.patch`/`bad.patch`; `tests/test_verify_unit.py` path checks.

### M1 (Medium) — clustering threshold / runtime filter
- `aifuzz/cluster.py`: rejects non-finite/out-of-range/bool thresholds with `ValueError`;
  bare-name runtime-frame fallback filters runtime prefixes. `class_family` intentionally
  mirrors `verify._norm_class` (UBSan class is reported as `ubsan`; subtype collapse is
  not a data-loss path).
- Tests: `tests/test_cluster.py::test_invalid_threshold_and_bare_runtime_names`.

### M2 (Medium) — fingerprints, lookup, demangling, static counts
- `aifuzz/static_reach.py`: `static_fingerprint` hashes `extra_sources` files/dirs and
  all three reachability files (`reached.txt`, `not_reached.txt`, `reachability.json`);
  `lookup` respects `file` using `defined_files` and demangles Itanium names (c++filt +
  built-in basic fallback) in both external and local lookups.
- `aifuzz/scope.py`: `_dir_fingerprint` hashes recursive file contents (same-size/mtime
  edits detected); effective `static.unreachable_functions` excludes dynamic mismatches
  (raw count kept as `raw_unreachable_functions`).
- Tests: `tests/test_static_reach.py::test_static_fingerprint_extra_sources_and_reachability_json`,
  `::test_lookup_respects_file_and_demangles_external_names`,
  `::test_dynamic_coverage_overrides_static_unreachable`;
  `tests/test_scope.py::test_scope_fingerprint_hashes_corpus_content_and_nested_files`.

### M3 (Medium) — lint bypasses
- `aifuzz/validator.py`: Python lint rewritten on `ast` (resolves `import ... as` and
  `from ... import ... as`, accepts `from atheris import Setup, Fuzz`); C lint adds
  `_Exit`; ABI check runs on comment-stripped source so commented
  `LLVMFuzzerTestOneInput` is rejected.
- Tests: `tests/test_harness_check.py::test_lint_python_resolves_aliases_and_from_imports`;
  existing lint tests.

### M4 (Medium) — SARIF / report
- `aifuzz/sarif.py`: regions use `startColumn: 1`, `endColumn: 2`; URIs normalized
  (backslashes, Windows drive → `file:///C:/...`, spaces percent-encoded, empty →
  `aifuzz://unknown`); `to_sarif` supports validator and campaign reports via
  `report --sarif`.
- Tests: `tests/test_sarif.py::test_sarif_region_columns_and_uri_normalization`,
  `::test_validator_and_campaign_reports_to_sarif`;
  `tests/test_cli.py::test_cli_report_renders_validator_report` (now also writes SARIF).

### L1 (Low) — manifest/sandbox
- `aifuzz/validator.py`: `sources` and `fuzz.dict`/`seeds`/`seed_gen` reject absolute,
  drive-letter and `..` paths.
- `aifuzz/sandbox.py`: probe cache keyed by backend + resolved workdir; probe builds
  bwrap with that workdir; docstring documents that bwrap `--ro-bind / /` still exposes
  host `$HOME`/environment read-only.
- `aifuzz/cli.py`: `aifuzz sandbox --probe` exits 1 when probe fails/unavailable;
  `aifuzz doctor` marks sandbox required under `AIFUZZ_SANDBOX=require` and exits 1 if
  required-but-unusable.
- Tests: `tests/test_sandbox.py::test_probe_cache_key_includes_workdir`,
  `::test_cmd_sandbox_probe_exit_code`; `test_harness_check.py` path traversal tests.

## Doc corrections applied
- Static cache/header/partial-fallback/fingerprint claims corrected in `README.md`,
  `docs/HARNESS_STANDARD.md`, `docs/AGENT_HARNESS.md`, `docs/PERSONA_REVIEWS.md`.
- L5 wording corrected (both patch sides, `/dev/null`/rename/binary rejection, actual
  changed-file comparison, relative path base, L5 = L2+/L4 with AFL++).
- Semantic fail-closed behavior + remaining heuristic caveats documented.
- Python triage/lint/Windows `/bin/sh` qualification documented.
- SARIF `report --sarif` supported schemas, region columns and URI normalization
  documented.
- Sandbox probe exit codes, `doctor` require behavior and bwrap host-FS caveat
  documented.

## Verification after remediation
- Local Windows: `python -m pytest tests -q` → **168 passed, 15 skipped** (clang/Atheris
  integration tests skipped locally by design).
- Colab T4 high-RAM: `python3 -m pytest tests -q` → **183 passed** (0 skipped).
- Colab e2e: `python3 scripts/e2e_verify.py` → **19/19** (L4/L5 + out-of-scope patch
  rejection).
- Colab full validator: **19/19 PASS, 0 SKIP** (7 targets); generated libpng LLM
  harness re-validated **PASS** with semantic `available: true` and both target
  functions' returns checked.
- Colab libpng scope refresh: clang-AST, 11 active TUs, 9 coverage-less TUs skipped
  with warning (unknown), 403 defined / 246 reachable / 157 unreachable, 0 unknown,
  0 dynamic/static mismatches; 36 in-scope unreachable / 116 reachable-uncovered.
- Colab triage/regression/SARIF: 1 unique bug, cluster `C-211b9de43abf`, minimized
  22→10 bytes; triage SARIF region `startLine 42/endLine 42/startColumn 1/endColumn 2`;
  regression clean (2 files, 0 crashes); `report --sarif` on validator report yields
  19 `aifuzz-validator` results. Colab sandbox CLI reality check: `aifuzz sandbox
  --probe` exits 1 (bwrap namespace `Operation not permitted`) and
  `AIFUZZ_SANDBOX=require aifuzz doctor` exits 1 with `NOT READY` (default doctor keeps
  the sandbox optional). Evidence refreshed under `docs/validation/`; see
  `docs/VALIDATION_REPORT.md` §11 and `docs/validation/README.md`.
