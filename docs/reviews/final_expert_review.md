# Final Expert Review — AIFuzz gap-closing pass

**Date:** 2026-12-20. **Baseline:** `python -m pytest tests -q` → **146 passed, 15 skipped** (Windows; clang/Atheris tests skipped). Reviewed merged gap work with temp-dir repros; no repo edits except this file.

> **Remediation:** all findings below were fixed and regression-tested; see
> `docs/reviews/final_expert_review_remediation.md` and `docs/VALIDATION_REPORT.md`.

## Verdict

Core verification (schema, strict crash evidence, replay policy, registry, path safety) is sound and artifacts match headline numbers. But new layers have **one Critical L5 bypass**, **several High fail-open/bypass bugs** (semantic gate, static reachability, Python triage), and doc overclaims. Not ready to sign off on L5 or semantic/static gates as fail-closed.

## Findings

### C1 — Critical: L5 patch scope check trusts only `+++`; GNU patch patches the existing `---` file
`verify.py:919-932` extracts only `+++` paths; `verify.py:967-984` checks only those; `verify.py:995` runs `patch -p1 --batch --forward`. GNU patch uses existing old (`---`) file when new (`+++`) path is absent. Repro with GNU patch on a copy of `targets/libpng_decode`: `fuzz_target.c` is out-of-scope harness, `pngread.c` is in-scope and absent; patch `--- a/fuzz_target.c / +++ b/pngread.c` checked `['pngread.c']` and patched `fuzz_target.c`. Same trick modifies forbidden `manifest.yaml` via `+++ b/src/newfile.c`. `+++ /dev/null` is skipped, so deleting `manifest.yaml` alongside an in-scope edit passes and applies. Harness-neutering patches reach L5.
**Fix:** parse both `---`/`+++` and `diff --git`; reject `/dev/null`/deletions; forbid if either name is out-of-scope/forbidden; after applying, compare actual changed files with the checked set.

### H1 — High: Semantic gate fails open when coverage is skipped or AST unavailable
`validator.py:1426-1448` runs semantic only if coverage lacks `"skipped"`, and applies gate reasons only `if sem.get("available")`. Mock repro with `target_functions`/`require_checked_returns`/`require_input_derived`: mocked `coverage_measure` → `{"skipped":"no profile written"}` gives **status pass**; semantic `available: False` with coverage present gives `gate: {"ok": true}`, **status pass**. `require_input_derived: true` without `target_functions` passes `validate_manifest` (`validator.py:267-268`) and is never evaluated (`validator.py:1427`).
**Fix:** fail when required gates cannot run (coverage skipped, AST unavailable/warnings); reject `require_input_derived` without `target_functions`.

### H2 — High: `require_checked_returns` bypassable; taint heuristic wrong both ways
`semantic.py:356` treats any CallExpr whose parent is not `CompoundStmt` as return-used. AST repros gave `return_ignored_calls == 0` for unbraced `if (c) target_fn(...)`, `(void)target_fn(...)`, and `target_fn(...), 0`. Taint: helper `do_parse(buf,len){return target_fn(buf,len);}` called from entry → 0 (non-entry seed empty, `semantic.py:381-384`); bare `memcpy(buf,data,size); target_fn(buf);` → 0; `x += data[0]` → 0; local `int data=0; target_fn(&data)` → 1. C++ `CXXMethodDecl`/`CXXMemberCallExpr` ignored (`semantic.py:330,183`), reporting `not_called`.
**Fix:** classify statement contexts (unbraced control bodies, `(void)` casts, comma LHS), propagate taint through helpers, handle compound assignments/call side effects, resolve declarations.

### H3 — High: Static AST marks real code unreachable; cache unsafe
`static_ast.py:162` skips file-scope declarations attributed to headers, so header dispatch tables/inline callers yield no edges; AST repro gave `unreachable: ['cb_from_header_table','called_from_hdr_inline']`. Partial TU failure: `_aggregate` sets `available` true when entry exists (`static_ast.py:342`); with `b.c` failing and `a.c` holding the entry, result is `available: True`, `unreachable: ['leaf']` (called only from `b.c`), and `auto` does not fall back (`static_reach.py:340-346`). Cache key omits source path/include dirs/headers not in `files`; `CACHE_VERSION` unchecked on load (`static_ast.py:234`); version-999 poisoned cache accepted; `"line":"not-a-number"` raises uncaught `ValueError` (`static_ast.py:250`).
**Fix:** key on source path, include dirs, transitive headers, cache version; validate with guards; partial parses unavailable/fallback; header refs conservative.

### H4 — High: Python triage drops every `python-exception` crash
`triage.py:160` crash_like omits `python-exception` while `verify._replay` marks it crashed (`verify.py:263`). Mocked triage of a deterministic `python-exception` artifact gave `unique_bugs: 0`, `non_crashes: 1`, reason `"non-deterministic or not crash-like"`. **Fix:** reuse `verify_mod`'s crash-like predicate or include `python-exception`.

### H5 — High: L5 relative `fix_patch` path resolved against wrong cwd
`verify.py:947-948` builds `Path(base_dir)/fix_patch` unresolved; `verify.py:995-996` runs `patch -i <path>` with `cwd=fixed_root`. `aifuzz verify claim.json` (base_dir `"."`) runs `-i fix.patch` inside copied target; only absolute paths work (tests use absolute). **Fix:** `.resolve()` patch/artifact/corpus paths before cwd changes.

### M1 — Medium: Cluster accepts NaN threshold (merges all)
`cluster.py:280`: `best_sim < threshold` is false for NaN, merging all entries regardless of class/frames. Repro: `cluster_crashes(entries, threshold=float("nan"))` → 1 cluster `[0,1,2]` across classes. **Fix:** validate finite threshold in [0,1]. Minor: `class_family` collapses all UBSan subtypes (`cluster.py:97-98`); bare-name fallback skips runtime filter.

### M2 — Medium: Static/scope fingerprint staleness and external-name gaps
`static_reach.py:411-421` ignores `extra_sources` contents and `reachability.json` in a dir (fingerprint unchanged after editing both). `scope.py:645-657` hashes only top-level corpus/seed name:size:mtime, not content. `lookup` ignores `file` (`static_reach.py:363`); external mangled C++ names are not demangled (`lookup("foo")` on `_Z3foov` → `None`). Dynamic mismatch override sets status `covered`, but `static.unreachable_functions` still counts it (`scope.py:483`). **Fix:** hash extra sources/all reachability files/recursive corpus; demangle names; recompute static counts after overrides.

### M3 — Medium: Python lint bypassed by aliases; valid alias imports fail
`validator.py:873-886` uses line regexes. Repro with aliases (`from sys import exit as e; e(0)`, `import os as o; o._exit(0)`, `import time as t; t.time()`, `import random as r; r.random()`, `import subprocess as sp; sp.run(...)`, `import socket as sk; sk.socket()`) gave **zero findings**; `from atheris import Setup, Fuzz` gave two false errors. C lint misses `_Exit`; `lint_target` accepts `/* LLVMFuzzerTestOneInput */` as ABI (`validator.py:958`). **Fix:** Python `ast`; clang/token analysis for C.

### M4 — Medium: SARIF/CLI gaps
`_location` emits `startColumn: 1, endColumn: 1` (`sarif.py:84-85`), violating SARIF 2.1.0's same-line `endColumn > startColumn` rule; URIs are raw (`C:\repo\...`, empty `""`). `aifuzz report --input docs/validation/validator_report.json --sarif out.sarif` exits 2 (`unsupported report schema: None`) though README shows `report --sarif`; only triage/regression/verification/bisect supported (`sarif.py:22-27`). **Fix:** `endColumn: 2`/omit columns; normalize URIs; support or document schemas.

### L1 — Low: Manifest/sandbox gaps
`validate_manifest` accepts `sources: ["../evil.py"]` (`validator.py:197-201`). `sandbox --probe`/`doctor` exit 0 when unusable; bwrap ro root still reads host `$HOME`/env; probe cache ignores `workdir` (`sandbox.py:96`).

## Attacks that held up

Claim schema rejects bad types/empty frames/non-finite pct; malformed claims yield verdicts. Strict crash evidence rejects fake sanitizer text at rc 0 and ASan OOM; non-determinism rejected. Verifier clamps replays ≥3; bad/missing registry fails closed; GNU patch rejects `..`. Deletion-only/no-seed/no-op L5 patches rejected (`verify.py:1048-1050`). Cluster identical=1.0, symmetric, bounded, deterministic complete-linkage, class-gate. Scope fail-closed; dynamic override; out-of-scope precedence; runtime filtering. Baseline 146 passed/15 skipped.

## Doc corrections

1. **Static:** "all header hashes"/"cache entries versioned" false (only resolved `files` headers; version unchecked). "`auto` falls back if AST parsing fails" false for partial TU failure. "Fingerprint hashes … corpus contents" is mtime/size only; extra sources/reachability.json omitted.
2. **L5:** "every file in the patch is in-scope" is false (`---`/deletions bypass); "L5 = L4 + fix" is inaccurate — an L2 fix reaches L5 when AFL++ is absent.
3. **Semantic:** "fails when required return ignored/no input-derived call" is false when coverage skipped/AST unavailable; add unbraced-control/void-cast/helper/shadowing caveats.
4. **Python:** "triage support" false (`python-exception` dropped); lint bypassable via aliases; Windows claim needs `/bin/sh` qualification.
5. **SARIF:** `report --sarif` on validator reports fails; document schemas or add support; add region-column caveat.
6. Validation numbers match artifacts (19/19, 161 Colab, libpng 511/233/81/97, AST 20 TUs/422/246/176); local 146/15 accurate. `04_gap_closing_factcheck.md` flags remaining issues.
