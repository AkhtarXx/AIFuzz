# Persona Review — MID Fuzzer (3–7 yrs)

I maintain four C/C++ harnesses in CI, run libFuzzer nightly and AFL++ on a box under my desk, and lose too much time re-running repros and deduping crash folders. I read the docs, ran the CLI on Windows, and tried to break the verifier with bad claims. `pytest tests -q`: 65 passed, 7 skipped (the 7 are clang-dependent integration tests, so the end-to-end verify path is not exercised on this machine).

## 1. Daily loop

The shape is right: scope → check → fuzz → triage → verify → report is what I do anyway, and the CLI is one `python -m aifuzz` away. Two things would bite immediately. First, the docs say every command discovers targets via `AIFUZZ_TARGETS_DIRS` (AGENT_HARNESS.md §7), but `check` hardcodes `harness/examples` and `targets` (`validator.py:1195-1196`) and `campaign.py:20-25` has its own repo-only `find_target_dir`. My harnesses live in another repo; `aifuzz check --target my_parser` would find nothing and exit 2. Second, the MID loop says `aifuzz scope --target T --corpus <latest_corpus>`, but the scope cache key hashes only manifest + scope.yaml and the cache lookup ignores `corpus_dir` (`scope.py:502-508`, `519-527`). After the first seed-based run, my `--corpus` flag silently returns the cached seed map unless I remember `--refresh`. That is the silent staleness this repo claims to reject. `triage` and `verify` each do a cold rebuild — defensible for independence, slow interactively.

## 2. Scope map

For a single-TU self-test target it is clear and the `look_here`/`do_not_look` split is useful. For real codebases it is still a hand-maintained allow/deny list joined to dynamic coverage. Missing: static reachability, build flags/`compile_commands.json` so I can see which TUs and `#ifdef` paths actually made it into the binary, and any distinction between "linked but unreached" and "not linked at all" — unlinked functions simply vanish. The libpng `scope.yaml` shows the false "where not to look" risk: `*/intel/*` is excluded as "arch-specific generated code" (`scope.yaml:60-61`), yet `setup_wsl.sh:52-55` configures libpng with defaults on x86_64, which builds SSE2/AVX paths that process attacker data. A real SIMD bug would be rejected as out of scope. Conversely `pngwrite.c`/`pngwutil.c` etc. are marked in-scope low priority with the note "not exercised by decode harness" (`scope.yaml:41-52`), so dead-for-this-harness write code can still surface in `look_here`. Scope checking also trusts only the topmost parseable frame (`scope.py:443-469`); if ASan's top frame is an interceptor or the harness wrapper, an in-scope library bug becomes `out_of_scope`, and a lower out-of-scope frame is never checked.

## 3. Verification protocol

The statuses/levels/exit codes are mostly honest: tampered SHA and missing artifacts were rejected at L0 with exit 1. Holes I found:
- `--allow-unknown-scope` is parsed and stored (`cli.py:131`, `verify.py:54`) but never read; `unknown` scope is always `out_of_scope` (`verify.py:441`, `509`).
- L3/L4 promotion checks only `crash_like` on the AFL++ build (`verify.py:478-487`); `class_match` is recorded but not required, so a different crash in the AFL build still reaches L4. Promotion is also gated on `level == "L2"`, so `--no-minimize` can never reach L3/L4.
- `claimed_frames` compares only the top frame's function name (`verify.py:145-160`); fabricated lower frames or wrong file:line pass, contradicting "must match exactly".
- `_find_known_bug` ignores `status` (`verify.py:201-221`), so a `fixed` bug that regresses is reported `duplicate` (exit 1) rather than verified.
- Windows: a UTF-8 BOM claim (PowerShell default) is rejected as invalid JSON (`verify.py:672`); I reproduced `rejected L0: Unexpected UTF-8 BOM`.
- Missing claim file exits 2 and writes no verdict JSON (observed), contrary to "a verdict is always written".

Coverage claims can omit every claimed number; any `delta > 0` from arbitrary directories is then `verified` L1. That is cheap to game.

## 4. Triage/dedup/minimization honesty

The stack-hash caveat is documented and raw files stay on disk. But the report does not keep collapsed artifacts reviewable: only the first artifact's path/sha is stored, the rest are just `artifact_count` (`triage.py:112-118`), contradicting AGENT_HARNESS.md:327-329. `max_artifacts` truncation is silent (`collect_artifacts` returns at cap, `truncated` stays false; `triage.py:18-41`, `95-98`). `budget_sec` is only checked in the replay loop; minimization runs afterwards unbounded (`triage.py:120-140`), so 50 unique crashes can take hours against a 300 s budget. Resource classification is order-sensitive: ASan "allocator is out of memory" does not match the `oom` patterns in `classify_crash_output` (`validator.py:582-607`) and would be classified `asan-allocator`, i.e. crash-like. Also `_replay` runs the binary without `-timeout`, relying on a `timeout_sec+60` wall guard (`verify.py:164-176`).

## 5. Top 5 improvements (effort) and bugs

1. **Target discovery + scope cache keying (S):** use `common.target_roots()` in `validator.main` and `campaign.py`; include corpus path/mtime, source mtimes and env.sh in the scope fingerprint, and never serve cache when `--corpus` is given.
2. **Verifier soundness (S–M):** require class match + hash match for L3, validate all claimed frames, honor/remove `allow_unknown_scope`, treat fixed bugs as regressions, enforce replays ≥ 3, accept BOM, always emit verdict JSON.
3. **Triage retention/budget (M):** store every collapsed artifact path+sha, copy raw artifacts into the triage dir, set `truncated` on the `max_artifacts` cap, check budget before each minimize and cap total minimize time.
4. **Scope inputs for real code (M–L):** compile-commands/build flags, static reachability, explicit "not linked" bucket, warnings for broad exclusions and in-scope dead code; fix libpng's `intel/*` exclusion.
5. **CI bundle (M):** one combined report (validator + campaign + triage + verdict), SARIF, triage exit policy, and integration tests that don't skip on the platform I actually use.

The core idea — claims as data, verifier as independent gate — is worth adopting, but I'd wrap it today, not trust it as-is.
