# Adversarial Review — AIFuzz Verification Harness

**Verdict: not hardened enough to trust unqualified `verified` verdicts.** Basic schema
and descriptor checks work, but the crash oracle trusts attacker-influenced text,
resource-exhaustion reports can be classified as crashes, and several validation/cache
paths fail open or crash. Severities assume a claimant/agent influencing harness and
claim.

## Findings

1. **Critical — Fake sanitizer text is accepted as a real crash.** `verify.py:168-172`
   sets `crashed = crash_like and (rc != 0 or error_marker)`, with `error_marker` a
   substring test for `ERROR: AddressSanitizer:` / `runtime error:` / `deadly signal`.
   `validator.py:615-620` treats any `"ERROR:"` in output as a crash, and
   `verify.py:476-478` cross-check sets `crashed = bool(crash_like)` ignoring `rc`. A
   harness that prints a fake ASan header plus `#0 0x1 in fill_buffer fuzz_target.c:42`
   and exits 0 yields `crashed=True` (repro: mocked `run_gate` rc=0 →
   `{'rc': 0, 'class': 'asan-heap-buffer-overflow', 'crashed': True}`). Printing a fake
   frame before a real out-of-scope crash also spoofs scope. **Fix:** require nonzero
   exit/signal in replay, validator and cross-check; validate structured sanitizer
   headers; never scope-check unvalidated stdout.

2. **High — ASan OOM is classified as crash-like `asan-*`.** `validator.py:582-601`
   checks `ERROR: AddressSanitizer:` before libFuzzer OOM/timeout checks and maps any
   ASan type to `asan-*`, which `_replay` accepts. Reproduced:
   `ERROR: AddressSanitizer: out-of-memory` → `asan-out-of-memory`;
   `... allocator is out of memory ...` → `asan-allocator`, both `crash_like=True`;
   combined libFuzzer OOM + ASan output becomes `asan-heap-buffer-overflow`. Contradicts
   HARNESS_STANDARD.md:118,256-257. **Fix:** classify ASan
   out-of-memory/allocator/allocation-size-too-big/leak reports as resource classes
   rejected everywhere.

3. **High — One malformed JSON-RPC message kills the MCP server.**
   `mcp_server.py:303` does `params = msg.get("params") or {}` then `.get`; `serve`
   (`340-358`) does not guard `handle_message`. Reproduced: `tools/call` with
   `"params":"oops"` exits 1 with `AttributeError: 'str' object has no attribute 'get'`,
   emits no response, and drops the next valid `ping`. Contradicts
   AGENT_HARNESS.md:425. **Fix:** validate `params` is dict/null (else `-32602`) and
   wrap dispatch per message returning `-32603`.

4. **Medium — `claimed_frames: [""]` bypasses the top-frame check.**
   `verify.py:145-160` falls back to
   `claimed[0].strip() in " ".join(observed["frames"])` when parsing fails; empty
   string is always a substring. Reproduced: `claimed_frames: [""]` and `["a"]` both
   give `claim_frames ok=True` against `fill_buffer fuzz_target.c:42`. **Fix:** reject
   empty frames and compare parsed function/file/line, not substrings.

5. **Medium — Scope cache returns stale/poisoned maps.** `scope.py:502-544`
   fingerprints only manifest + scope file + scope JSON, ignoring `corpus_dir` and
   collection success. Reproduced: cached `coverage_source: corpus:OLD` returned for a
   different `--corpus BRAND_NEW_CORPUS`; a transient `coverage collection failed` call
   caches a 0-function map and a later clang-present call never re-collects (one
   `collect_scope_functions` call). **Fix:** include corpus and toolchain state in the
   fingerprint; never cache errored/empty results; validate cached schema.

6. **Medium — Triage accepts a nondeterministic minimized artifact.**
   `triage.py:127-129` requires all minimized replays to crash but checks only
   `mruns[0]` class/hash. Reproduced with mocked replays returning
   `asan-double-free`/different hash on runs 2-3: report sets `minimized.ok=True` and
   `repro_artifact` to that file. **Fix:** require all runs share one class and stack
   hash equal to the original, as verify.py does.

7. **Medium — Vacuous and schema-invalid coverage claims verify.** `validate_claim`
   (`verify.py:89-102`) requires only corpora; omitting all `claimed_*` fields still
   yielded `status: verified, L1` with a mocked +2 delta. It also accepts
   `claimed_pct: NaN`, `claimed_reached: -5`, and non-string `notes`/`created_at`,
   diverging from `schemas/claim.schema.json` (min 0, max 100, 64-hex SHA). **Fix:**
   require at least one quantitative coverage descriptor; enforce schema constraints
   and reject non-finite numbers.

8. **Medium — Malformed known-bug registry fails open.** `verify.py:207-220` wraps the
   whole loop in one `try/except: pass`; one non-dict entry aborts matching. Reproduced:
   `["junk", {"stack_hash":"abcdef0123456789","id":"BUG-1"}]` returns `None`, so a
   duplicate would verify. **Fix:** validate entries, isolate per-entry errors, and
   report malformed/missing registry as an error, not "no duplicate".

9. **Medium — Validator/scope validation crashes or accepts bad types.**
   `validator.py:200-209` uses set membership on `engines`/`sanitizers`; `engines:
   [[libfuzzer]]` raises `TypeError: unhashable type: 'list'`, escaping main's
   `ManifestError` handler. `validate_scope` (`scope.py:151-169`) ignores types of
   `entry_points.function`, `oracles.kind`, `known_bugs.stack_hash`; `{"function":
   123}` validates then `render_scope_text` raises `TypeError: sequence item 0:
   expected str instance, int found`. **Fix:** explicit per-element type checks; fail
   closed cleanly.

10. **Medium — Scope path normalization and target-root bypass.** `_norm_path`
    (`scope.py:58-62`) does not collapse `..`/`.`; out-of-scope `src/secret.c` misses
    debug path `C:/repo/src/../secret.c`, which then matches in-scope `secret.c`
    (reproduced `True`). `common.find_target_dir` joins `root / name` without rejecting
    absolute/traversal names; reproduced returning an arbitrary temp target, bypassing
    `AIFUZZ_TARGETS_DIRS` and letting `tool_validate` write reports outside its
    workdir. **Fix:** canonicalize scope paths, reject absolute/`..` target names, and
    enforce manifest `name == directory name` (HARNESS_STANDARD.md:61).

11. **Medium — Non-dict claim root crashes reports; write failures escape.**
    `verify.py:718` assumes `claim.data` is a dict. Reproduced: `aifuzz verify
    list_claim.json --md out.md` exits 1 with `AttributeError: 'list' object has no
    attribute 'get'` and writes no markdown; `aifuzz report` crashes likewise, and the
    rejected verdict embeds a list in `claim.data`, violating
    `verification.schema.json` (`data: object`). `--json` to a directory also
    tracebacks (exit 1, no verdict). **Fix:** normalize non-dict data to `{}`; catch
    write `OSError` and exit 2.

12. **Medium — Cross-engine L3 ignores class match and exit code.**
    `verify.py:478-487` computes `same_class` but advances to L3 whenever all runs are
    crash-like, regardless of `class_match` or `rc`; a different class (or rc=0 fake
    text) yields L3/L4. **Fix:** require nonzero returns and `same_class` for L3.

13. **Low — CLI fail-open/dead-option gaps.** `--allow-unknown-scope`
    (`cli.py:356`, `verify.py:54`) is never read; `triage --replays 0` indexes an empty
    run list (`triage.py:99-101`); CLI catches neither `ScopeError` from triage nor
    missing/malformed `--report` JSON; nonexistent `--artifacts` silently yields an
    empty triage report/exit 0. **Fix:** implement or remove the flag, validate bounds,
    catch parse/scope errors with exit 2, fail on missing explicit artifact paths.

14. **Low — Docs overclaim/broken references.** README.md:13,114 link missing
    `docs/VALIDATION_REPORT.md`. README.md:112 claims "72 passed"; here pytest gives
    `65 passed, 7 skipped`. HARNESS_STANDARD.md:45 claims lint catches all
    violations of rules 1-3, but it is a small regex set (misses `time(&t)`, network,
    input acceptance). HARNESS_STANDARD.md:61's name==directory rule is unenforced
    (reproduced `othername` in `dirdifferent`). UBSan claims cannot verify:
    verify/triage hardcode `"address"` (`verify.py:351`, `triage.py:71`), and
    summary-only UBSan frames fail `parse_frame` → unknown/out_of_scope.

## Attacks that failed (held up)

- Unknown claim keys, bad `type`, non-mapping roots and invalid JSON are rejected;
  missing claim file exits 2. Wrong parseable class/hash/top-frame function is rejected;
  class normalization has no cross-class collisions.
- Missing/directory artifacts, size outside `[min_crash_size, max(max_len*8, 1 MiB)]`
  and wrong `artifact_sha256` are rejected.
- `oom`/`timeout`/`leak`/`wall-timeout`, non-deterministic replays, empty corpora,
  baseline==candidate, mismatched `claimed_reached`/`claimed_delta`, hallucinated
  functions and NaN pct are rejected (except the ASan-OOM misclassification above).
- Explicit `out_of_scope` beats `in_scope`; unlisted harness sources in explicit scope
  are excluded; default scope admits manifest sources; unmatched/unparseable frames
  fail closed; `png*.c`, `contrib/*`, `*/arm/*` globs work; bad YAML raises
  `ScopeError`.
- Normal MCP notifications, null `params`, unknown tool (`-32602`) and tool exceptions
  return `isError`; stdout stays JSON-RPC only. `verify_claim_data` converts internal
  exceptions to `error` verdicts; validator exit codes 0/1/2 and incremental report
  writes work; triage filters noise and rejects resource/unknown-class artifacts.
