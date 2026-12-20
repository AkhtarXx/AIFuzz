# Persona Review — Veteran Fuzzer

*Reviewed 2026-12-20. Light checks only: `aifuzz --help`, `list`, `scope-check`, 65 unit tests (all passed); no compilers or fuzzers run.*

I have built and broken harnesses since libFuzzer was a side project. Most "AI fuzzing" repos automate the easy half (compile, run, count crashes) and hand-wave the hard half (is this a target bug, is it new, is it real). AIFuzz is better than most: real ABI, real gates, real coverage join, and a verifier that genuinely rebuilds and replays. The docs are candid about limitations. But the trust boundary is still soft where it matters, and "verified" does more work than the evidence supports.

## 1. Hard vs. hand-wavy

Genuinely hard and done here: strict manifest/scope schemas, hermetic validator workdirs, per-gate timeouts, crash replay/minimize, `llvm-cov` per-function coverage joined to scope rules, a separate verifier that ignores claimant commands/binaries, provenance with binary hashes, and explicit refusal to count OOM/timeout/leak as bugs. That is more than most wrappers.

Still hand-wavy: "verified" is not one bar. With `minimize=false` (CLI `--no-minimize` or MCP `minimize:false`) `level` stays L1, yet `_finish(..., "verified", level)` still returns `status:"verified", verified:true` (`verify.py:405-433, 509-524`). MCP `aifuzz_verify_claim` lets the claimant pass `replays:1, minimize:false, cross_check:false` (`mcp_server.py:90-93, 191-197`); one lucky replay is a "verified" finding. Docs promise N/N, minimize, cross-engine; code lets the claimant opt out. "Rebuild from source" is not pinned source: target `manifest.yaml`, `scope.yaml`, and sources are read live and never hashed into the verdict. An agent that can edit the tree can add a bug or broaden `scope.yaml` and get L4.

## 2. Attacking L1–L4 and scope

- **Lazy agent, false verified:** call MCP with `replays:1, minimize:false, cross_check:false`; any single crash-like run (ASan/SEGV/assert/signal) in an in-scope top frame returns `verified` L1. Assertions and bare SEGV are accepted (`CRASH_LIKE_PREFIX` + `signal`/`ubsan` in `_replay`, `verify.py:168-172`); "assertion_failure" is not separated from a security crash.
- **Cross-engine theatre:** L3 requires only `all(x["crashed"])` on the AFL++ build (`verify.py:478-487`); `class_match` is computed and recorded, never enforced. A different AFL-only crash earns L3. "Cross_verified" is an overclaim.
- **Descriptor matching overclaimed:** docs say every supplied descriptor must match "exactly"; `_claim_matches` compares only `claimed_frames[0]`'s function name — rest of stack, file, line ignored (`verify.py:145-160`). `_norm_class` collapses every UBSan error to `"ubsan"` (`verify.py:112-113`), so any UBSan claim matches any UBSan crash.
- **Scope false positive:** default scope with no `scope.yaml` puts manifest sources *in scope* (`scope.py:199-219, 270-281`), i.e. harness code is claimable. `kv_config` explicitly lists `fuzz_target.c` in scope, and `test_integration_verify.py:54-67` expects a planted harness bug to verify L2+. That is a pipeline self-test, not a target vulnerability; the same path rubber-stamps harness bugs in any target whose scope lists its harness.
- **Scope false negative:** `check_frames_scope` lets the *topmost parseable frame* decide (`scope.py:443-469`). ASan interceptor/libc frames (`__interceptor_memcpy`, `sanitizer_common_interceptors.inc`) or a libc SEGV are out of scope, so a real library bug is rejected before the in-scope frame below is read. C++ symbols with spaces fail `parse_frame` and are skipped, potentially promoting a harness frame into scope. UBSan frames have `function=None`, bypassing `function_pattern` out-of-scope rules.
- **Duplicates hide bugs:** `_find_known_bug` matches a 16-hex stack hash or any ≥8-char prefix (`verify.py:201-221`) — the exact CCS-2018 collision mode the docs cite. No class/full-stack/PoC-hash/ID cross-check; a colliding new bug becomes `duplicate`, not verified.
- **Coverage claims:** `_verify_coverage` only requires `delta > 0` and claimed numbers; it never scope-checks new functions. Reaching only harness/contrib/test code verifies (`verify.py:581-638`).

## 3. Missing gates vs. SOTA research

1. **Target fidelity/pinning (P0):** no source/manifest/scope/toolchain/container hashes, dirty tree not rejected, no `nm`/objdump proof the implementation is the library, no isolated target-function coverage delta (only `coverage.all_functions`). Agent_demo's "target" is the harness itself.
2. **Harness-causality/semantic validity (P0):** no root/path/harness/runtime frame roles, no entry-point/context validation, no distinction of harness misuse, asserts, or stack exhaustion; top-frame-only scope.
3. **Evidence bundle + claimant-independent policy (P0):** verdict lacks full sanitizer log artifact, compiler flags, source/scope/manifest hashes, container digest; MCP/CLI lets claimant weaken replay/minimize/cross-check. Fail-closed means the verifier fixes policy, not the claimant.
4. **Dedup with uncertainty (P0/P1):** hash-only duplicate decision, no CASR-style clustering, collision retention, or issue/CVE/PoC matching.
5. **Lifecycle/fix-differential (P1):** no progression/regression/bisect, no patched-build differential (ARVO/CyberGym), no Magma/ARVO labelled FP measurement; research-03's L4 "confirmed" was downgraded to "triaged".

## 4. Where to look / where not to look

Sound in spirit, weak in guarantees. It is dynamic-only (acknowledged): statically reachable but unlinked functions never appear; `look_here` includes write API functions the decode harness cannot reach (`pngwrite.c` in scope low, reason admits "not exercised"). Scope validation never warns if `in_scope` matches zero functions or excludes most code. Out-of-scope rules can hide real bugs: `*/intel/*` x86 SIMD is built and executed on x86_64 yet excluded; blanket `png_set_*`/`png_get_*` excludes any bug rooted there. Cache fingerprint hashes only manifest+scope+rules (`scope.py:502-508`), not target sources or corpus, and cache lookup ignores `corpus_dir` (`scope.py:521-526`) — `aifuzz scope --corpus latest` silently returns stale seeds data unless `--refresh`. Harness-only handling is inconsistent: explicit scope excludes harness top frames, but default/planted scope includes them, and library-site crashes caused by harness misuse still verify.

## 5. Must-fix and sign-off

- **P0 — Verifier policy server-side:** reject claimant-selected weak options; require ≥5 replays and L3 (same class + same top in-scope frames on second engine) for `verified`; never return `verified` at L1.
- **P0 — Pin and gate target truth:** hash source/manifest/scope/toolchain, fail or flag dirty/unpinned trees, add symbol-provenance and target-function coverage gates; scope-check coverage claims.
- **P0 — Fix scope attribution:** remove harness-from-default-scope; classify all frames (root/path/harness/runtime), reject harness-induced/assert-only/signal-only; don't let interceptor frames reject real bugs.
- **P1 — Dedup without collapsing:** full normalized stack + class + fault location + PoC hash; keep collisions as candidates; no 8-char prefix matching.
- **P1 — Evidence and doc truth:** store sanitizer log, flags, source hashes; include corpus/source in scope cache fingerprint; reconcile "inescapable crash-hunt" with `--skip-crash-hunt`/MCP `skip_crash_hunt` (`validator.py:1188`, `mcp_server.py:124,235`), and "exact descriptor match" with top-function-only matching.

I would not sign off on the "verified" label today. I would sign off on the architecture and the self-test corpus as a solid base.
