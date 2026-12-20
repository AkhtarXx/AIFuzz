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

## Remaining open items (accepted, documented)

- **Static reachability is heuristic by default**: indirect calls are conservatively
  over-approximated; use `reachability_file` (Fuzz Introspector-style JSON / AFL++
  `fuzz-reachability`) for high-confidence reachability. Unlinked functions still do
  not appear in coverage.
- **Dedup** uses `dedup_key` + collision candidates but is not full CASR-style
  clustering; known-bug registry is manual.
- **Semantic oracles**: target-function coverage + symbol-collision checks catch
  vacuous/stub harnesses, but API misuse that still calls the target function needs
  domain oracles/assertions (a real LLM libpng harness that passes the gate can still
  be semantically loose).
- **Fix-differential** checks the artifact on a patched build; it is not a semantic
  proof of root-cause repair. `aifuzz bisect` requires target files to live in git.
- **Assertions / signal-only crashes**: still accepted as crash evidence (severity
  medium) when they carry libFuzzer deadly-signal output.
- **Sandboxing** of untrusted targets is deployment-level (container/VM), not enforced
  by the Python process.
- **Languages**: C/C++ validator only; Rust/Python/Java adapters and binary-only
  Windows lane remain roadmap.
- **Persona reviews are synthetic**; no live human interviews or usage telemetry.

## Sign-off status after remediation

- **VETERAN:** all P0 trust-boundary findings addressed in code (policy, pinning,
  scope attribution, evidence bundle, dedup status semantics); remaining P1s
  (static reachability, fix-differential, CASR-style clustering, target-fidelity
  symbol proof) are documented as roadmap, so "verified" is now scoped to
  *reproduced + minimized + in-scope + not duplicate* evidence, not a vulnerability
  confirmation.
- **MID:** daily loop is usable end-to-end on Colab; triage retention/budget and
  verifier soundness fixed; static reachability remains the main gap for large repos.
- **NEW:** setup is distro/path agnostic, no-clang commands are documented, dead links
  resolved, first "it is real" demo is `scripts/e2e_verify.py`.
- **ADVERSARIAL:** all Critical/High findings fixed and covered by tests; re-verified
  by the full suite on Colab (**94 passed**: 87 unit + 7 integration), the e2e suite
  (**16/16**), the full validator (**17/17**), triage and final campaigns
  (see `docs/VALIDATION_REPORT.md`). Two additional coverage-replay bugs found during
  Colab campaigns (crashy batch abort, thousands of per-pid profile files) were also
  fixed (`_coverage_export` per-file fallback + `%m` profile merging).
