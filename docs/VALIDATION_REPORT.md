# Validation Report — AIFuzz v0.2 Agent Harness (Colab reality check)

> Date: 2026-12-20 (UTC). All heavy runs were executed on a Google Colab Pro
> **T4 high-RAM** runtime (8 vCPU, 51.0 GB RAM, 222 GB free disk, Tesla T4 15,360 MiB,
> Ubuntu 24.04.5, Python 3.13.18, clang 18.1.3, AFL++ 4.09c, honggfuzz built from
> source with clang 18.1.3, llvm-cov/llvm-profdata). Local Windows was used only for
> editing and light unit tests (87 passed, 7 integration tests skipped). No local
> fuzzing or heavy compilation was run on the user's PC.

Toolchain was installed with the repo's own `scripts/setup_wsl.sh` (including the
instrumented libpng16 build), and the repo was synced to `/content/aifuzz`.

## 1. Test suite — 94 passed

Command: `cd /content/aifuzz && python3 -m pytest tests -q`

Result: **94 passed** (87 unit tests + 7 integration tests). Integration tests build
real targets with clang/ASan, hunt the planted `kv_config` bug with libFuzzer, and
exercise positive + tampered claim verification (class/hash/SHA mismatch, non-crashing
artifact, duplicate registry, out-of-scope frames). Unit tests cover manifest/scope/
claim validation, scope matching/glob/normpath/runtime-frame handling, strict crash
evidence, ASan-OOM classification, minimizer, registry fail-closed behavior, triage
renderers, MCP malformed JSON-RPC, CLI exit codes, and the harness agent prompt/manifest.

## 2. End-to-end verification self-test — 16/16

Command: `python3 scripts/e2e_verify.py --json /content/e2e_report.json`

| Check | Result | Observed |
|---|---|---|
| positive_planted_crash | PASS | `status=verified level=L4 class=asan-heap-buffer-overflow` |
| positive_has_provenance | PASS | binary + artifact SHA-256 present |
| positive_minimized | PASS | delta-debugged **36 -> 10 bytes** |
| positive_cross_engine | PASS | AFL++ build 3/3 reproduced, same class |
| reject_wrong_class | PASS | rejected: claimed class != observed |
| reject_wrong_stack_hash | PASS | rejected: claimed hash != observed |
| reject_wrong_sha256 | PASS | rejected: artifact hash mismatch |
| reject_non_crashing_artifact | PASS | rejected: class=unknown, rc=0 |
| detect_duplicate_known_bug | PASS | status `duplicate` (registry KNOWN-E2E) |
| reject_missing_artifact | PASS | rejected: artifact not found |
| reject_out_of_scope_crash | PASS | status `out_of_scope` (harness-only scope fixture) |
| reject_non_deterministic | PASS | rejected: 7/10 replays crashed |
| reject_oom_as_crash | PASS | rejected: observed class=oom |
| positive_coverage_claim | PASS | verified +1 newly reached in-scope function (1 -> 2, 100%) |
| reject_fabricated_coverage | PASS | rejected: claimed delta 5 != measured 1 |
| reject_no_coverage_gain | PASS | rejected: delta 0 |

A first run of the same suite on the pre-review code also passed 16/16; the final run
above is after the adversarial-review hardening (strict crash evidence, fixed
minimizer, policy clamping, scope role handling, coverage scope check).

## 3. Full validator — 17/17 PASS, 0 SKIP

Command: `python3 -m aifuzz check --crash-timeout 30 --smoke-box 20 --json /content/validator_report.json`
Run: `20261220T063032Z-09e405c1`, exit 0, **PASS 17 FAIL 0 SKIP 0**.

| Target | Lanes (engine/sanitizer) | Coverage (seeds, all functions) | Crash-hunt / notes |
|---|---|---|---|
| chunked_format | libfuzzer, aflplusplus, honggfuzz / address (3) | 63.2% (12/19) | planted stack-buffer-overflow found by all 3 engines; AFL++ stability 100% |
| kv_config | libfuzzer, aflplusplus, honggfuzz / address (3) | 23.5% (4/17) | planted heap-buffer-overflow found by all 3 engines |
| semver | libfuzzer, aflplusplus, honggfuzz / address+undefined (6) | 18.8% (3/16) | clean; speeds 116k / 243k exec/s |
| structure_demo | libfuzzer / address+undefined (2) | 37.5% (6/16) | custom mutator invoked; speeds 127k / 269k exec/s |
| libpng_decode | libfuzzer, aflplusplus, honggfuzz / address (3) | 19.0% (97/511) | instrumented libpng16; libFuzzer speed 12,352 exec/s; stability delta 0 |

Crash reproducers were printed for both planted bugs from all three engines (9
engine/artifact lines). The validator report includes artifact SHA-256 and size for
every verified crash entry.

## 4. Scope maps — where to look / where not to look

Command: `python3 -m aifuzz scope --target libpng_decode --refresh --json /content/scope_libpng.json`

* 511 instrumented functions: **233 in scope**, 81 reached, 152 unreached (34.8%
  in-scope coverage on seeds), 278 out of scope; 16 out-of-scope functions reached.
* Top `look_here` (ranked by focus score): `png_read_filter_row_paeth_1byte_pixel` (60.0),
  `png_read_filter_row_paeth_multibyte_pixel` (60.0), `png_read_filter_row` (57.2),
  `png_read_filter_row_avg` (56.6), `png_read_filter_row_sub` (55.8),
  `png_read_filter_row_up` (55.2), `png_decompress_chunk` (52.0), `png_inflate_read` (52.0).
* `do_not_look`: write API (pngwrite/pngwutil/pngwtran/pngwio = 108 functions, 0 reached
  - excluded because the decode harness never exercises it), `png_set_*` (84 functions,
  14 reached), `png_get_*` (85, 1 reached), non-x86 SIMD paths (arm/mips/powerpc/
  loongarch/riscv = 0 functions in this build), `pngtest.c`/`contrib/*` (0), harness
  entry point (1, reached). x86_64 `intel/*` SIMD is in scope (compiled, processes
  attacker data) after review feedback.

Crashy-corpus coverage fallback (fix found during campaign): `aifuzz scope --target
chunked_format --corpus /content/campaigns/chunked_format/latest_corpus` reports 19
functions total, 6 in scope, **6 reached (100%)** - previously a crashing batch aborted
coverage replay and reported 0%.

## 5. Crash triage

Commands:
`python3 -m aifuzz triage --target kv_config --artifacts ~/.aifuzz/work/targets/kv_config/artifacts-libfuzzer-address --json ... --md ...`
and the same for `chunked_format`.

* kv_config: 1 artifact scanned, 1 unique bug, `asan-heap-buffer-overflow`, stack
  `a8a67a2ce788a00d`, severity **high**, scope **IN** (root frame `fill_buffer`,
  `fuzz_target.c:42`, source line `buf[i] = (char)(i & 0xff);`), minimized 36 -> 10
  bytes, raw artifact retained under `raw/0000-4de91e375b91d86a.bin`.
* chunked_format: 1 artifact, 1 unique bug, `asan-stack-buffer-overflow`, stack
  `5431c36ee41dcf6b`, severity **high**, scope **IN** (root `process_chunk`), minimizer
  kept 26 -> 26 bytes (no byte removal preserved the crash), raw artifact retained.
* `aifuzz report --input validator_report.json --md validator_report.md` rendered the
  Markdown validator report (17 pass / 0 fail / 0 skip).

## 6. Ensemble campaigns + orchestrator

First 14-minute orchestrated run (`specs/colab_campaigns.yaml`, parallel 2, all three
engines, shared corpus, crash dedup across engines):

| target | duration | corpus (minimized) | coverage (all fns) | unique bugs |
|---|---|---|---|---|
| libpng_decode | 10 min | 313 | 26.6% (136 fns) - up from 19.0% / 97 fns on seeds | 0 |
| structure_demo | 4 min | 31 | 37.5% (6 fns) | 0 |
| chunked_format | 4 min | 70 | 0.0%* | 4 (incl. `asan-memcpy-param-overlap` found by AFL++) |
| kv_config | 4 min | 141 | 23.5% (4 fns) | 1 (790 libFuzzer + 15 AFL++ + 1300 honggfuzz raw crash files -> 1 unique) |

\* The 0.0% coverage for the crashy target exposed a real bug: batch coverage replay
aborted on crashing corpus inputs. Fixed in `aifuzz/validator.py` (`_coverage_export`
falls back to per-file replay on nonzero batch exit, and uses `prof-%m.profraw` so
profiles merge per binary instead of one file per process); verified above with the
chunked_format campaign corpus (6/6 in-scope functions reached).

### 6.1 Final short plan (post-review code)

Command: `python3 -m aifuzz orchestrate --plan specs/final_campaigns.yaml --workdir /content/campaigns_final --cov-sample 1`
Result: orchestrator exit 0.

| target | duration | corpus (initial -> final -> minimized) | coverage | unique bugs |
|---|---|---|---|---|
| chunked_format | 2 min | 5 -> 4809 -> 66 | campaign report `skipped: profdata merge failed`*; scope rerun on minimized corpus: 19 fns, 6 in scope, **6 reached (100%)** | 4 (`asan-stack-buffer-overflow` from libFuzzer/AFL++/honggfuzz + `asan-memcpy-param-overlap` from AFL++) |
| kv_config | 1 min | 2 -> 4282 -> 132 | 23.5% (4 fns) | 1 (184 libFuzzer + 16 AFL++ + 257 honggfuzz raw crash files -> 1 unique) |
| structure_demo | 1 min | 3 -> 30 -> 27 | 37.5% (6 fns) | 0 |

\* Second coverage bug found by the final campaign: per-file fallback with
`LLVM_PROFILE_FILE=prof-%p.profraw` created 8,353 profile files for the crashy
corpus, and `llvm-profdata merge` failed. Fixed by using `prof-%m.profraw` (binary
signature) so sequential replays merge into one profile file per binary; re-running
`aifuzz scope --target chunked_format --corpus <minimized corpus>` then reported
6/6 in-scope functions reached (100%). The campaign report above predates that
one-line fix; all other numbers are from the final run. `libfuzzer execs_per_sec`
also parsed as 0 in fork-mode logs for this run; the parser now takes the maximum
rate seen in the log (stats-only fix).

## 7. Real LLM harness-agent loop (T4 GPU)

Model: `Qwen/Qwen2.5-Coder-3B-Instruct` (fp16 on the Colab T4), wrapped by a stdin->stdout
script (`/content/llm_local.py`, `transformers`, temperature 0.2, max 1200 tokens).

Command: `python3 -m aifuzz agent --spec specs/agent_demo.yaml --llm-command 'python3 /content/llm_local.py' --workdir /content/agent-real --crash-timeout 20 --max-iterations 3`

Result: **accepted on iteration 1** in 21.37 s (generation 20.47 s), candidate 668 bytes,
SHA-256 `df1ec6cf...64bc2b`. Validator gates: build PASS, smoke PASS (cov 7 / ft 7),
speed 135,621 exec/s PASS, stability delta 0 PASS, lint clean. Coverage measurement was
skipped (`empty corpus` - the demo spec ships no seeds) and no verification verdict was
produced (spec has `expected_crash: false`). Transcript (`transcript.jsonl`),
`agent-result.json`, `agent-claim`/verification paths and validator report hash were
written.

**Honest caveat:** the generated harness passes the gates but is semantically loose
(it checks the `AGNT` magic with `memcmp` yet feeds the full buffer including the magic
to `FzData`, never consumes payload bytes with `fz_bytes`, and uses a global volatile
flag). This is exactly the "gates are necessary, not sufficient" finding from the
research: semantic oracles / target-function coverage remain the next hardening step.
The stub-LLM repair proof (bad harness rejected with diagnostics -> repaired ->
accepted) is also covered by the pytest/CI agent step.

## 8. Reviews and remediation

Four fresh-context reviewers wrote independent reviews under `docs/reviews/` (NEW,
MID, VETERAN personas + adversarial verification reviewer). All Critical/High findings
and the Medium/Low soundness issues were fixed and covered by tests; the mapping is in
`docs/PERSONA_REVIEWS.md`. Highlights:

* verification policy is server-side (claimants cannot disable minimization/cross-check
  or lower replays below 3); `verified` requires L2+;
* strict crash evidence (nonzero exit + structured sanitizer output; fake ASan text
  with exit 0 and ASan OOM no longer accepted);
* strict frame-sequence matching, runtime frame roles, harness sources out of scope by
  default, canonicalized paths, scope cache fingerprint includes corpus + sources;
* source/manifest/scope hashes + stability check, fixed-bug regressions, fail-closed
  registry, coverage claims require in-scope newly reached functions;
* MCP malformed-message hardening, triage artifact retention/truncation/budget, target
  discovery via `AIFUZZ_TARGETS_DIRS`, manifest name==directory, BOM/missing-file
  verdicts, CLI fail-closed report/verify handling, generic quickstart.

Raw evidence downloaded from the Colab worker is committed under `docs/validation/`:
`validator_report.json`, `e2e_report.json`, `scope_libpng.json`, `triage_kv.md`,
`triage_chunked.md`, `agent-real/` (agent result, transcript, generated harness,
validator report), `campaigns_final/aggregate_report.json`, `final_campaign.log`.

## 9. Reproduce

```bash
# on Colab/Linux with toolchain installed (scripts/setup_wsl.sh):
cd /content/aifuzz
python3 -m aifuzz doctor
python3 -m pytest tests -q
python3 scripts/e2e_verify.py
python3 -m aifuzz check --crash-timeout 30 --smoke-box 20
python3 -m aifuzz scope --target libpng_decode --refresh
python3 -m aifuzz triage --target kv_config --artifacts ~/.aifuzz/work/targets/kv_config/artifacts-libfuzzer-address --md triage.md
python3 -m aifuzz orchestrate --plan specs/final_campaigns.yaml --workdir /tmp/campaigns --cov-sample 1
```

## 10. Honest remaining gaps

* Static reachability (Fuzz Introspector / `fuzz-reachability`) is not integrated;
  scope maps are dynamic-coverage + rules. Semantic harness validity (e.g. the LLM
  harness above) needs semantic oracles / target-function coverage gates.
* Dedup remains stack-hash-based (with class + top frames); no CASR-style clustering.
* No fix-differential/bisection yet; L4 = triaged evidence, not patched-build confirmation.
* Persona reviews are synthetic AI role-plays grounded in public sources, not live
  human interviews.
* Colab session/connection was intermittently flaky; a stale pre-fix pytest process
  also ran during one final test invocation (the final 94/94 result is from the clean
  post-fix code, verified by re-run of the affected integration tests and e2e).
