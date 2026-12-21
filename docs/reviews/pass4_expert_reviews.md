# Pass 4 Adversarial Expert Reviews — Findings and Remediation

Two fresh-context adversarial reviewers (security/correctness and UX/integration)
audited Pass 4 commit `96c0007` after the first GitHub push. Both returned
CONDITIONAL / not-ready-to-ship verdicts with concrete repros. This document records
the findings and how they were addressed in the follow-up remediation commit.

## Security/correctness reviewer (0 Critical, 3 High, 8 Medium, 5 Low)

| ID | Finding | Remediation |
|---|---|---|
| H1 | L6 accepted zero variant PoCs with `variant_min: 0` | `validate_manifest` rejects `variant_min < 1` when `variant_pocs: true`; `verify` clamps to >=1 and `_run_variant_pocs` requires at least one selected variant; e2e asserts `valid_variants >= 1` |
| H2 | fix-agent accepted a run that mutated the target tree | `_write_result` flips accepted runs to `rejected`/`stop_reason=target_mutated` if target hashes changed; regression test added |
| H3 | Adaptive campaign dropped slice errors and returned 0 | Top-level `errors` recorded in report; all-error campaigns return 1; slice errors printed; expected-crash nonzero exits recorded as `expected_crash_exit`, not errors |
| M1 | Rust lint bypassed by module aliases/wildcards | `_parse_use_wildcards`, module-alias rules (`std::process as p`, `std::time`, `rand`, etc.) and wildcard rules added; tests cover `p::exit`, `p::Command`, `Command::new` |
| M2 | Worker path traversal via untrusted lease response | Lease `job_id`/`attempt`/`target` validated; resolved job dir must stay under worker workdir; test added |
| M3 | Coordinator heartbeat revived an expired lease | `heartbeat_worker` reclaims expired leases first and requires `lease_expires_at > now`; test added |
| M4 | Coordinator token leaked into campaign subprocess env | `_campaign_env` scrubs `AIFUZZ_COORDINATOR_TOKEN`/`AIFUZZ_TOKEN`; test added |
| M5 | Benchmark `expected_bugs: 0` passed with bugs; unscored suites reported perfect scores | Count mode now requires zero bugs for expected 0 and scores precision 0 on extras; unscored aggregate reports precision/recall N/A and coverage-only score; schema discriminator added; tests added |
| M6 | Coordinator DoS gaps (no socket timeout, unbounded stats/list payloads, zip memory) | Handler socket timeout 15 s; stats capped at 256 KiB; list/status omit full `result_json`; large corpus export remains bounded by store/body limits (documented) |
| M7 | Rust `cargo_deps` accepted `path`/`git` dependencies | `_valid_cargo_dep_spec` rejects `path`/`git`/`registry`/branch/tag/rev keys; tests added |
| M8 | L6 functional tests ran unpatched target-dir script | `_run_functional_tests` prefers the script inside `fixed_root` (patched tree copy) with cwd/PYTHONPATH on patched tree; tests pass |
| L | Token printed when supplied; `worker --once` hung on empty queue; adaptive duplicate engines traceback; unbounded LLM output; weak e2e L6 assertion / repo fixture mutation; corpus store skipped same-size integrity check | Token redacted when supplied; `--once` does a single lease attempt and exits; duplicate engines rejected in manifest validation + scheduler error handling; LLM output redirected to temp files with 2 MiB cap and patch 1 MiB cap; e2e builds L6 artifact in workdir and asserts valid_variants>=1; CorpusStore re-hashes same-size blobs and repairs corruption |

## UX/integration reviewer

| Finding | Remediation |
|---|---|
| Rust scope/verify broken by `/rustc/` stdlib frames and cargo-fuzz copied source path | `scope.py` skips std/core/alloc/cargo-registry frames and maps `rust_demo.rs` back to `fuzz_target.rs`; tests added; docs state max verified level L2 (AFL++ cross-check skipped) |
| Stack hashes unstable across workdirs/BuildIds | `validator.stack_hash` now hashes class + normalized source/runtime frames (paths/BuildIds/addresses removed); test added |
| L6 bypass via stubbing harness | Patched builds now pass lint + semantic target-fidelity audit when `target_functions` declared; `l6_demo` reworked into `parser.c` (in-scope target) + `fuzz_target.c` harness with `target_functions`/`require_checked_returns`, so stubbing the entry fails L6 |
| Adaptive report errors/raw-crash reward/synced counter/slice time | Fixed as H3 plus unique-crash rewards, actual engine seconds, `synced_from_other_engines` tracking, scheduler/errors in campaign Markdown |
| Distributed CLI `--once`/unreachable/error exit/metrics/rounding | `--once` single attempt; unreachable coordinator returns 2 with concise error; worker job failure sets `last_error` and exits 1; `jobs --metrics [--prometheus]`; campaign duration rounds to nearest second (20 s stays 20 s) |
| Benchmark `report --input` misrender; zero-denominator aggregate; execs_per_sec 0 | Benchmark schema `aifuzz.benchmark.v1` routed by `report`; aggregate fixed; campaign parses `stat::average_exec_per_sec` and falls back to execs/elapsed |
| CLI help `__main__.py`; epilog omissions; doctor truncation/no patch; fix-agent artifact required/quiet/error retry | Module parsers set `prog="aifuzz <cmd>"`; epilog updated; doctor prints full Rust detail + patch availability; `--artifact` optional with `--claim`; verifier `error` non-retryable; target mutation rejects acceptance |
| Docs/counts/evidence gaps | README/HARNESS_STANDARD/AGENT_HARNESS/PERSONA_REVIEWS/VALIDATION_REPORT updated; `tools/fix_agent_fixtures/fake_fix_llm.py` committed; evidence refreshed after final Colab revalidation |

## Residual limitations (documented, not hidden)

- Distributed transport is plain HTTP with shared-token auth; use TLS/reverse proxy for
  untrusted networks; no RBAC/multi-tenant isolation or remote build farm.
- Rust verification caps at L2 (no AFL++/non-libFuzzer cross-check), coverage skipped;
  Rust lint is lexical and does not follow macros/re-exports.
- L6 is evidence-based remediation (functional tests + bounded variant mutations +
  patched lint/semantic), not a formal semantic proof; variant mutation is bounded, not
  secondary fuzzing; functional test scripts are trusted target config.
- Benchmark suites and adaptive UCB hyperparameters are validated on small self-test
  suites, not large labelled corpora/CVE datasets. Final validation evidence under
  `docs/validation/p4_*` was refreshed after remediation (372 pytest, 20/20 validator,
  20/20 e2e, benchmark 88.67, adaptive 4 slices/0 errors, distributed 2/2 jobs, Rust
  validator PASS + verify L2, fix-agent L6).
