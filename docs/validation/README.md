# Validation Evidence Index (Colab T4 high-RAM, 2026-12-20 UTC)

All files were produced on Google Colab Pro T4 high-RAM runtimes (8 vCPU, 51 GB RAM,
T4 15 GB) and downloaded unchanged.

## Pass 4 — beyond OSS-Fuzz/ClusterFuzz (final code)

Validated on two simultaneous Colab sessions (`aifuzz-p4-main` CPU high-RAM and
`aifuzz-p4-worker` T4 high-RAM); all files downloaded unchanged.

| File | Produced by |
|---|---|
| `p4_validator_report.json` | `python3 -m aifuzz check --crash-timeout 30 --smoke-box 20` (20/20 PASS, 8 targets incl. `l6_demo`) |
| `p4_e2e_report.json` | `python3 scripts/e2e_verify.py` (20/20 incl. L6 fix_remediated) |
| `p4_adaptive_campaign.json` | `python3 -m aifuzz fuzz --target kv_config --duration 1 --scheduler adaptive --slice-sec 15 --engines libfuzzer,aflplusplus` |
| `p4_benchmark.json`, `p4_benchmark.md` | `python3 -m aifuzz benchmark --suite specs/benchmark_self_test.yaml --duration-scale 0.5` (score 88.67, precision/recall 1.0) |
| `p4_fix_agent_result.json`, `p4_fix_agent_transcript.jsonl`, `p4_fix_agent_patch.diff` | `python3 -m aifuzz fix-agent --target l6_demo --require-level L6 ...` (accepted L6 iteration 1 with scripted LLM command) |
| `p4_rust_validator.json` | `python3 -m aifuzz check --targets examples/rust --target rust_demo` on T4 worker with Rust nightly + cargo-fuzz (PASS, ASan heap-buffer-overflow) |
| `p4_distributed_summary.json`, `p4_distributed_worker.log`, `p4_distributed_enqueue.json` | `aifuzz coordinator` + `aifuzz enqueue` + `aifuzz worker` + `aifuzz jobs --status` on T4 worker (2/2 jobs done, 161 crash artifacts, 177 corpus blobs) |

Full pytest on the T4 worker with Rust toolchain: **357 passed in 62.67 s** (0 skipped).

## Pass 3 — final gap-closing pass + expert-review remediation (previous code)

All files below were refreshed on Colab after the final expert-review remediation
(`docs/reviews/final_expert_review_remediation.md`); the agent harness itself was
generated in Pass 3 and its validator report was re-run against the remediated code.

| File | Produced by |
|---|---|
| `validator_report.json`, `validator_report.sarif` | `python3 -m aifuzz check --crash-timeout 30 --smoke-box 20` (19/19 PASS, 7 targets incl. `semantic_oracle` + `python_semantic`) + `python3 -m aifuzz report --input ... --sarif ...` |
| `e2e_report.json` | `python3 scripts/e2e_verify.py` (19/19 incl. L5 fix + out-of-scope patch rejection) |
| `scope_libpng.json` | `python3 -m aifuzz scope --target libpng_decode --refresh` (clang-AST engine, 11 active TUs + 9 coverage-less TUs skipped with warning, 0 dynamic/static mismatches) |
| `triage_kv.md`, `triage_kv.json`, `triage_kv.sarif` | `python3 -m aifuzz triage --target kv_config ... --sarif ...` (dedup_key + CASR-inspired cluster + SARIF 2.1.0 with `startColumn:1/endColumn:2`) |
| `reg_clean.json`, `reg_clean.sarif` | `python3 -m aifuzz regression --target kv_config --corpus ...` (exit 0) |
| `agent-libpng/` | `python3 -m aifuzz agent --spec specs/libpng_harness.yaml --llm-command 'python3 /content/llm_local.py' --scope-target libpng_decode` (Qwen2.5-Coder-3B-Instruct on T4; iteration 1; semantic return checks passed) + post-remediation `aifuzz check` re-validation of the generated harness |

## Pass 2 — gap-closing pass (earlier code; kept for history where not overwritten)

`reg_bad.json`, `agent-real/` (agent_demo run), `campaigns_final/aggregate_report.json`,
`final_campaign.log`, `triage_chunked.md` were produced in Passes 1–2. Campaign code was
unchanged in Pass 3; crashy-corpus coverage was re-verified via `aifuzz scope` on the
minimized chunked corpus (6/6 in-scope functions reached).

Note: `triage_kv.md/json`, `reg_clean.json`, `scope_libpng.json`, `validator_report.json`,
`e2e_report.json`, `agent-libpng/` were overwritten with Pass 3 (final code) evidence.
See `docs/VALIDATION_REPORT.md` for the full narrative, fact-check corrections
(`docs/research/04_gap_closing_factcheck.md`), adversarial review
(`docs/reviews/final_expert_review.md`) and honest remaining gaps.
