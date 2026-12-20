# Validation Evidence Index (Colab T4 high-RAM, 2026-12-20 UTC)

All files were produced on Google Colab Pro T4 high-RAM runtimes (8 vCPU, 51 GB RAM,
T4 15 GB) and downloaded unchanged.

## Pass 3 — final gap-closing pass + expert-review remediation (final code)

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
