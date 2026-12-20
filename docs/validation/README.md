# Validation Evidence Index (Colab T4 high-RAM, 2026-12-20 UTC)

All files were produced on Google Colab Pro T4 high-RAM runtimes (8 vCPU, 51 GB RAM,
T4 15 GB) and downloaded unchanged.

## Pass 2 — gap-closing pass (final code)

| File | Produced by |
|---|---|
| `validator_report.json` | `python3 -m aifuzz check --crash-timeout 30 --smoke-box 20` (17/17 PASS, gates ok) |
| `e2e_report.json` | `python3 scripts/e2e_verify.py` (18/18 incl. L5 fix-differential) |
| `scope_libpng.json` | `python3 -m aifuzz scope --target libpng_decode --refresh` (coverage + static reachability) |
| `triage_kv.md`, `triage_kv.json` | `python3 -m aifuzz triage --target kv_config --artifacts ...` (dedup_key) |
| `reg_clean.json`, `reg_bad.json` | `python3 -m aifuzz regression --target kv_config --corpus ...` (exit 0 / 1) |
| `agent-libpng/` | `python3 -m aifuzz agent --spec specs/libpng_harness.yaml --llm-command 'python3 /content/llm_local.py' --scope-target libpng_decode` (Qwen2.5-Coder-3B-Instruct on T4; accepted iteration 1) |

## Pass 1 — agent-harness hardening pass

| File | Produced by |
|---|---|
| `agent-real/` | `aifuzz agent --spec specs/agent_demo.yaml` with Qwen2.5-Coder-3B-Instruct (accepted iteration 1) |
| `campaigns_final/aggregate_report.json`, `final_campaign.log` | `aifuzz orchestrate --plan specs/final_campaigns.yaml --cov-sample 1` (exit 0) |
| `triage_chunked.md` | `aifuzz triage --target chunked_format ...` |

Note: `campaigns_final/` and `final_campaign.log` predate the Pass 2 coverage-profile
fix (`prof-%m.profraw`); campaign code was unchanged between passes and the crashy-corpus
coverage behavior was re-verified in Pass 2 via `aifuzz scope --target chunked_format
--corpus <minimized corpus>` (6/6 in-scope functions reached). See
`docs/VALIDATION_REPORT.md` for the full narrative and honest remaining gaps.
