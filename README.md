# AIFuzz

A verification-first, all-in-one fuzzing harness: orchestrates AFL++, libFuzzer and
honggfuzz behind one harness standard, tells humans and AI agents **where to look and
where not to look**, and **independently verifies every bug/coverage claim** before it
can be reported. Linux (WSL2 / Docker / Colab) and Windows.

**Docs**
- `docs/AGENT_HARNESS.md` — scope maps, claim verification protocol (L1–L4), triage, MCP server, CLI
- `docs/HARNESS_STANDARD.md` — harness contract (ABI, rules, gates, manifest, scope, verification)
- `docs/DAILY_WORKFLOWS.md` — task → command map for new / mid / veteran fuzzers, CI and triage roles
- `docs/research/` — fact-checked research: SOTA verification, practitioner workflows, scope & harness quality
- `docs/VALIDATION_REPORT.md` — empirical validation on a Colab high-RAM/GPU worker + adversarial review
- `RESEARCH_REPORT.md` — original state-of-the-art fuzzing blueprint
- `docs/HARNESS_REVIEW.md` — earlier multi-round expert review + remediation log

## Quickstart (WSL Ubuntu or any Debian/Ubuntu Linux)

Works with any WSL distro name and any checkout path. From a WSL shell inside the repo:

```bash
# one-time toolchain (clang, AFL++, honggfuzz, instrumented libpng16) + ~/.aifuzz/env.sh
sudo bash scripts/setup_wsl.sh

# sync repo into the WSL-local filesystem (fast builds), then verify everything
bash scripts/sync_to_wsl.sh "$(pwd)" "$HOME/AIFuzz"
cd ~/AIFuzz && python3 -m aifuzz doctor && python3 -m aifuzz check --crash-timeout 30
# first "it is real" demo: positive + 15 negative claim-verification cases
python3 scripts/e2e_verify.py
```

From Windows PowerShell, the same commands are:
`wsl -d <your-distro> -- bash -lc 'cd <repo> && sudo bash scripts/setup_wsl.sh'` then
`wsl -d <your-distro> -- bash -lc 'cd <repo> && bash scripts/sync_to_wsl.sh "$(pwd)" "$HOME/AIFuzz" && cd ~/AIFuzz && python3 -m aifuzz doctor'`.

No install is needed: `python3 -m aifuzz ...` runs from the repo root (Python >= 3.10 +
PyYAML). `pip install -e .` provides the `aifuzz` console script.
Without a clang toolchain, `aifuzz list` and `aifuzz scope-check` already work; `scope`,
`check`, `fuzz`, `triage` and `verify` need clang/llvm-cov (and AFL++/honggfuzz for the
extra engines).

## One-repo workflow

```text
aifuzz doctor                    # is the toolchain ready? (clang/libFuzzer, AFL++, honggfuzz, llvm-cov)
aifuzz list                      # targets, engines, sanitizers, scope availability
aifuzz scope --target libpng_decode        # WHERE TO LOOK / WHERE NOT TO LOOK (needs clang + llvm-cov)
aifuzz scope --target libpng_decode --format prompt   # compact block for LLM prompts
aifuzz scope-check --target libpng_decode --frame "png_read_row pngread.c:42"  # pure YAML logic, no clang needed
aifuzz check [validator opts]    # gates: build/smoke/speed/stability/crash-hunt/lint/coverage
aifuzz fuzz --target T --duration 30      # multi-engine ensemble campaign (shared corpus, dedup)
aifuzz orchestrate --plan specs/campaigns.yaml
aifuzz triage --target T --artifacts DIR --json t.json --md t.md
aifuzz verify claim.json --json verdict.json --md verdict.md   # independent claim verification (see docs/AGENT_HARNESS.md §4.1 for claim JSON)
aifuzz corpus --target T --corpus DIR --out OUT   # libFuzzer -merge=1 minimization
aifuzz report --input report.json --md report.md
aifuzz agent --spec specs/agent_demo.yaml --llm-command 'ollama run qwen2.5-coder'
aifuzz mcp                       # MCP stdio server: scope / verify / triage / validate tools for agents
```

Legacy scripts (`tools/harness_check.py`, `tools/campaign.py`, `tools/harness_agent.py`,
`tools/orchestrator.py`) remain as compatibility shims.

## Harness hardness (the agent layer)

**1. Scope maps — where to look / where not to look.** Each target can carry a
`scope.yaml` (in-scope/out-of-scope file & function rules with mandatory reasons,
entry points, oracles, known bugs, focus keywords). `aifuzz scope` joins those rules
with per-function `llvm-cov` coverage and emits a ranked `look_here` list (unreached
in-scope functions, explainable focus score), `already_covered`, and `do_not_look`
aggregated rules. Explicit `out_of_scope` always wins; with a `scope.yaml`, harness
glue is not target code — a crash rooted in the harness is a harness bug.

**2. Claim verification — are the agent's reports real?** An agent finding is an
`aifuzz.claim.v1` JSON (crash artifact + claimed class/hash/frames, or a coverage
delta claim). `aifuzz verify` ignores the claimant's binary/command and:
rebuilds from source → replays the artifact N times in fresh processes → classifies →
compares claim descriptors → minimizes (same class/hash) → scope-checks frames →
dedupes known bugs → cross-checks on an independent AFL++ build → attaches provenance.
Verdict: `verified | rejected | out_of_scope | duplicate | error` with levels
**L1 reproduced → L2 minimized → L3 cross_verified → L4 triaged**. OOM/timeout/leak,
non-deterministic, out-of-scope, duplicate and fabricated claims are rejected.
`scripts/e2e_verify.py` proves 16 positive/negative cases (run on Colab: 16/16).

**3. Agent interfaces.** `aifuzz mcp` exposes scope, guidance, scope-check, verify,
triage, validate and report tools over MCP stdio; server instructions require agents to
report only `verified` claims. `aifuzz agent` injects scope guidance into harness
generation, records an auditable transcript, and auto-submits expected-crash artifacts
to the verifier.

**4. Daily driver.** Triage (replay, classify, minimize, dedup, scope, severity, source
line, Markdown), corpus minimization, Markdown reporting, CI-safe exit codes, external
target roots via `AIFUZZ_TARGETS_DIRS`, packaging, tests and container.

## Layout

```text
aifuzz/                    Python package (CLI, validator, scope, verify, triage, agent, campaign, MCP)
  cli.py                   unified CLI (`aifuzz ...`)
  validator.py             gates: build / smoke / speed / stability / crash-hunt / lint / coverage
  scope.py                 scope.yaml validation, matching, coverage-backed scope map, frame scope check
  verify.py                independent claim verification + verdict rendering
  triage.py                crash triage / minimization / dedup / reports
  agent.py                 LLM harness-generation loop (scope-aware, transcript, verified)
  campaign.py              multi-engine ensemble campaigns
  orchestrator.py          campaign plans with a worker pool
  mcp_server.py            MCP stdio server (JSON-RPC 2.0)
harness/include/           header-only C helpers (fzdata.h)
harness/examples/          planted-bug + structure-aware self-test targets (+ scope.yaml)
targets/libpng_decode/     real target: instrumented libpng16 decode pipeline (+ scope.yaml)
specs/                     agent target spec + campaign plans
schemas/                   JSON Schemas: claim, scope, verification
scripts/                   setup_wsl.sh, sync_to_wsl.sh, e2e_verify.py
tools/                     legacy CLI shims + agent fixtures
tests/                     pytest suite (unit + integration verification tests)
docs/                      standard, agent harness, workflows, research, validation report, reviews
  validation/              raw Colab evidence: validator/e2e/scope/triage/agent/campaign reports
  reviews/                 full persona + adversarial reviews
.github/workflows/ci.yml   CI: toolchain, unit+integration tests, e2e verify, validator, agent loop
Dockerfile                 pinned environment
```

## Validation snapshot

- **Colab T4 high-RAM (8 vCPU / 51 GB / T4)**: `aifuzz doctor` READY (clang 18, AFL++,
  honggfuzz, llvm-cov); `pytest` **94 passed** (87 unit + 7 integration);
  full validator **17/17 PASS, 0 SKIP**; e2e verification **16/16**; triage, short
  multi-engine campaigns and a real open-weight LLM agent loop — details and raw
  numbers in `docs/VALIDATION_REPORT.md`.
- **libpng_decode**: 511 instrumented functions, 233 in scope; seeds alone reach 81
  in-scope functions (97/511 all functions = 19.0%); scope map ranks
  `png_read_filter_row_*`, `png_decompress_chunk` and chunk handlers as top places
  to look; write API, non-x86 SIMD, setters/getters are listed under `do_not_look`.
- **Planting self-tests**: `kv_config` (heap overflow) and `chunked_format` (stack
  overflow) found and classified by libFuzzer, AFL++ and honggfuzz; `kv_config` claim
  verified at **L4** with minimization (36 -> 10 bytes in the final e2e run) and
  AFL++ same-class cross-check.

## Roadmap

- Static reachability (Fuzz Introspector / `fuzz-reachability` import) to complement
  dynamic coverage in scope maps.
- Fix-differential verification (patched vs vulnerable build) and `aifuzz bisect`.
- Language adapters (Rust/cargo-fuzz, Python/Atheris, Java/Jazzer), Centipede.
- Binary-only Windows lane (WinAFL/Jackalope) and hardened worker sandboxing.
- Regression corpus gate + SARIF export + distributed workers.
