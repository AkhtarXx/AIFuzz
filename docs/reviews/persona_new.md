# Persona Review — NEW fuzzer (0–2 yrs, Windows + WSL)

## 1. What I understood in 2 minutes vs what confused me

I got the pitch fast: one CLI wraps AFL++/libFuzzer/honggfuzz behind a manifest, `scope.yaml` says where to look / where not to look, and `aifuzz verify` independently rebuilds and replays an agent's claim before calling it real (L1–L4, fail-closed). README lines 3–6 and the pipeline in `docs/AGENT_HARNESS.md` §2 made sense. `python -m aifuzz list` worked immediately with no install and showed 5 targets; `scope-check` on `"png_read_row pngread.c:42"` and `"png_set_foo pngset.c:9"` returned clear JSON with exit 0/1.

Confused by:

- README's Quickstart (`README.md:21,24`) hardcodes `wsl -d Ubuntu-26.04` and `/mnt/c/Users/hp/Desktop/AIFuzz`. I'm on Windows + WSL, but my distro isn't `Ubuntu-26.04` and that path is machine-specific. I don't know which parts to substitute.
- `python -m aifuzz doctor` on Windows says `status: NOT READY (need python>=3.10, clang/libFuzzer, targets)` and exits 1, but gives no next command. README's fix is the hardcoded WSL line.
- Dead doc links: `README.md:13,114` point to `docs/VALIDATION_REPORT.md`, and `docs/DAILY_WORKFLOWS.md:96` points to `docs/PERSONA_REVIEWS.md`; neither exists in `docs/`. For a "verification-first" repo, cited evidence I can't open is an immediate trust wobble.
- `aifuzz scope` vs `aifuzz scope-check`: docs don't make clear that `scope` builds an instrumented binary and needs clang/llvm-cov, while `scope-check` is pure YAML logic and works on a bare box.

## 2. Would I get to first value without help?

I'd try, in order:

1. `wsl -d Ubuntu-26.04 -u root -- bash /mnt/c/Users/hp/Desktop/AIFuzz/scripts/setup_wsl.sh` — fails or confuses if my distro name differs. I'd have to run `wsl -l -v` and rewrite the path myself.
2. `sync_to_wsl.sh` — defaults `SRC=/mnt/c/Users/hp/Desktop/AIFuzz` (`scripts/sync_to_wsl.sh:4`), so I must pass the repo path as `$1`, which README doesn't mention.
3. `python3 -m aifuzz doctor` then `check --crash-timeout 30` inside WSL — plausible, but I can't test it here (no clang).
4. On Windows I could already run `list` and `scope-check`, and I tested `verify` on temp claims: unknown key → `rejected | L0`, exit 1, `[FAIL] claim_schema unknown claim key(s): bogus_key`; missing artifact → `[FAIL] artifact_exists` with full path. Both wrote clean JSON/MD. `report --input verdict.json --md report.md` rendered a readable `# Verification Verdict`. Good first taste.
5. First *verified* report needs a real crash artifact + clean rebuild + AFL++ cross-check, so it's gated on the WSL toolchain. I didn't find a copy-paste "verify an example claim" line in README; `scripts/e2e_verify.py` exists but isn't in the quickstart. Without help I'd be stuck at setup before seeing a harness validated or a crash found.

## 3. Daily vs never touch

Daily: `doctor`, `list`, `scope-check`, `scope` (once clang works), `check --target T`, `triage --target T --artifacts DIR --md t.md`, `verify claim.json --md`, `report --input ... --md`. Weekly/occasionally: `fuzz`, `corpus`. Never/not yet: `orchestrate` and `agent --llm-command 'ollama run qwen2.5-coder'` (assumes a local Ollama setup and LLM loop I don't need yet); `mcp` until I trust the scope map on my own target; legacy `tools/*.py` shims.

## 4. Top 3 reject/adopt factors + concrete fixes

1. **Reject if setup stays machine-specific.** Fix `README.md:21–24` to use a placeholder distro (`wsl -d <distro>`) and `$(wslpath -a "$PWD")` instead of `/mnt/c/Users/hp/...`; make `sync_to_wsl.sh` derive `SRC` from its own location; have `doctor` print the exact next command when not ready.
2. **Reject on broken evidence links.** Either add `docs/VALIDATION_REPORT.md` and `docs/PERSONA_REVIEWS.md` or remove the references and fold the claims into existing docs. A repo whose thesis is "don't trust unverified claims" shouldn't cite files that aren't there.
3. **Adopt if the no-toolchain path is explicit.** Document that `list`/`scope-check` work now while `scope`/`check`/`verify`/`triage` need clang/llvm-cov/AFL++/honggfuzz; give a 5-minute WSL setup that works from any username/distro, then `scripts/e2e_verify.py` as the first "it's real" demo. If that runs 16/16 for me, I'd adopt.

## 5. Observed bugs/typos/inconsistencies

- `docs/VALIDATION_REPORT.md` is missing despite `README.md:13`, `README.md:114`, `docs/DAILY_WORKFLOWS.md:99`; `docs/` contains only `AGENT_HARNESS.md`, `DAILY_WORKFLOWS.md`, `HARNESS_REVIEW.md`, `HARNESS_STANDARD.md` + `research/`.
- `docs/PERSONA_REVIEWS.md` is missing despite `docs/DAILY_WORKFLOWS.md:96`.
- Hardcoded environment paths: `README.md:21,24` (`Ubuntu-26.04`, `/mnt/c/Users/hp/Desktop/AIFuzz`) and `scripts/sync_to_wsl.sh:4`.
- `aifuzz report --input` on `{}` or an `aifuzz.claim.v1` file exits 0 and dumps raw JSON under `# AIFuzz Report` instead of rejecting an unsupported schema (`aifuzz/cli.py:290–304`, fallback `else` branch). Tested both.
- `python -m aifuzz list` truncates DESCRIPTION mid-word with no ellipsis (e.g. `...a planted s`).
- The checkout is dirty: `git status --short` shows `aifuzz/`, most docs, tests and schemas untracked and many files modified, so provenance git state is dirty in this workspace.
