# 02 — Practitioner Workflows: How Real Fuzzers Work Day to Day

*Desk research, 20 December 2026. Scope: public docs, job postings, issue threads, HN threads, a talk, and one 2026 preprint. No live interviews. Every cited URL was fetched and read on 20 December 2026. Bracketed `[S#]` references map to the source list. **Bold labels mark inference**; unlabelled factual statements are sourced.*

## 1. Personas

Composites, not statistically representative segments; experience bands are analytic framing.

### NEW fuzzer (0–2 years)

- **Evidence:** A consultant on Hacker News described fuzzing's "learning curve [as] steeper than expected"; replies recommended starting with a CLI target plus AFL and ASan, then "target functions" with libFuzzer [S19]. Good-target guidance demands determinism, no `exit()`, fast execution, and narrow targets [S2][S3]. OSS-Fuzz onboarding adds Dockerfile, `build.sh`, `project.yaml`, seed corpus, and dictionary rules [S6].
- **Goals (inference):** get a first harness running; understand seeds → mutation → crash; avoid wasting days on setup.
- **Daily tasks (inference):** copy a tutorial harness, adapt a parser, run short local sessions, diagnose flat coverage, ask an AI assistant or forum, inspect crash files.
- **Tools actually used:** AFL++/libFuzzer, ASan/UBSan, and language-native `go test -fuzz`, `cargo fuzz`, Jazzer, Atheris [S1][S2][S29][S30][S31][S32].
- **Pain points:** toolchain setup; seeds vs corpus vs dictionary; "no interesting inputs"; judging whether a crash is real — an HN commenter asked how to distinguish a crash from "a fluke," and the reply was that a crash is a signal but may not be serious [S20]; scattered docs.
- **Would demand (inference):** one command from repo to validated harness; teachable diagnostics; templates; raw crashing input and command.
- **Would reject (inference):** Docker/Kubernetes/cloud required before first value; opaque magic; unvalidated LLM harnesses; huge dependencies for a simple target.

### MID fuzzer (3–7 years)

- **Evidence:** Arm's fuzzing specialist posting lists designing/extending libFuzzer/AFL++/Honggfuzz harnesses, growing seed corpora, targeted mutation, automating crash triage/root-cause analysis, regression corpora, and CI/CD integration [S16]. A 2026 GitHub Security Lab post describes the manual run-fuzzer → read-LCOV-for-uncovered-branches → edit-harness/dictionary loop, calling triage "often the most tedious part" [S14]. An HN practitioner raised throughput from ~440 to 70,000 exec/s with persistent mode but called the docs "quite terrible" [S20]; an OSS-Fuzz thread notes a 20k-entry corpus taking "a few minutes to load" [S24].
- **Goals (inference):** keep several harnesses healthy, raise meaningful coverage, catch regressions before release.
- **Daily tasks (inference):** review coverage deltas, add seeds/tokens, tune harness/sanitizers, launch/restart campaigns, reproduce crashes with the matching sanitizer, chase build failures, work the triage queue.
- **Tools actually used:** AFL++/libFuzzer/honggfuzz, ASan/UBSan, `llvm-cov`/`cov-analysis`, ClusterFuzzLite/CIFuzz, CASR, GDB/LLDB, shell glue [S1][S10][S11][S12][S26][S36].
- **Pain points:** coverage plateaus; corpus bloat/slow reloads; stateful harnesses causing inconsistent coverage and pruning [S23]; unreproducible OOMs from accumulated state [S22]; fuzzer bit rot — a 2026 preprint estimates ~20% of OSS-Fuzz projects stayed in extended build-failure states over its observation window [S15]; tool-specific layouts.
- **Would demand (inference):** resumable campaigns, coverage-gap ranking, one-command reproduce/minimize/dedup, CI budget modes, exportable artifacts.
- **Would reject (inference):** opaque scheduling; lock-in blocking raw flags or external reproduction; silent green builds; forced AI; losing original artifacts.

### VETERAN fuzzer (8+ years: OSS-Fuzz maintainer, browser/kernel/embedded security)

- **Evidence:** Arm's principal role adds custom sanitizers, differential fuzzing, regression corpora, bug-bounty detectability, distributed fuzzing, and syzkaller/QEMU [S16]. OSS-Fuzz's public framing dates to a 2017 USENIX Security talk reporting 1,000+ bugs across 50+ projects [S40]. syzbot documents that kernel bisection is "best-effort" with many failure modes and that LLM-based "AI bisection" is "a hypothesis rather than a test result, and it may be wrong" [S25]. libFuzzer's authors moved to Centipede, now merged into FuzzTest [S2][S33][S34]. OSS-Fuzz defaults to libFuzzer, AFL, Honggfuzz, and Centipede and recommends all [S6]; ClusterFuzz was built for Chrome and runs OSS-Fuzz on ~100,000 VMs [S8][S9].
- **Goals (inference):** find hard-to-reach bugs, preserve attribution and reproducibility, build durable infrastructure and oracles.
- **Daily tasks (inference):** design targets/oracles/custom mutators, review anomalous crashes, drive fixes and disclosure, tune builds/instrumentation, evaluate new engines, audit AI-generated findings.
- **Tools actually used:** custom harnesses/mutators, syzkaller, QEMU/FRIDA/Intel PT, ClusterFuzz, CASR, debuggers/RE tools, differential oracles [S1][S25][S26][S27][S28].
- **Pain points:** race/non-reproducible bugs; long-lived build breakages; engine/tool churn (Centipede → FuzzTest, `afl-cov` deprecated for `cov-analysis`); misleading coverage percentages; overconfident AI claims [S15][S25][S36][S37].
- **Would demand (inference):** scriptable escape hatches, raw flags, deterministic replay with provenance, ensemble campaigns, kernel/device/binary adapters, calibrated confidence.
- **Would reject (inference):** black boxes hiding flags/artifacts; auto-closing bugs; unvalidated AI patches (OSS-Fuzz's beta uses human "patch shepherds" and lets projects opt out [S13]); license surprises (AFL++ is AGPL-3.0-or-later with a paid commercial option) [S38]; equating "crash" with "vulnerability."

### Cross-cutting role A — Platform/CI owner

- **Evidence:** A mirror of Apple's fuzzing-infrastructure posting lists job scheduling, worker orchestration, corpus/crash storage, result aggregation and triage pipelines; reproducible builds, artifact versioning, rollbacks; isolation and egress control for untrusted inputs; campaign-health metrics; researcher onboarding [S17]. ClusterFuzzLite runs 10-minute code-change fuzzing, longer batch jobs that grow corpora, and daily corpus pruning [S11]. FuzzMedic reports a "maintenance gap" between platform maintainers and project maintainers [S15].
- **Goals/daily tasks (inference):** keep builds green and workers healthy; onboard targets; manage storage/cost; monitor coverage, throughput, crash rates; secure execution; support rollbacks.
- **Tools actually used:** containers, Kubernetes, CI/CD, queues, object storage, monitoring, ClusterFuzz/ClusterFuzzLite/CIFuzz, SARIF/issue trackers [S11][S12][S17].
- **Pain points:** build breakages and stalled fuzzers; noisy/unreproducible crashes; disk growth; untrusted crashing inputs; cost visibility; researcher-specific snowflake setups.
- **Would demand (inference):** reproducible workers, resource limits, JSON/SARIF APIs, retention, health metrics, auth/audit, artifact versioning, easy onboarding.
- **Would reject (inference):** local-path dependencies, no isolation/audit, no metrics or rollback, data loss, cloud lock-in, opaque retention.

### Cross-cutting role B — Incident/triage responder

- **Evidence:** Fly.io's triage role owns one prioritized inbox, builds agents that "triage, deduplicate, correlate, and enrich findings before a human deals with them," and stresses that a finding is not done until a fix lands and is confirmed [S18]. GitHub's fuzzing taskflow minimizes crashes with `afl-tmin`, replays under ASan, deduplicates by normalized top-frame hash, and labels verdicts such as `harness_bug`, `OOM`, `timeout`, and `duplicate` — warning that agent analysis "does get things wrong" [S14]. OSS-Fuzz reproduction requires the matching sanitizer/architecture [S5]; ClusterFuzz auto-deduplicates, files, and provides regression ranges [S8]; CASR clusters reports and estimates severity [S26].
- **Goals/daily tasks (inference):** answer quickly: real? new? exploitable? owner? fixed? Reproduce, classify, deduplicate, minimize, bisect, route, verify fixes.
- **Tools actually used:** ClusterFuzz reports, GDB/LLDB, CASR, syzbot commands, git bisection, issue trackers, LLM assistants [S5][S8][S18][S25][S26].
- **Pain points:** non-reproducibility and statefulness; OOM/timeout noise; duplicate floods; missing build/sanitizer provenance; hallucinated root causes; review burden of AI patches [S14][S22][S23].
- **Would demand (inference):** one-command reproduction on exact build/sanitizer/arch; minimized input; evidence-backed dedup; regression range; confidence; fix verification.
- **Would reject (inference):** AI verdict as final; loss of raw stack/input; forced auto-close; no manual override.

## 2. Daily-workflow task inventory

`Current` commands exist in this repo; `aifuzz ...` names are proposed CLI surfaces unless noted.

| Task | Current common tools | Pain points | AIFuzz command that should cover it |
|---|---|---|---|
| Scaffold harness | Hand-written `LLVMFuzzerTestOneInput`; FuzzedDataProvider; templates [S2][S3] | Blank page; API/state setup; wrong input splitting | `aifuzz harness new <spec>`; today `harness_agent.py --spec … --llm-command …` |
| Write dictionary/seeds | AFL++ dictionaries; OSS-Fuzz seed zip; format test suites [S1][S6] | Guessy tokens; bloated seeds; missing license/provenance | `aifuzz corpus add --seeds --dict`; validate with `harness_check.py --target` |
| Build with sanitizers | `CC=afl-clang-fast`, `-fsanitize=fuzzer,address`, `helper.py build_fuzzers --sanitizer` [S1][S5] | Flag/build-system conflicts; MSan requires full instrumentation [S10] | `aifuzz build --target --sanitizer`; today `harness_check.py --sanitizers address` |
| Run engine/campaign | `afl-fuzz -M/-S`, libFuzzer, honggfuzz, ClusterFuzzLite batch [S1][S11] | Multi-core setup; shared corpus; restarts lose state | `aifuzz campaign --target --duration --engines` (exists as `python3 tools/campaign.py`) |
| Reproduce crash | `./fuzzer testcase`, `helper.py reproduce`, matching sanitizer/arch [S5] | Build drift; wrong sanitizer; stateful harness | `aifuzz repro <crash-id>` (today report emits one-line `repro_cmd`) |
| Deduplicate | ClusterFuzz dedup; CASR cluster; stack-top hash [S8][S14][S26] | Stack variants; duplicates across engines; OOM noise | `aifuzz triage dedup <campaign>` |
| Minimize | `afl-tmin`, libFuzzer minimize, `cargo fuzz tmin`, Go auto-minimize [S1][S31][S32] | Slow; must preserve crash class; corpus vs crash minimization | `aifuzz crash minimize <id>`; `aifuzz corpus cmin` |
| Triage/root cause | GDB/LLDB, CASR severity, issue tracker, LLM summaries [S16][S26] | Exploitability judgment; harness bugs vs library bugs; AI errors | `aifuzz triage explain <id> --llm` with raw evidence retained |
| Bisect regression | ClusterFuzz regression range; syzbot bisection; git bisect [S8][S25] | Flaky repro; build/boot failures; wrong attribution | `aifuzz bisect <id> --good <rev> --bad <rev>` |
| Coverage gap analysis | `llvm-cov`, `cov-analysis` `gaps.txt`, Fuzz Introspector reachability [S7][S36] | Percentages hide hot gaps; dead code; replay failures | `aifuzz coverage gaps --target` (today `report.json` coverage; external `cov-analysis`) |
| Corpus regression | Standalone driver + seed corpus; `go test`; Jazzer regression mode [S4][S29][S32] | Replaying every input is slow; flaky entries | `aifuzz regression --target --corpus latest` |
| CI integration | CIFuzz, ClusterFuzzLite code-change/batch/prune, GitHub Actions [S11][S12] | Time budget; pre-existing crashes; PR attribution | `aifuzz ci --mode code-change\|batch\|prune`; today `orchestrator.py --plan` is local |
| Reporting | ClusterFuzz dashboards, SARIF, campaign summaries [S12][S17][S26] | Fragmentary evidence; no single provenance bundle | `aifuzz report --format md\|json\|sarif` |

## 3. Tool landscape

| Layer | Tools fuzzers use | Caveat / signal | AIFuzz stance |
|---|---|---|---|
| Coverage-guided engines | libFuzzer, AFL++, Honggfuzz, Centipede/FuzzTest [S1][S2][S6][S33][S34] | libFuzzer maintenance mode; Centipede merged into FuzzTest; OSS-Fuzz uses all four [S2][S6][S34] | **Integrate** as pluggable engines; preserve raw flags; keep shared corpus/ABI |
| Domain/language engines | syzkaller, Jazzer, Atheris, cargo-fuzz, Go native fuzzing [S25][S29][S30][S31][S32] | Different ABIs, corpus formats, platforms; cargo-fuzz Unix-only; Atheris Linux/macOS [S31][S30] | **Adapter layer**, not forced into C ABI |
| Sanitizers/oracles | ASan, UBSan, MSan, LSan, TSan, CFI; Jazzer semantic detectors; custom sanitizers [S1][S10][S16][S29] | Sanitizers slow execution; MSan needs fully instrumented deps; incompatible pairs [S1][S10] | **Wrap and select**; never reimplement; support custom oracles and structure-aware mutators [S39] |
| Coverage/reachability | `llvm-cov`, `cov-analysis`, Fuzz Introspector, `fuzz-reachability` [S7][S36][S38] | Bitmap coverage ≠ source coverage; unreachable code distorts percentages; replay failures must fail report [S36] | **Own the source-level report**; consume LLVM outputs |
| Corpus | `afl-cmin`, libFuzzer merge, `cargo fuzz cmin`, `winafl-cmin`, ClusterFuzzLite prune [S1][S11][S27][S31] | Corpus grows; load time hurts; statefulness corrupts pruning [S23][S24] | **Own persistent corpus lifecycle**, delegate algorithm to engines |
| Crash minimization | `afl-tmin`, libFuzzer minimize, `cargo fuzz tmin`, Go auto-minimize [S1][S31][S32] | Must preserve exact crash signature; slow | **Wrap with verification** (same class/stack hash) |
| Triage/crash management | ClusterFuzz, CASR, syzbot, GDB/LLDB [S8][S25][S26] | Dedup needs normalized frames; verdicts need human review [S14] | **Unify evidence bundle**; pluggable classifiers; keep raw artifacts |
| Regression/bisection | ClusterFuzz regression range, syzbot bisection, git bisect [S8][S25] | Flaky bugs and build drift cause false attribution [S25] | **Wrap with repeat/repro checks**, expose confidence |
| Build/language adapters | Docker/base-builder, CMake/configure/Meson, Bazel rules_fuzzing, Cargo, Go test, JUnit [S1][S6][S29][S31][S32] | Build scripts are the main bit-rot source [S15] | **Hermetic build recipes + `check_build` equivalent** |
| Binary-only | WinAFL, AFL++ QEMU/FRIDA/Nyx/Unicorn, DynamoRIO/TinyInst/Intel PT [S27][S28] | 2–5× slower than compile-time; target-function constraints [S27][S28] | **Optional adapters**, clearly slower tier |
| CI/dashboards | ClusterFuzzLite, CIFuzz, ClusterFuzz, SARIF, GitHub/GitLab/Cloud Build [S8][S11][S12] | Code-change vs batch vs prune need different budgets [S11] | **Export-first**: JSON/SARIF + local dashboard, not a hosted platform |

**"All-in-one" must mean:** one harness contract, artifact/provenance schema, and lifecycle (validate → campaign → reproduce → dedup → minimize → triage → coverage → regression → CI), persistent corpus, stable crash IDs, and adapters with escape hatches.

**It must NOT mean:** reimplementing fuzzers, sanitizers, coverage, or debuggers; bundling every engine as mandatory; hiding flags; forcing LLM use; requiring cloud/Kubernetes locally; auto-filing/closing bugs; blindly wrapping abandoned tools (`afl-cov` deprecated [S37], Centipede and OSS-Fuzz-gen archived [S34][S35]); or one corpus format for every engine. AFL++ itself is called "a little cumbersome for anything but parsing files" [S21], so breadth must not become a maze of flags.

## 4. Top 10 concrete requirements for AIFuzz

1. **Exact one-command crash reproduction.** Personas: responder, MID, veteran. Test: a seeded-bug campaign's `aifuzz repro <id>` reproduces the same class and stack hash 3/3 times; it fails loudly on binary/sanitizer/arch/env mismatch.
2. **Scaffold + deterministic validation with teachable failures.** Personas: NEW, MID. Test: clean-machine fixture creates a harness from a spec and passes all gates; `exit()`/`rand()` fails lint with file:line; non-reproducible "crash" is rejected; empty execution exits nonzero.
3. **Resumable, shared-corpus multi-engine campaigns.** Personas: MID, veteran, platform. Test: run two campaigns: second resumes corpus, coverage never regresses, corpus IDs survive; killing/restarting a worker loses no crash or corpus entry.
4. **Source-level coverage gaps, not just bitmap counts.** Personas: MID, veteran. Test: target with known reachable and dead branches ranks the reachable gap first, labels dead code, and refuses a report when replay failures exceed threshold.
5. **Evidence-first dedup and triage.** Personas: responder, MID, veteran. Test: two stack-variant crashes plus one OOM become two crash groups and one resource issue; each retains raw input, stack, provenance, and `review_required`; LLM output cannot delete raw evidence.
6. **Verified crash and corpus minimization.** Personas: responder, MID. Test: a padded crash shrinks while stack hash/class stays identical; corpus minimization reduces file count at equal coverage; both honor time budgets.
7. **CI modes with regression attribution.** Personas: platform, MID. Test: PR introducing a planted bug fails CI with downloadable artifact/SARIF; pre-existing crash does not fail the PR; prune shrinks corpus without coverage loss.
8. **Build-breakage detection and diagnosis.** Personas: platform, MID. Test: breaking one target's compile yields a nonzero exit, names target/stage and log tail, while other targets still validate; report is written incrementally.
9. **Safe untrusted execution and provenance.** Personas: platform, responder, veteran. Test: hostile harness cannot write outside workspace or reach network by default; report records git SHA, tool versions, sanitizer, flags, artifact hashes; killed run leaves valid prior state.
10. **Escape hatches and no forced AI/cloud.** Personas: veteran, NEW, platform. Test: custom mutator and external adapter run through the same lifecycle; raw flags pass through; full local workflow succeeds with LLM/network disabled; quickstart tested in a clean VM.

## 5. Honest limitations

- **Desk research only.** No live interviews, diary studies, or usage telemetry; personas are composites. "Daily tasks" are inferred from documented workflows and job responsibilities, not observed time allocation.
- **Evidence quality varies.** Maintainer docs are strong for prescribed workflows; job postings describe expectations, not practice; HN comments are anecdotal; the ~20% build-failure figure is from a 2026 arXiv preprint, not a peer-reviewed article [S15], and is directional.
- **Well-supported claims:** the core task sequence; sanitizer/corpus/dictionary requirements; the human bottleneck in coverage and triage; build breakage; tool churn.
- **Inferred claims:** persona goals, rejection triggers, willingness to adopt AI, exact CLI names, and all requirements/tests in §4.
- **Verification gaps:** Reddit fetches failed, so no Reddit evidence is used. Apple's own job page did not render; posting content was verified via a third-party mirror [S17] — direct Apple-page content is **UNVERIFIED**.

## Sources

[S1] AFL++ "Fuzzing in Depth" — https://aflplus.plus/docs/fuzzing_in_depth/
[S2] LLVM "libFuzzer" — https://llvm.org/docs/LibFuzzer.html
[S3] Google "What makes a good fuzz target" — https://github.com/google/fuzzing/blob/master/docs/good-fuzz-target.md
[S4] OSS-Fuzz "Ideal integration" — https://google.github.io/oss-fuzz/advanced-topics/ideal-integration/
[S5] OSS-Fuzz "Reproducing OSS-Fuzz issues" — https://google.github.io/oss-fuzz/advanced-topics/reproducing/
[S6] OSS-Fuzz "Setting up a new project" — https://google.github.io/oss-fuzz/getting-started/new-project-guide/
[S7] OSS-Fuzz "Fuzz Introspector" — https://google.github.io/oss-fuzz/advanced-topics/fuzz-introspector/
[S8] OSS-Fuzz "ClusterFuzz" — https://google.github.io/oss-fuzz/further-reading/clusterfuzz/
[S9] ClusterFuzz — https://github.com/google/clusterfuzz
[S10] ClusterFuzzLite "Overview" — https://google.github.io/clusterfuzzlite/overview/
[S11] ClusterFuzzLite "Running ClusterFuzzLite" — https://google.github.io/clusterfuzzlite/running-clusterfuzzlite/
[S12] OSS-Fuzz "Continuous Integration" (CIFuzz) — https://google.github.io/oss-fuzz/getting-started/continuous-integration/
[S13] OSS-Fuzz "AI patches (beta)" — https://google.github.io/oss-fuzz/ai-patches-beta/
[S14] GitHub Security Lab "AI-powered fuzzing with the Taskflow Agent" — https://github.blog/security/application-security/ai-powered-fuzzing-with-the-github-security-lab-taskflow-agent/
[S15] Zhao et al., "Keeping Fuzzers on Duty" (arXiv:2611.06358) — https://arxiv.org/html/2611.06358
[S16] Arm "Principal Security Engineer – Fuzzing Specialist" — https://careers.arm.com/en/job/cambridge/principal-security-engineer-fuzzing-specialist/33099/90518564384
[S17] Apple "DevOps Software Engineer – Fuzzing Infrastructure" (third-party mirror) — https://simplify.jobs/p/f3229a05-0404-4805-93e0-cd59453413d8/DevOps-Software-Engineer
[S18] Fly.io "AI-Native Detection and Triage Engineer" — https://jobs.lever.co/fly/7a425cd7-471d-4373-a96b-80ca84ce83fc
[S19] HN thread "What's a good tutorial for fuzzing?" — https://news.ycombinator.com/item?id=20829712
[S20] HN thread "Tips for more effective fuzz testing with AFL++" — https://news.ycombinator.com/item?id=50271106
[S21] HN thread "Machine learning helps fuzzing find hardware bugs" — https://news.ycombinator.com/item?id=38906736
[S22] OSS-Fuzz issue #2323 "Tips on debugging oom violations" — https://github.com/google/oss-fuzz/issues/2323
[S23] OSS-Fuzz issue #11935 "Understanding inconsistent coverage reports" — https://github.com/google/oss-fuzz/issues/11935
[S24] OSS-Fuzz issue #2178 "start using libFuzzer's -fork=1 mode" — https://github.com/google/oss-fuzz/issues/2178
[S25] syzkaller `syzbot` documentation — https://raw.githubusercontent.com/google/syzkaller/master/docs/syzbot.md
[S26] CASR — https://github.com/ispras/casr
[S27] WinAFL — https://github.com/googleprojectzero/winafl
[S28] AFL++ "Fuzzing binary-only targets" — https://aflplus.plus/docs/fuzzing_binary-only_targets/
[S29] Jazzer — https://github.com/CodeIntelligenceTesting/jazzer
[S30] Atheris — https://github.com/google/atheris
[S31] cargo-fuzz — https://github.com/rust-fuzz/cargo-fuzz
[S32] Go "Fuzzing" documentation — https://go.dev/doc/security/fuzz/
[S33] FuzzTest — https://github.com/google/fuzztest
[S34] Centipede — https://github.com/google/centipede
[S35] OSS-Fuzz-gen — https://github.com/google/oss-fuzz-gen
[S36] AFL++ `cov-analysis` — https://github.com/AFLplusplus/cov-analysis
[S37] AFL++ `afl-cov` — https://github.com/AFLplusplus/afl-cov
[S38] AFL++ — https://github.com/AFLplusplus/AFLplusplus
[S39] Google "Structure-Aware Fuzzing with libFuzzer" — https://github.com/google/fuzzing/blob/master/docs/structure-aware-fuzzing.md
[S40] USENIX Security 2017 "OSS-Fuzz – Google's continuous fuzzing service" — https://www.usenix.org/conference/usenixsecurity17/technical-sessions/presentation/serebryany
