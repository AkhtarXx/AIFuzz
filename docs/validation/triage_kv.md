# Crash Triage Report - kv_config

- Generated: 2026-12-20T08:25:34.989849+00:00
- Artifacts scanned: **1** | unique bugs: **1** | confirmed crashes: **1** | non-crashes: 0
- In-scope bugs: **1** | out-of-scope: 0 | known duplicates: 0 | regressions: 0
- Dedup: 1 dedup-key groups vs 1 stack-hash groups; collision candidates: 0

## 1. `asan-heap-buffer-overflow` - a8a67a2ce788a00d

- **Dedup key (class + top-8 source frames + fault location):** `490aa3d22bd184ca`
- **Severity guess:** high - memory safety violation (heap-buffer-overflow)
- **Scope:** IN SCOPE - root frame fill_buffer is in scope: parser logic and planted heap overflow live in the harness source
- **Artifacts collapsed:** 1 | deterministic replay: True
- **Top frames:**
  - `fill_buffer /content/aifuzz/harness/examples/kv_config/fuzz_target.c:42:12`
  - `apply_setting /content/aifuzz/harness/examples/kv_config/fuzz_target.c:65:5`
  - `LLVMFuzzerTestOneInput /content/aifuzz/harness/examples/kv_config/fuzz_target.c:84:11`
  - `fuzzer::Fuzzer::ExecuteCallback(unsigned char const*, unsigned long) (/root/.aifuzz/triage/kv_config-20261220T082534/build-libfuzzer/fuzz_target+0x4cca4) (BuildId: 83944a94f926f1dd6bb5bc9b2e496cdd10d83393)`
  - `fuzzer::RunOneTest(fuzzer::Fuzzer*, char const*, unsigned long) (/root/.aifuzz/triage/kv_config-20261220T082534/build-libfuzzer/fuzz_target+0x35dd6) (BuildId: 83944a94f926f1dd6bb5bc9b2e496cdd10d83393)`
- **Source:** `/content/aifuzz/harness/examples/kv_config/fuzz_target.c:42` - `buf[i] = (char)(i & 0xff);`
- **Minimized:** 32 -> 10 bytes (`eaefa751c0d7ed53`)
- **Repro:** `/root/.aifuzz/triage/kv_config-20261220T082534/build-libfuzzer/fuzz_target /root/.aifuzz/triage/kv_config-20261220T082534/min-0`
- **Raw artifacts retained:**
  - `/root/.aifuzz/work/targets/kv_config/artifacts-libfuzzer-address/crash-c339a10ecebc8b31a49a40c0fa8ade0a9b23f28d` (sha256 `299c6fb1650a603f`) -> `/root/.aifuzz/triage/kv_config-20261220T082534/raw/0000-299c6fb1650a603f.bin`

