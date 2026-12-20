# Crash Triage Report - chunked_format

- Generated: 2026-12-20T06:35:15.659058+00:00
- Artifacts scanned: **1** | unique bugs: **1** | confirmed crashes: **1** | non-crashes: 0
- In-scope bugs: **1** | out-of-scope: 0 | known duplicates: 0 | regressions: 0

## 1. `asan-stack-buffer-overflow` - 5431c36ee41dcf6b

- **Severity guess:** high - memory safety violation (stack-buffer-overflow)
- **Scope:** IN SCOPE - root frame process_chunk is in scope: parser logic and planted memory bugs live in the harness source
- **Artifacts collapsed:** 1 | deterministic replay: True
- **Top frames:**
  - `__asan_memcpy (/root/.aifuzz/triage/chunked_format-20261220T063515/build-libfuzzer/fuzz_target+0xfed17) (BuildId: 7fb109bb8d4dc8b3b158358ecc019ebf0878444c)`
  - `process_special /content/aifuzz/harness/examples/chunked_format/fuzz_target.c`
  - `process_chunk /content/aifuzz/harness/examples/chunked_format/fuzz_target.c:93:7`
  - `LLVMFuzzerTestOneInput /content/aifuzz/harness/examples/chunked_format/fuzz_target.c:122:5`
  - `fuzzer::Fuzzer::ExecuteCallback(unsigned char const*, unsigned long) (/root/.aifuzz/triage/chunked_format-20261220T063515/build-libfuzzer/fuzz_target+0x4cca4) (BuildId: 7fb109bb8d4dc8b3b158358ecc019ebf0878444c)`
- **Minimized:** 26 -> 26 bytes (`1618d4b177f955e6`)
- **Repro:** `/root/.aifuzz/triage/chunked_format-20261220T063515/build-libfuzzer/fuzz_target /root/.aifuzz/work/targets/chunked_format/artifacts-libfuzzer-address/crash-115492f081329369be09a1e2c8c8cfd8ed644f39`
- **Raw artifacts retained:**
  - `/root/.aifuzz/work/targets/chunked_format/artifacts-libfuzzer-address/crash-115492f081329369be09a1e2c8c8cfd8ed644f39` (sha256 `1618d4b177f955e6`) -> `/root/.aifuzz/triage/chunked_format-20261220T063515/raw/0000-1618d4b177f955e6.bin`

