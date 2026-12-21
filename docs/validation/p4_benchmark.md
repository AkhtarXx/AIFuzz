# AIFuzz Benchmark Report: benchmark_self_test

Built-in planted-bug targets with ground-truth ASan crash classes

## Summary

- Targets: 2 total, 2 passed, 0 failed (required failed: 0)
- Suite score: 88.67 / 100
- Precision: 1 | Recall: 1 | F1: 1
- TP/FN/FP: 2 / 0 / 0
- Coverage average: 43.35% | Corpus size total: 176
- Wall duration total: 100.40s | Time to first crash: 2.812s
- Duration scale: 0.500 | Exit code: 0

## Targets

| Target | Status | Required | Bugs | TP | FN | FP | Precision | Recall | Coverage | Corpus | Duration (s) | First crash (s) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| chunked_format | passed | yes | 1 | 1 | 0 | 0 | 1 | 1 | 63.20% | 51 | 50.20 | 4.253 |
| kv_config | passed | yes | 1 | 1 | 0 | 0 | 1 | 1 | 23.50% | 125 | 50.20 | 2.812 |

## Target Details

### chunked_format (passed)

- Engines: libfuzzer | Duration: 0.500 min | Scheduler: -
- Expected classes: asan-stack-buffer-overflow
- Found classes: asan-stack-buffer-overflow
- Matched expected (TP): asan-stack-buffer-overflow
- Missed expected (FN): -
- Unexpected classes (FP): -
- Coverage reached: 12 | Corpus size: 51
- Engine allocations: -

### kv_config (passed)

- Engines: libfuzzer | Duration: 0.500 min | Scheduler: -
- Expected classes: asan-heap-buffer-overflow
- Found classes: asan-heap-buffer-overflow
- Matched expected (TP): asan-heap-buffer-overflow
- Missed expected (FN): -
- Unexpected classes (FP): -
- Coverage reached: 4 | Corpus size: 125
- Engine allocations: -
