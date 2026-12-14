---
type: experiment
date: 2026-12-14
status: done
---
# NAE-6: GLiNER speed on Apple Silicon (CoreML, batching, processes)

**Question:** GLiNER takes about 14 of the ~30 min of a full run on CPU (0.28 s per note on the
2026-12-09 corpus run). What makes it faster with **identical spans**?

**Setup:** synthetic notes only (150 to 4,000 characters of filler with planted wifi/PIN/door-code
lines), plus the bench canaries and benign notes. Spans compared as (file, start, end, label).
M1 Max (8P+2E), onnxruntime 1.32.0, gliner 0.2.30, int8 ONNX. The Mac was also running other heavy
jobs (load average 60 to 95), so the timings are noisy; paired runs are shown.

| option | 60 notes, s | spans vs CPU baseline | verdict |
|---|---|---|---|
| CPU EP, 1 chunk per call (baseline) | 12.5 | — | |
| CPU EP, batch 4 / batch 8 | 11.9 / 15.1 | **differ** (6+11 / 8+12 spans) | rejected: dynamic int8 quantisation scales over the whole padded batch |
| CoreML EP (NeuralNetwork, ALL) | 32.5 | differ (2+2 spans) | rejected: 71 CoreML partitions, ~2.6x slower |
| CoreML EP (MLProgram) | — | — | fails: unbounded dynamic dims, E5RT errors |
| fp16 ONNX on CPU (NAE-5 recheck) | — | — | still fails to load: Cast float16/float type error |
| CPU EP, 8 / 4 intra-op threads, 1 process | 9.6 / 9.5 | identical | |
| CPU EP, 1 thread x 8 forked processes | 5.7 | identical | 2.2x |

Shipped: **`gliner_workers`** spawned processes, one onnxruntime thread each, one chunk per call
(0 = auto: CPUs - 2, at most 8). Each chunk goes through the same graph alone, so the spans are the
same as before. Spawned (not forked) workers each import torch/gliner and load the model, which
costs about 3 s up front and up to ~1 GB peak RSS per worker (measured: 1.04 GB max RSS for one
worker after load and one prediction), so ~8 GB at 8 workers; set `gliner_workers` lower on a smaller Mac.

| corpus (synthetic + bench) | 1 process | 8 workers | spans |
|---|---|---|---|
| 378 notes | 38.8 s | 31.5 s | identical (111) |
| 678 notes, paired run 1 | 151.4 s | 57.1 s | identical (215) |
| 678 notes, paired run 2 | 86.0 s | 72.6 s | identical (215) |
| 1,578 notes | 212.6 s | 140.3 s | identical (568) |

So 1.2x to 2.6x under load, about 2x on a quiet machine (forked probe). If the pool fails, the scan
falls back to one in-process session and logs it. `tests/test_model.py::GlinerWorkers` checks
pool vs single-process spans with the real model. Not measured on the real corpus.
