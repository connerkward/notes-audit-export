---
type: experiment
date: 2026-12-09
status: done
---
# P2 model layer: detector + adjudicator bake-off

**Question:** which local-model configuration catches the most hard prose secrets, the ones the
pattern layer misses, without flagging ordinary notes? The spec says to pick on catch rate.

**Setup:** `bench/model_bench.py`, 5 seeds.
- **Hard canaries:** 16 types, 80 in total, with fresh random values each seed: Wi-Fi password in
  prose, "login: user / pw", garage/lockbox/alarm/bike codes, backup codes, maiden name, first pet,
  bank account number, safe combination, Apple ID password, Venmo PIN, door code.
- **Benign notes:** 18 per seed, 90 in total: blood pressure, loyalty numbers, a flight
  confirmation, "forgot my password", phone number, order and tracking numbers, rent, gym locker,
  version numbers, "the secret to good bread is time", "pin the tweet".
- **Models:** GLiNER-PII = `knowledgator/gliner-pii-base-v1.0` int8 ONNX, threshold 0.5.
  Adjudicators = `qwen3-4b-instruct-2507-mlx` and `mlx-community/Phi-4-mini-instruct-4bit`
  (MLX 4-bit, LM Studio, temperature 0, JSON schema output). All local, $0.
- **Machine:** M1 Max, 64 GB.

| config | hard canaries caught | benign notes flagged | s/run | missed (any seed) |
|---|---|---|---|---|
| patterns only (P1) | 30/80 (38%) | 5/90 | 0.6 | alarm, apple id, backup codes, bank acct, bike lock, first pet, garage, lockbox, login, wifi |
| + GLiNER | 52/80 (65%) | 15/90 | 2.9 | alarm, apple id, backup codes, bank acct, first pet, garage, login, wifi |
| **+ GLiNER + Qwen3-4B, masked judge (default)** | **76/80 (95%)** | 15/90 | 16.2 | first pet |
| + GLiNER + Qwen3-4B, judge sees value | 77/80 (96%) | 5/90 | 15.3 | first pet |
| + GLiNER + Phi-4-mini, masked | 74/80 (92%) | 10/90 | 25.4 | apple id, login |
| + GLiNER + Phi-4-mini, judge sees value | 70/80 (88%) | 10/90 | 18.4 | apple id, backup codes, login |

The flagged benign notes were the same three sentences across seeds: the flight confirmation code
(GLiNER calls it a PIN), the gym locker number, and "the secret to good bread is time".

**Findings**
- Most of the gain comes from the cue-gated LLM sweep, not the judge: GLiNER alone misses most of
  the prose secrets.
- When the judge sees only the shape (`A9A9AA`), it can't tell a booking code from a PIN, so it
  keeps them. That costs about 10 extra benign flags in 90 and gains no catches.
- Phi-4-mini catches less than Qwen3-4B and is slower.
- The FP16 GLiNER ONNX export fails to load in onnxruntime 1.32 (Cast float16/float mismatch), so
  the int8 build is used. Its spans matched the PyTorch weights on the probe set.
- One test-contamination slip was caught and corrected: the first judge prompt used examples
  close to benign test sentences, which inflated catch to 98%. The reworded prompt gives the
  honest 94–95%.

**Verdict:** adjudicator = **Qwen3-4B-Instruct-2507 (MLX 4-bit)**, the judge stays **masked** as the
spec requires. Showing the judge the value (`judge_masked = false`, still on the Mac) cuts benign
flags from 15 to 5 per 90 at the same catch rate. That is a policy decision for Conner. Remaining
miss: "first pet was X" with no keyword the sweep recognises as a security answer.
(Addressed 2026-12-14, NAE-3: [`2026-12-14-security-answers.md`](2026-12-14-security-answers.md).)

Human verdict: pending.

## Real corpus run (audit-only, 2026-12-09T19-04-06Z)

2,908 eligible notes, Qwen3-4B with the masked judge, about 31 min in total:

| stage | result | time |
|---|---|---|
| deterministic (P1) | 80 findings | ~15 s |
| GLiNER-PII | +42 spans | 820 s |
| LLM sweep (cue-bearing chunks, 1,552 calls) | +21 spans | 990 s |
| adjudicator (96 heuristic/GLiNER MEDIUMs) | 12 dismissed | 43 s |

Net: 131 findings, 15 notes held (unchanged; HIGH findings never go to the model), 12 dismissals
listed in the report. Wall time is dominated by GLiNER (about 0.28 s per note on CPU) and the
sweep. Both now log progress every 250 notes. A rerun could cut GLiNER time by skipping notes
with no cue words, but that would weaken the "primary detector over everything" design, so it
was left alone.

## Re-run after P1 rebuild (Betterleaks + Entire), 2026-12-14

Why: the patterns-only row above was measured with gitleaks. Same `bench/model_bench.py`, 5 seeds
(fresh random canary values, so model rows move by a few catches), same models and settings, all
local, $0, M1 Max.

| config | hard canaries caught | benign notes flagged | s/run | missed (any seed) |
|---|---|---|---|---|
| patterns only (P1, Betterleaks + Entire) | 30/80 (38%) | 5/90 | 1.2 | alarm, apple id, backup codes, bank acct, bike lock, first pet, garage, lockbox, login, wifi |
| + GLiNER | 54/80 (68%) | 15/90 | 20.2 | apple id, backup codes, first pet, garage, login, wifi |
| + GLiNER + Qwen3-4B, masked judge (default) | 78/80 (98%) | 15/90 | 65.1 | first pet |
| + GLiNER + Qwen3-4B, judge sees value | 78/80 (98%) | 5/90 | 57.6 | first pet |
| + GLiNER + Phi-4-mini, masked | 72/80 (90%) | 10/90 | 45.4 | alarm, apple id, login |
| + GLiNER + Phi-4-mini, judge sees value | 73/80 (91%) | 10/90 | 26.9 | apple id, login |

**Result:** the patterns-only row is unchanged by the rebuild: 30/80 caught, 5/90 benign flagged
(the one flagged note is "the secret to good bread is time"), same missed set. The model rows are
within seed noise of 2026-12-09 (Qwen3-4B masked 95% to 98%, unmasked 96% to 98%, Phi-4-mini
88-92% to 90-91%), and the benign flag counts are identical. The ranking and the verdict do not
change. The s/run figures are 2-4x higher than before; the run shared the machine with other
work, so treat timings as unreliable.

Human verdict: pending Conner.
