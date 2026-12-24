---
type: experiment
date: 2026-12-14
status: done
---
# NAE-3: security-question answers without a cue word

**Question:** the 2026-12-09 bake-off left one miss: "first pet was X" with no keyword that marks it as
a security answer. Can the pattern rule, the sweep cues and the prompts catch security-question
answers (first pet, mother's maiden name, first car, street grown up on, childhood best friend,
favourite teacher, city parents met, mascot) phrased with and without cue words, without flagging
notes that only mention those topics, and without losing anything on the original set?

**Setup:** `bench/model_bench.py`, 5 seeds, three suites, all synthetic with fresh values per seed.
- `orig`: the 16 hard canaries and 18 benign notes of the 2026-12-09 bake-off, unchanged.
- `secq`: 14 security answers (7 with a cue such as "security q", 7 bare facts such as
  "childhood best friend X") and 12 near-miss negatives ("lunch with my childhood best friend next
  Thursday", "my first car was a nightmare").
- `secq-holdout`: 10 other phrasings (value before the topic, Q/A form, slang, topics the cue list
  does not name) and 8 negatives. Written before the "after" runs. The first "after" run used an
  earlier prompt; the judge change below was tuned only on `orig`/`secq` sentences, not on these.
- `qwen-unmasked` is the production config (`judge_masked = false`); `qwen` is the masked judge.
- M1 Max, 64 GB, LM Studio 0.4.12, Qwen3-4B-Instruct-2507 MLX 4-bit, onnxruntime 1.32.0.

| config | suite | before: caught | before: benign flagged | after: caught | after: benign flagged |
|---|---|---|---|---|---|
| patterns only | orig | 30/80 | 5/90 | 36/80 | 5/90 |
| patterns only | secq | 15/70 | 0/60 | 70/70 | 0/60 |
| patterns only | secq-holdout | 5/50 | 0/40 | 15/50 | 0/40 |
| + GLiNER | orig | 55/80 | 15/90 | 57/80 | 15/90 |
| + GLiNER | secq | 15/70 | 0/60 | 70/70 | 0/60 |
| + GLiNER | secq-holdout | 5/50 | 0/40 | 15/50 | 0/40 |
| **+ GLiNER + Qwen3-4B, judge sees value (production)** | orig | 75/80 | 5/90 | **80/80** | **5/90** |
| | secq | 25/70 | 0/60 | **70/70** | **0/60** |
| | secq-holdout | 5/50 | 0/40 | **30/50** | 5/40 |
| + GLiNER + Qwen3-4B, masked judge | orig | 79/80 | 15/90 | 80/80 | 15/90 |
| | secq | 30/70 | 0/60 | 70/70 | 0/60 |
| | secq-holdout | 10/50 | 0/40 | 30/50 | 5/40 |

**What changed**
- `scan/structural.py`: one shared topic list (`SECQ_TOPICS`). The separator rule now also takes
  `->` and ` - `. A new fact rule catches a capitalised name right after the topic, with or without
  "was/is" and an article or title ("first pet was X", "mom's maiden name X", "grew up on X Road",
  "favorite teacher was Mrs. X"). Lower-case words after the topic are not taken, so "my first car
  was a nightmare" and "lunch with my childhood best friend next Thursday" pass.
- `model.py`: the sweep cues include the same topics plus best friend, teacher, parents met,
  mascot, middle name and nickname, so bare facts reach the LLM. The sweep prompt says a security
  answer is often a plain name and to list the name, never the question words or a description;
  a sweep value that is only the question ("maiden name") is dropped in code.
- Security-answer candidates get their own judge prompt. Widening the general prompt ("names are
  not secrets, except security answers") made Qwen3-4B keep the flight booking code and narrative
  names: the first "after" run went from 5 to 10 benign flags per 90 on `orig` and 0 to 10 per 60
  on `secq`. With a separate prompt, the general judge prompt is byte-for-byte unchanged and the
  regression is gone.
- GLiNER labels unchanged. Adding "pet name", "maiden name" and "security answer" (3 seeds) raised
  holdout catches from about 9/30 to 21/30 but added 6/36 benign flags on `secq` and 6/24 on the
  holdout, on a detector that runs over every note. Not worth it.

**Remaining misses (holdout, production config):** "BFF in 3rd grade was X", "best teacher I ever
had: Mr. X", "family dog growing up was X (bank uses this)", "the street I lived on as a kid - X Ave".
Remaining false flag: "My parents met in the seventies." (sweep). Both are held-out results, left
untuned on purpose.

**Real corpus:** not rerun here. The fact rule only fires on a capitalised name right after a
security-question topic, and its hits go to the security-answer judge, which can dismiss them.

**Follow-up:** the pattern rules for these misses: [2026-12-24](2026-12-24-security-answers-2.md).
