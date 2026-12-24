---
type: experiment
date: 2026-12-24
status: done
---
# NAE-8: the security answers the NAE-3 rules still missed

**Question:** can the pattern rules catch the phrasings left over from
[2026-12-14](2026-12-14-security-answers.md) ("BFF in 3rd grade was X", "best teacher I ever had: Mr. X", "family dog
growing up was X", "the street I lived on as a kid - X Ave") without flagging more ordinary notes?

**Setup:** `bench/model_bench.py`, 5 seeds, Linux cloud container, pinned Betterleaks 1.10.1, Entire v0.13.6,
detect-secrets 1.5.0. `secq-holdout` was held out until now and is tuning data from here on. `secq-holdout2` (12 new
phrasings, 12 new benign notes) was committed before the rules (a57dd5a); the same agent wrote both, so it is held out
but not independent.

| patterns only | before: caught | before: benign flagged | after: caught | after: benign flagged |
|---|---|---|---|---|
| orig | 36/80 | 5/90 | 35/80 | 5/90 |
| secq | 70/70 | 0/60 | 70/70 | 0/60 |
| secq-holdout (now tuning data) | 15/50 | 0/40 | 45/50 | 0/40 |
| secq-holdout2 (held out) | 10/60 | 0/60 | 30/60 | 0/60 |

- Before = config `rules` (our rules alone); after = `det` (with the three scanners). `rules` gives the same four numbers
  after the change.
- `orig` 36 to 35 is the random values: with the same values for old and new rules, 30,600 texts gave 0 lost and 3,000 more.
- Real prose: 5,997 Markdown files of our own repos and wikis went from 3 security-answer hits to 4.

**What changed**
- New topics: BFF or best friend with a time ("in 3rd grade", "from kindergarten"), best teacher with a time, childhood
  or family dog/cat/pet, "street I lived on", "mother's maiden: X". "BFF" alone is not a topic ("dinner with my BFF Dana").
- A time may stand between the topic and the answer ("family dog growing up was X").
- The answer may come first ("X was my first pet's name").
- A sweep answer that is only a decade ("the seventies") is dropped in code. Tested with a fake model, not with Qwen.

**Still missed (held out, patterns only):** "HS mascot X", "our dog when I was little was called X", "lived on X Lane as a
kid", "the teacher I liked most was Mr. X", "4th grade teacher Mrs. X", "X, that was my first car".

**Not run:** the GLiNER and Qwen3-4B configs need LM Studio on the Mac. More phrasings now reach the sweep, because its cue list
shares the topics. Run there: `python3 bench/model_bench.py --configs qwen-unmasked --seeds 5`.
