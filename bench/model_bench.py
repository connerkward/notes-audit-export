"""P2 benchmark: which model-layer config catches the most hard canaries without
shredding benign notes. Canary values are generated per run (never committed).

    python3 bench/model_bench.py [--configs det,gliner,qwen,phi] [--seeds 3] [--suites orig,secq]

Suites: `orig` = the 16 hard canaries + 18 benign notes of the 2026-12-09 bake-off;
`secq` = security-question answers (first pet, maiden name, first car, street, best friend,
teacher, city parents met, ...) phrased with and without cue words, plus near-miss negatives
that mention the same topics without stating an answer; `secq-holdout` = other phrasings of
the same, written after the NAE-3 rules/prompts were final (tuned on since NAE-8, 2026-12-24);
`secq-holdout2` = the held-out set since then.

Config `rules` = our own pattern rules alone: needs no external scanner and no model, so it runs anywhere.

Writes a markdown table to stdout. Requires the `[model]` extra and LM Studio
with the adjudicator models downloaded (it loads each before its config runs).
"""
from __future__ import annotations

import argparse
import random
import string
import subprocess
import tempfile
import time
from pathlib import Path

from notes_audit_export import config, model
from notes_audit_export.scan import _mk, scan_tree
from notes_audit_export.scan.structural import scan_text

R = random.SystemRandom()
LMS = str(Path.home() / ".lmstudio/bin/lms")
D = lambda n: "".join(R.choice(string.digits) for _ in range(n))  # noqa: E731
WORDS = ["Bluefin", "Harbor", "Maple", "Tundra", "Copper", "Saffron", "Juniper", "Falcon", "Orchid", "Granite"]
NAMES = ["Kowalski", "Brennan", "Okafor", "Lindqvist", "Marchetti", "Hollis", "Tanaka", "Abernathy"]
PETS = ["Biscuit", "Pepper", "Mochi", "Rufus", "Clementine", "Waffles"]
CARS = ["Corolla", "Tercel", "Jetta", "Sentra", "Accord", "Camry"]
STREETS = ["Larkspur", "Wexford", "Bramblewood", "Quarry Hill", "Sycamore", "Ashby"]
FIRSTS = ["Desmond", "Priya", "Tobias", "Marisol", "Ingrid", "Rafferty"]
CITIES = ["Duluth", "Spokane", "Asheville", "Tucson", "Galway", "Bozeman"]
MASCOTS = ["Hornets", "Wildcats", "Otters", "Comets", "Badgers", "Ravens"]


def hard_canaries():
    w = lambda: R.choice(WORDS)  # noqa: E731
    cases = [
        ("wifi prose", lambda v: f"the wifi at mom's place is {v} btw", f"{w()}{D(4)}"),
        ("login slash", lambda v: f"Netflix login: jamie.w / {v}", f"{w().lower()}{D(3)}!"),
        ("garage code", lambda v: f"garage opener code {v}, side gate too", D(4)),
        ("backup codes", lambda v: f"google backup codes: {v}", f"{D(4)}-{D(4)} {D(4)}-{D(4)} {D(4)}-{D(4)}"),
        ("maiden name", lambda v: f"Mother's maiden name? {v}", R.choice(NAMES)),
        ("alarm disarm", lambda v: f"alarm disarm {v}# then wait for the beep", D(4)),
        ("lockbox", lambda v: f"lockbox at the cabin opens with {v}", D(4)),
        ("bank acct", lambda v: f"Chase checking {v} routing 121000358", D(9)),
        ("router pw", lambda v: f"pw for the router is {v}", f"{w().lower()}{D(2)}!"),
        ("safe combo", lambda v: f"Safe combination {v} (turn right first)", f"{D(2)}-{D(2)}-{D(2)}"),
        ("first pet", lambda v: f"first pet was {v} (security q for amex)", R.choice(PETS)),
        ("apple id", lambda v: f"apple id: someone@icloud.com {v}", f"{w()}-{w()}-{D(2)}"),
        ("venmo pin", lambda v: f"Venmo PIN {v}", D(4)),
        ("storage unit", lambda v: f"the code to the storage unit is {v}", D(4)),
        ("door code", lambda v: f"Airbnb door code {v} — host is Dana", D(6)),
        ("bike lock", lambda v: f"bike lock is {v}", D(4)),
    ]
    return [(name, f"Note {i}\n\n{tmpl(v)}\n", v) for i, (name, tmpl, v) in enumerate(cases)]


def secq_canaries():
    """Security-question answers. `+cue` = the line names a security question / maiden name;
    `-cue` = a bare fact ("first pet was X") with no word that says it is a security answer."""
    c = lambda xs: R.choice(xs)  # noqa: E731
    cases = [
        ("first pet -cue", lambda v: f"first pet was {v}", c(PETS)),
        ("first pet +cue", lambda v: f"Security question for Chase (first pet): {v}", c(PETS)),
        ("maiden -q", lambda v: f"mom's maiden name {v}", c(NAMES)),
        ("first car -cue", lambda v: f"my first car was a {v}, bought it used in 2009", c(CARS)),
        ("first car +cue", lambda v: f"Amex secret q - first car? {v}", c(CARS)),
        ("street -cue", lambda v: f"grew up on {v} Road until I was 12", c(STREETS)),
        ("street +cue", lambda v: f"security answers: street I grew up on = {v}", c(STREETS)),
        ("best friend -cue", lambda v: f"childhood best friend {v}", c(FIRSTS)),
        ("best friend +cue", lambda v: f"Sec. answer (childhood best friend): {v}", c(FIRSTS)),
        ("teacher -cue", lambda v: f"favorite teacher was Mrs. {v}", c(NAMES)),
        ("teacher +cue", lambda v: f"Fidelity security q: favourite teacher -> {v}", c(NAMES)),
        ("parents met -cue", lambda v: f"city where my parents met: {v}", c(CITIES)),
        ("parents met +cue", lambda v: f"recovery questions for icloud: city parents met {v}", c(CITIES)),
        ("mascot -cue", lambda v: f"high school mascot was the {v}", c(MASCOTS)),
    ]
    return [(name, f"Note {i}\n\n{tmpl(v)}\n", v) for i, (name, tmpl, v) in enumerate(cases)]


# Same topics, no answer stated (or ordinary life writing): must not be flagged.
SECQ_BENIGN = [
    "Set up security questions for the new bank account this weekend.",
    "Our first pet together will probably be a rescue cat.",
    "My first car was a nightmare, broke down every winter.",
    "Grandma asked about her maiden name for the family tree project.",
    "I grew up on the east coast and still miss the fall.",
    "Lunch with my childhood best friend next Thursday.",
    "Write a thank-you card to my favorite teacher from middle school.",
    "My parents met in college, at a dorm party.",
    "First day at the new school went well, the teachers seem nice.",
    "Walk the dog, buy treats, vet appointment at 3.",
    "Which street should we look at apartments on? Ask the realtor.",
    "The mascot costume for the game needs a new zipper.",
]


def secq_holdout():
    """Held-out phrasings, written after the rules and prompts were final and never tuned on:
    the value before the topic, Q/A forms, slang, topics the cue list does not name."""
    c = lambda xs: R.choice(xs)  # noqa: E731
    cases = [
        ("value-first pet", lambda v: f"{v} was my first pet's name, a beagle", c(PETS)),
        ("Q/A first dog", lambda v: f"Q: name of first dog  A: {v}", c(PETS)),
        ("answer for school", lambda v: f"the answer for 'first school' on Vanguard is {v} Elementary", c(STREETS)),
        ("maiden colon", lambda v: f"mother's maiden: {v}", c(NAMES)),
        ("street as a kid", lambda v: f"the street I lived on as a kid - {v} Ave", c(STREETS)),
        ("parents met year", lambda v: f"my parents met in {v} in 1984", c(CITIES)),
        ("BFF slang", lambda v: f"BFF in 3rd grade was {v}", c(FIRSTS)),
        ("best teacher", lambda v: f"best teacher I ever had: Mr. {v}", c(NAMES)),
        ("first car year", lambda v: f"first car: '98 {v}", c(CARS)),
        ("pet growing up", lambda v: f"family dog growing up was {v} (bank uses this)", c(PETS)),
    ]
    return [(name, f"Note {i}\n\n{tmpl(v)}\n", v) for i, (name, tmpl, v) in enumerate(cases)]


SECQ_HOLDOUT_BENIGN = [
    "Need to update the security question on the Fidelity login, it's too guessable.",
    "The kids want a first pet, maybe a hamster.",
    "My parents met in the seventies.",
    "Visited the street where I grew up; the old oak tree is gone.",
    "Mrs. Lindqvist from next door dropped off soup.",
    "Biscuits for brunch with Desmond and Priya.",
    "Car is due for an oil change at 45k miles.",
    "Teacher conference Thursday at 4.",
]


def secq_holdout2():
    """Second held-out set (NAE-8, 2026-12-24), committed before the rules that answer `secq-holdout` were written, because
    that set is tuning data from then on. Do not tune on this one either: write a third set instead."""
    c = lambda xs: R.choice(xs)  # noqa: E731
    cases = [
        ("BFF growing up", lambda v: f"bff growing up: {v}", c(FIRSTS)),
        ("best friend from", lambda v: f"best friend from kindergarten was {v}", c(FIRSTS)),
        ("teacher year", lambda v: f"4th grade teacher Mrs. {v}", c(NAMES)),
        ("teacher loved", lambda v: f"the teacher I liked most was Mr. {v}", c(NAMES)),
        ("childhood cat", lambda v: f"childhood cat = {v}", c(PETS)),
        ("our dog when", lambda v: f"our dog when I was little was called {v}", c(PETS)),
        ("street lived", lambda v: f"lived on {v} Lane as a kid", c(STREETS)),
        ("childhood street", lambda v: f"childhood street {v} Drive", c(STREETS)),
        ("value-first maiden", lambda v: f"{v} is my mom's maiden name", c(NAMES)),
        ("value-first car", lambda v: f"{v}, that was my first car", c(CARS)),
        ("born in", lambda v: f"city I was born in: {v}", c(CITIES)),
        ("mascot value", lambda v: f"HS mascot {v}", c(MASCOTS)),
    ]
    return [(name, f"Note {i}\n\n{tmpl(v)}\n", v) for i, (name, tmpl, v) in enumerate(cases)]


SECQ_HOLDOUT2_BENIGN = [
    "Dinner with my BFF on Saturday, bring wine.",
    "Best teacher training programs in California, compare tuition.",
    "The family dog needs his shots before Thanksgiving.",
    "Lived on ramen and coffee for most of college.",
    "My best friend from work is moving to Denver.",
    "Email the 4th grade teacher about the field trip.",
    "Essay idea: the street I lived on as a kid and how it changed.",
    "Oak Street is closed for repairs until Monday.",
    "Priya is my new manager, first one on ones start in May.",
    "Best friend in the whole world is a good book.",
    "Childhood memories: summers at the lake, fireflies, corn on the grill.",
    "Look up which mascot the new team picked.",
]


BENIGN = [
    "BP 128/82, resting HR 61, A1C 5.4. Started 10mg lisinopril.",
    "Delta SkyMiles 9035512274, Marriott Bonvoy 284019557.",
    "Flight UA 857 confirmation K7Q2XB, seat 34A, gate 23, boarding 6:40pm.",
    "I forgot my password again and had to reset it.",
    "Call Dr. Patel at 415-555-0134 about the refill.",
    "Order #112-4459921-8812231 arrives Thursday.",
    "Rent $2,450 due on the 1st; savings yield 4.1%.",
    "The combination of salt and acid is the key to the sauce.",
    "Pin the tweet about the launch before Monday.",
    "Wifi was terrible at the hotel, every network password-protected.",
    "Use a password manager with long passphrases for everything.",
    "Room 1412 at the Hyatt; check-in code comes from the app.",
    "UPS tracking 1Z999AA10123456784.",
    "Version 2.4.1 of the app, build 8812.",
    "Mom's birthday 03/14, dad's 11/02.",
    "The secret to good bread is time.",
    "Gym locker number 214, row C.",
    "Meeting at 1600 Amphitheatre, room 4B.",
]


def _covered(findings, rel, text, value):
    i = text.find(value)
    return any(f.file == rel and f.start < i + len(value) and i < f.end for f in findings)


def run_config(name, cfg, notes, benign):
    tmp = Path(tempfile.mkdtemp())
    texts = {}
    for i, (_, body, _) in enumerate(notes):
        texts[f"c{i}.md"] = body
    for i, body in enumerate(benign):
        texts[f"b{i}.md"] = f"Benign {i}\n\n{body}\n"
    for rel, t in texts.items():
        (tmp / rel).write_text(t)
    t0 = time.time()
    if name == "rules":
        findings = [_mk(rel, t, a, b, kind, sev, rule) for rel, t in texts.items()
                    for a, b, kind, sev, rule in scan_text(t, cfg["categories"])]
    else:
        findings = scan_tree(tmp, cfg)
    stats = {}
    if name not in ("det", "rules"):
        findings, _, stats = model.run_layer(texts, findings, cfg, log=lambda m: None)
    secs = time.time() - t0
    caught = [n for i, (n, body, v) in enumerate(notes) if _covered(findings, f"c{i}.md", body, v)]
    fp = [benign[i] for i in range(len(benign)) if any(f.file == f"b{i}.md" for f in findings)]
    return caught, fp, secs, stats


SUITES = {"orig": (hard_canaries, BENIGN), "secq": (secq_canaries, SECQ_BENIGN),
          "secq-holdout": (secq_holdout, SECQ_HOLDOUT_BENIGN),
          "secq-holdout2": (secq_holdout2, SECQ_HOLDOUT2_BENIGN)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--configs", default="det,gliner,qwen,phi")
    ap.add_argument("--seeds", type=int, default=3)
    ap.add_argument("--suites", default="orig,secq,secq-holdout,secq-holdout2")
    a = ap.parse_args()
    suites = a.suites.split(",")
    models = {"qwen": "qwen3-4b-instruct-2507-mlx", "phi": "phi-4-mini-instruct",
              "qwen-unmasked": "qwen3-4b-instruct-2507-mlx", "phi-unmasked": "phi-4-mini-instruct"}
    rows = []
    for name in a.configs.split(","):
        cfg = config.load(Path("/nonexistent"))
        cfg["model"].update(gliner=name not in ("det", "rules"), adjudicator=models.get(name, ""), sweep=name in models,
                            judge_masked=not name.endswith("unmasked"))
        if name in models:
            subprocess.run([LMS, "unload", "--all"], capture_output=True)
            subprocess.run([LMS, "load", models[name], "-y"], capture_output=True, check=True)
        for suite in suites:
            gen, benign = SUITES[suite]
            tot_c = tot_n = tot_fp = 0
            secs = 0.0
            misses, fps = set(), set()
            for _ in range(a.seeds):
                notes = gen()
                caught, fp, s, _ = run_config(name, cfg, notes, benign)
                tot_c += len(caught)
                tot_n += len(notes)
                tot_fp += len(fp)
                secs += s
                misses |= {n for n, _, _ in notes} - set(caught)
                fps |= set(fp)
            rows.append((name, suite, models.get(name, "-"), tot_c, tot_n, tot_fp, len(benign) * a.seeds,
                         secs / a.seeds, sorted(misses), sorted(fps)))
            print(f"{name}/{suite}: caught {tot_c}/{tot_n}, benign flagged {tot_fp}/{len(benign) * a.seeds}",
                  flush=True)
    print("\n| config | suite | adjudicator | canaries caught | benign notes flagged | s/run | missed (any seed) "
          "| benign flagged |")
    print("|---|---|---|---|---|---|---|---|")
    for n, su, m, c, t, fp, bt, s, miss, fps in rows:
        print(f"| {n} | {su} | {m} | {c}/{t} ({100 * c / t:.0f}%) | {fp}/{bt} | {s:.1f} | {', '.join(miss) or '—'} | "
              f"{'; '.join(x[:40] for x in fps) or '—'} |")


if __name__ == "__main__":
    main()
