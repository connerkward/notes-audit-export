"""P2 benchmark: which model-layer config catches the most hard canaries without
shredding benign notes. Canary values are generated per run (never committed).

    python3 bench/model_bench.py [--configs det,gliner,qwen,phi] [--seeds 3]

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
from notes_audit_export.scan import scan_tree

R = random.SystemRandom()
LMS = str(Path.home() / ".lmstudio/bin/lms")
D = lambda n: "".join(R.choice(string.digits) for _ in range(n))  # noqa: E731
WORDS = ["Bluefin", "Harbor", "Maple", "Tundra", "Copper", "Saffron", "Juniper", "Falcon", "Orchid", "Granite"]
NAMES = ["Kowalski", "Brennan", "Okafor", "Lindqvist", "Marchetti", "Hollis", "Tanaka", "Abernathy"]
PETS = ["Biscuit", "Pepper", "Mochi", "Rufus", "Clementine", "Waffles"]


def hard_canaries():
    w = lambda: R.choice(WORDS)  # noqa: E731
    cases = [
        ("wifi prose", lambda v: f"the wifi at mom's place is {v} btw", f"{w()}{D(4)}"),
        ("login slash", lambda v: f"Netflix login: conner.w / {v}", f"{w().lower()}{D(3)}!"),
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
    findings = scan_tree(tmp, cfg)
    stats = {}
    if name != "det":
        findings, _, stats = model.run_layer(texts, findings, cfg, log=lambda m: None)
    secs = time.time() - t0
    caught = [n for i, (n, body, v) in enumerate(notes) if _covered(findings, f"c{i}.md", body, v)]
    fp = [benign[i] for i in range(len(benign)) if any(f.file == f"b{i}.md" for f in findings)]
    return caught, fp, secs, stats


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--configs", default="det,gliner,qwen,phi")
    ap.add_argument("--seeds", type=int, default=3)
    a = ap.parse_args()
    models = {"qwen": "qwen3-4b-instruct-2507-mlx", "phi": "phi-4-mini-instruct",
              "qwen-unmasked": "qwen3-4b-instruct-2507-mlx", "phi-unmasked": "phi-4-mini-instruct"}
    rows = []
    for name in a.configs.split(","):
        cfg = config.load(Path("/nonexistent"))
        cfg["model"].update(gliner=name != "det", adjudicator=models.get(name, ""), sweep=name in models,
                            judge_masked=not name.endswith("unmasked"))
        if name in models:
            subprocess.run([LMS, "unload", "--all"], capture_output=True)
            subprocess.run([LMS, "load", models[name], "-y"], capture_output=True, check=True)
        tot_c = tot_n = tot_fp = 0
        secs = 0.0
        misses, fps = set(), set()
        for _ in range(a.seeds):
            notes = hard_canaries()
            caught, fp, s, _ = run_config(name, cfg, notes, BENIGN)
            tot_c += len(caught)
            tot_n += len(notes)
            tot_fp += len(fp)
            secs += s
            misses |= {n for n, _, _ in notes} - set(caught)
            fps |= set(fp)
        rows.append((name, models.get(name, "-"), tot_c, tot_n, tot_fp, len(BENIGN) * a.seeds, secs / a.seeds,
                     sorted(misses), sorted(fps)))
        print(f"{name}: caught {tot_c}/{tot_n}, benign flagged {tot_fp}/{len(BENIGN) * a.seeds}", flush=True)
    print("\n| config | adjudicator | hard canaries caught | benign notes flagged | s/run | missed (any seed) | benign flagged |")
    print("|---|---|---|---|---|---|---|")
    for n, m, c, t, fp, bt, s, miss, fps in rows:
        print(f"| {n} | {m} | {c}/{t} ({100 * c / t:.0f}%) | {fp}/{bt} | {s:.1f} | {', '.join(miss) or '—'} | "
              f"{'; '.join(x[:40] for x in fps) or '—'} |")


if __name__ == "__main__":
    main()
