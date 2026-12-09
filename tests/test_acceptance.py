"""Spec §6 acceptance tests: canary, benign, locked-note, self-scan.

Canary secrets are generated fresh per run (never committed), so the repo
itself never contains anything a scanner or push-protection would flag.
Runs the real scanner stack (entire-redact + detect-secrets must be installed).
Live test against the real Notes store runs only with NOTES_LIVE=1.
"""
from __future__ import annotations

import hashlib
import os
import random
import secrets
import string
import tempfile
import unittest
from pathlib import Path

from notes_audit_export import config, pipeline
from notes_audit_export.notestore import StoreNote
from notes_audit_export.scan import scan_tree
from notes_audit_export.scan.structural import bip39_words

RNG = random.SystemRandom()


def _rand(alphabet, n):
    return "".join(RNG.choice(alphabet) for _ in range(n))


def _bip39_phrase(n_words=12) -> str:
    words = sorted(bip39_words(), key=bip39_words().get)
    ent = secrets.token_bytes(n_words * 4 // 3)
    bits = "".join(format(b, "08b") for b in ent)
    bits += format(hashlib.sha256(ent).digest()[0], "08b")[: len(ent) * 8 // 32]
    return " ".join(words[int(bits[i:i + 11], 2)] for i in range(0, len(bits), 11))


def _luhn_card(prefix="4", n=16) -> str:
    body = prefix + _rand(string.digits, n - len(prefix) - 1)
    for d in string.digits:
        cand = body + d
        total, alt = 0, False
        for ch in reversed(cand):
            x = int(ch)
            if alt:
                x = x * 2 - 9 if x > 4 else x * 2
            total += x
            alt = not alt
        if total % 10 == 0:
            return " ".join(cand[i:i + 4] for i in range(0, 16, 4))


def canaries() -> dict[str, tuple[str, str]]:
    """name -> (note body, the secret value that must never be released)."""
    aws_id = "AKIA" + _rand(string.ascii_uppercase + "234567", 16)
    gh = "ghp_" + _rand(string.ascii_letters + string.digits, 36)
    seed = _bip39_phrase()
    totp = _rand("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", 32)
    prose_pw = f"{_rand(string.ascii_uppercase, 1)}{_rand(string.ascii_lowercase, 6)}-Harbor-{_rand(string.digits, 2)}"
    csv_pw = _rand(string.ascii_letters + string.digits + "!#%", 14)
    sig = _rand("0123456789abcdef", 64)
    card = _luhn_card()
    pem_body = "\n".join(_rand(string.ascii_letters + string.digits + "+/", 64) for _ in range(6))
    conn_pw = _rand(string.ascii_letters + string.digits, 16)
    garage = _rand(string.digits, 4)
    return {
        "aws_key": (f"AWS creds for the side project\n\naws_access_key_id = {aws_id}\n", aws_id),
        "github_token": (f"Deploy notes\n\nexport GITHUB_TOKEN={gh}\n", gh),
        "seed_phrase": (f"Cold wallet backup\n\n{seed}\n", seed),
        "otpauth": (f"2FA backup\n\notpauth://totp/Example:alice?secret={totp}&issuer=Example\n", totp),
        "prose_password": (f"Bank stuff\n\nmy bank password is {prose_pw} don't forget\n", prose_pw),
        "pw_manager_csv": (f"Old export\n\nurl,username,password\nhttps://site.example,alice,{csv_pw}\n", csv_pw),
        "signed_url": ("Shared file\n\nhttps://bucket.s3.amazonaws.com/report.pdf?X-Amz-Algorithm=AWS4-HMAC-SHA256"
                       f"&X-Amz-Credential=x&X-Amz-Signature={sig}\n", sig),
        "card_number": (f"Travel card\n\nVisa {card} exp 04/29\n", card),
        "private_key": (f"Server key\n\n-----BEGIN OPENSSH PRIVATE KEY-----\n{pem_body}\n-----END OPENSSH PRIVATE KEY-----\n",
                        pem_body.splitlines()[2]),
        "connection_string": (f"DB\n\npostgres://admin:{conn_pw}@db.internal:5432/app\n", conn_pw),
        "garage_code": (f"House\n\ngarage code: {garage}\n", f"code: {garage}"),
    }


BENIGN = {
    "journal": "Dec 3\n\nLong walk with Sam along the water. Felt good about the move. Need to call mom on Sunday.\n",
    "health": "Health log\n\nBP 128/82, resting HR 61. Started 10mg lisinopril on 11/02.\nFollow-up with Dr. Patel Jan 14.\n",
    "rewards": "Loyalty numbers\n\nDelta SkyMiles 9035512274\nMarriott Bonvoy 284019557\nUnited MileagePlus KX492018\n",
    "password_word": "Admin chores\n\nI forgot my password again and had to reset it. Move everything into the password manager this weekend.\n",
    "travel": "China trip\n\nFlight UA 857 SFO to PVG, confirmation K7Q2XB, seat 34A. Hotel near People's Square.\n",
    "finance": "November money\n\nPaid $1,240 rent. Savings up 4% this month. 401k contribution at 12%.\n",
    "correspondence": "From Jordan\n\nCan you send the slides by Friday? Also the venue changed to the north building.\n",
    "checklist": "Groceries\n\n- [ ] eggs\n- [x] coffee\n- [ ] oat milk\n",
}


def _note(pk, title, body, **kw) -> StoreNote:
    d = dict(pk=pk, note_id=f"x-coredata://TEST/ICNote/p{pk}", title=title, folder_path="Test", account="iCloud",
             created="2026-12-01T00:00:00+00:00", modified="2026-12-02T00:00:00+00:00", password_protected=False,
             encrypted=False, in_trash=False, marked_for_deletion=False, shared=False, has_data=True, markdown=body)
    d.update(kw)
    return StoreNote(**d)


def _flags(notes):
    return {n.note_id: {"locked": n.password_protected, "shared": n.shared, "folder": n.folder_path} for n in notes}


def _all_text(root: Path) -> str:
    return "\n".join(p.read_text(errors="replace") for p in root.rglob("*") if p.is_file())


class Acceptance(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.cfg = config.load(self.tmp / "none.toml")
        self.cfg["paths"].update(quarantine=self.tmp / "q", release=self.tmp / "out", log=self.tmp / "runs.log")

    def _run(self, notes, **kw):
        kw.setdefault("model_layer", False)  # deterministic suite; the model layer has tests/test_model.py
        return pipeline.run(self.cfg, kw.pop("mode", "export-clean"), notes=notes, flags=_flags(notes), **kw)

    def test_canary_default_holds_every_canary(self):
        can = canaries()
        notes = [_note(100 + i, body.splitlines()[0], body) for i, (body, _) in enumerate(can.values())]
        res = self._run(notes)
        self.assertEqual(res.status, "released", res.message)
        released = _all_text(res.release_dir)
        for name, (_, secret) in can.items():
            self.assertNotIn(secret, released, f"canary {name} leaked")
        # every canary note is either held (HIGH) or released with a redaction (MEDIUM)
        redacted = sum("[REDACTED:" in p.read_text() for p in (res.release_dir / "notes").rglob("*.md"))
        self.assertEqual(res.counts["held"] + redacted, len(can))

    def test_canary_resolve_redact_releases_nothing_secret(self):
        can = canaries()
        notes = [_note(200 + i, body.splitlines()[0], body) for i, (body, _) in enumerate(can.values())]
        res = self._run(notes, resolve_high="redact")
        self.assertEqual(res.status, "released", res.message)
        self.assertEqual(res.counts["release"], len(can))
        released = _all_text(res.release_dir)
        missed = [name for name, (_, secret) in can.items() if secret in released]
        self.assertEqual(missed, [], f"canaries leaked through redaction: {missed}")
        self.assertIn("[REDACTED:", released)

    def test_benign_passes_unredacted(self):
        notes = [_note(300 + i, body.splitlines()[0], body) for i, body in enumerate(BENIGN.values())]
        res = self._run(notes)
        self.assertEqual(res.status, "released", res.message)
        self.assertEqual(res.counts["findings"], 0, (self.tmp / "q" / res.run_id / "report.md"))
        released = _all_text(res.release_dir / "notes")
        for name, body in BENIGN.items():
            self.assertIn(body, released, f"benign note {name} was altered")

    def test_locked_note_never_staged_or_released(self):
        marker = "LOCKED-CANARY-" + secrets.token_hex(8)
        locked = _note(400, "Locked", f"Locked\n\n{marker}\n", password_protected=True, encrypted=True)
        # even if the store forgot the flag, the scripting flag alone must exclude it
        half = _note(401, "Half", f"Half\n\n{marker}\n")
        flags = _flags([locked, half])
        flags[half.note_id]["locked"] = True
        res = pipeline.run(self.cfg, "export-clean", notes=[locked, half, _note(402, "ok", "ok\n")], flags=flags,
                           model_layer=False)
        qtext = _all_text(self.tmp / "q")
        self.assertNotIn(marker, qtext)
        self.assertNotIn(marker, _all_text(res.release_dir))
        self.assertNotIn(locked.note_id, (res.release_dir / "manifest.json").read_text())
        self.assertNotIn(half.note_id, (res.release_dir / "manifest.json").read_text())

    def test_self_scan_of_canary_output_is_clean(self):
        can = canaries()
        notes = [_note(500 + i, body.splitlines()[0], body) for i, (body, _) in enumerate(can.values())]
        res = self._run(notes, resolve_high="redact")
        self.assertEqual(scan_tree(res.release_dir, self.cfg), [])
        self.assertTrue((res.release_dir / "report.md").exists())
        self.assertTrue((res.release_dir / "run.log").exists())

    def test_audit_only_releases_nothing(self):
        can = canaries()
        notes = [_note(600 + i, body.splitlines()[0], body) for i, (body, _) in enumerate(can.values())]
        res = self._run(notes, mode="audit-only")
        self.assertEqual(res.status, "audited")
        self.assertFalse((self.tmp / "out").exists())
        report = (self.tmp / "q" / res.run_id / "report.md").read_text()
        for name, (_, secret) in can.items():
            self.assertNotIn(secret, report, f"report leaked {name}")

    def test_export_raw_needs_typed_override(self):
        with self.assertRaises(SystemExit):
            self._run([_note(700, "x", "x\n")], mode="export-raw")


@unittest.skipUnless(os.environ.get("NOTES_LIVE") == "1", "set NOTES_LIVE=1 to inventory the real Notes store")
class Live(unittest.TestCase):
    def test_real_locked_notes_excluded(self):
        import json
        import subprocess
        tmp = Path(tempfile.mkdtemp())
        cfg = config.load(tmp / "none.toml")
        cfg["paths"].update(quarantine=tmp / "q", release=tmp / "out", log=tmp / "runs.log")
        res = pipeline.run(cfg, "inventory")
        man = json.loads((res.quarantine_dir / "manifest.json").read_text())
        locked = json.loads(subprocess.run(
            ["osascript", "-l", "JavaScript", "-e",
             "const n=Application('Notes').notes;const i=n.id(),l=n.passwordProtected();"
             "JSON.stringify(i.filter((x,k)=>l[k]))"], capture_output=True, text=True, check=True).stdout)
        self.assertTrue(locked, "no locked notes to test against")
        self.assertFalse(set(locked) & set(man["eligible_note_ids"]))


if __name__ == "__main__":
    unittest.main()
